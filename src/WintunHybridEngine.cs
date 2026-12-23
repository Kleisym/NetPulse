using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Full-Parity EAC / Vanguard / ARM64-safe L3 Hybrid Engine powered by official WHQL-signed Wintun 0.14.1:
    /// - Full system-wide coverage for Google/YouTube/Shorts/GGC, Discord TCP+Voice, Telegram, Cloudflare,
    ///   Meta/Instagram, Roblox, Hetzner, DigitalOcean, OVH, Fastly, Akamai —
    ///   plus real-time dynamic /32 route injection via DohResolver.OnForeignIpsResolved (cap 2048, LRU eviction).
    /// - Pure-native DPI bypass (zero external tunnel) with 0ms direct-NIC game UDP and DSCP EF priority queueing.
    /// - NEVER adds 0.0.0.0/0 or ::/0 default routes, and NEVER routes RFC1918/LAN, DoH servers, VPN/Fake-IP ranges,
    ///   or domestic Russian banks/VK/Yandex/Gosuslugi through TUN.
    /// - Userspace TCP: full PQ ML-KEM ClientHello reassembly, OOB+SLD split for YouTube/Shorts/GGC,
    ///   100% RFC-safe 0-fake split for DBD/games/anti-cheat CDNs, adaptive multi-strategy failover for all foreign sites,
    ///   and Telegram Obfuscated2 -> WSS fronting.
    /// - Userspace UDP: &lt;0.5ms inbound RFC 9000 QUIC Version Negotiation on UDP:443, Full-Cone NAT Discord Voice UDP
    ///   with low-TTL handshake decoys (0 decoys on SRTP media) &amp; clean Game UDP forwarding over physical NIC.
    /// </summary>
    public sealed class WintunHybridEngine : IDisposable
    {
        public const string EngineVersion = "2.5.6";
        public static string GetEngineVersion() { return EngineVersion; }

        public const string AdapterName = "NetPulse Tunnel";
        public const string TunnelType = "NetPulse";
        public const uint TunnelIpv4HostOrder = (10u << 24) | (254u << 16) | (254u << 8) | 2u; // 10.254.254.2
        public const uint TunnelDnsIpv4HostOrder = (10u << 24) | (254u << 16) | (254u << 8) | 1u; // 10.254.254.1
        public const string TunnelDnsIpv4String = "10.254.254.1";
        public const byte TunnelIpv4PrefixLength = 30;
        public const uint WintunRingCapacity = 0x1000000; // 16 MiB (>11,500 full-MTU packets; zero ring-full drops at 1+ Gbps bursts)

        internal const string NrptRuleGuid = "{7E4A9D12-5B3C-4F18-9A2E-6D8B0C1E4101}";
        public const string NrptUniversalCatchAllGuid = "{7E4F3A92-8B1C-4D6E-9A55-670000000002}";
        public const string NrptBypassExclusionsGuid  = "{7E4F3A92-8B1C-4D6E-9A55-670000000003}";
        internal const string DefaultNrptPolicyRoot = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
        internal const string NrptRuleComment = "NetPulse_Wintun_DoH_DNS";
        internal static string NrptPolicyRootOverrideForTest;

        public static readonly string[] WintunNrptDirectBypassNamespaces = new string[]
        {
            ".ru", ".xn--p1ai", ".su", ".by", ".kz",
            ".localhost", ".local", ".localdomain", ".lan", ".home", ".home.arpa", ".arpa",
            ".internal", ".corp", ".intranet", ".mshome.net", ".ts.net",
            ".msftconnecttest.com", ".msftncsi.com",
            ".vk.com", ".vk.me", ".vk.cc", ".vk-cdn.net", ".vk-portal.net", ".userapi.com",
            ".vkuservideo.net", ".vkuseraudio.net", ".vkuserphoto.net", ".vkuserlive.net",
            ".yandex.ru", ".yandex.net", ".yastatic.net", ".yandex.st", ".yandex.com",
            ".avito.st", ".mycdn.me", ".ozonusercontent.com", ".wbstatic.net", ".sber.me", ".sberdevices.net",
            ".gosuslugi.ru", ".sberbank.ru",
            // v2.4.0 Zero-overhead pure high-throughput CDN/match/relay DNS bypass (zero overlap with WintunNrptNamespaces)
            ".steamcontent.com", ".steamstatic.com", ".steamserver.net",
            ".pvp.net", ".rgpub.io", ".playvalorant.com",
            ".steamusercontent.com", ".rbxinfra.net"
        };

        /// <summary>
        /// Strictly scoped NRPT namespaces routed ONLY to the in-TUN DoH DNS server (10.254.254.1) while Wintun is active
        /// so Windows Dnscache never races or fails over to plaintext UDP:53. Pure domestic (.ru/.рф/.su/.by/.kz),
        /// LAN/local hostnames, and Windows NCSI probes (msftconnecttest.com / msftncsi.com) are excluded via Rule 3.
        /// </summary>
        public static readonly string[] WintunNrptNamespaces = new string[]
        {
            ".youtube.com",
            ".youtu.be",
            ".youtube-nocookie.com",
            ".googlevideo.com",
            ".ytimg.com",
            ".ggpht.com",
            ".googleapis.com",
            ".googleusercontent.com",
            ".gstatic.com",
            ".discord.com",
            ".discordapp.com",
            ".discordapp.net",
            ".discord.gg",
            ".discord.co",
            ".dis.gd",
            ".discord.media",
            ".discordcdn.com",
            ".discordstatus.com",
            ".telegram.org",
            ".t.me",
            ".telesco.pe",
            ".instagram.com",
            ".cdninstagram.com",
            ".facebook.com",
            ".fbcdn.net",
            ".meta.com",
            ".threads.net",
            ".whatsapp.com",
            ".whatsapp.net",
            ".x.com",
            ".twitter.com",
            ".twimg.com",
            ".openai.com",
            ".chatgpt.com",
            ".claude.ai",
            ".anthropic.com",
            ".gemini.google.com",
            ".perplexity.ai",
            ".grok.com",
            ".bhvrdbd.com",
            ".bhvrinteractive.com",
            ".deadbydaylight.com",
            ".epicgames.com",
            ".epicgames.dev",
            ".epicgames.net",
            ".fortnite.com",
            ".unrealengine.com",
            ".roblox.com",
            ".rbxcdn.com",
            ".steampowered.com",
            ".steamcommunity.com",
            ".steamgames.com",
            ".valvesoftware.com",
            ".riotgames.com",
            ".riotcdn.net",
            ".valorant.com",
            ".leagueoflegends.com",
            ".battle.net",
            ".blizzard.com",
            ".ea.com",
            ".origin.com",
            ".ubisoft.com",
            ".rockstargames.com",
            ".playfabapi.com",
            ".playfab.com",
            ".photonengine.com",
            ".photoncloud.com",
            ".multiplay.com",
            ".hathora.dev",
            ".edgegap.com",
            ".minecraft.net",
            ".mojang.com",
            ".bungie.net",
            ".facepunch.com",
            ".escapefromtarkov.com",
            ".xboxlive.com",
            ".playstation.net",
            ".spotify.com",
            ".scdn.co",
            ".soundcloud.com",
            ".sndcdn.com",
            ".soundcloud.cloud",
            ".sc-static.net",
            ".soundcloud.app.goo.gl",
            ".patreon.com",
            ".notion.so",
            ".figma.com",
            ".canva.com",
            ".linkedin.com",
            ".medium.com",
            ".rutracker.org",
            ".ntc.party",
            ".proton.me",
            ".bbc.com",
            ".archive.org",
            ".rezka.ag",
            ".hdrezka.ag",
            ".flibusta.is",
            ".nexusmods.com",
            ".modrinth.com",
            ".curseforge.com",
            ".chess.com",
            ".crunchyroll.com",
            ".twitch.tv",
            ".reddit.com",
            ".redd.it",
            ".github.com",
            ".githubusercontent.com",
            ".cloudflare.com",
            ".pornhub.com"
        };

        private static readonly Guid AdapterGuid = new Guid("7E4A9D12-5B3C-4F18-9A2E-6D8B0C1E4100");
        private static readonly byte[] TunnelIpv6Ula = new byte[] { 0xFD, 0x00, 0x02, 0x54, 0x02, 0x54, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
        private static int _runningInstanceCount;

        public static bool IsAnyInstanceRunning => Volatile.Read(ref _runningInstanceCount) > 0;

        public struct SplitRoutePrefix
        {
            public readonly uint NetworkHostOrder;
            public readonly byte PrefixLength;
            public readonly bool IsDiscordVoice;

            public SplitRoutePrefix(byte a, byte b, byte c, byte d, byte prefixLen, bool isDiscordVoice)
            {
                NetworkHostOrder = ((uint)a << 24) | ((uint)b << 16) | ((uint)c << 8) | d;
                PrefixLength = prefixLen;
                IsDiscordVoice = isDiscordVoice;
            }
        }

        public static readonly SplitRoutePrefix[] StaticSplitRoutesV4 = new SplitRoutePrefix[]
        {
            // Discord Voice AS49544 (66.22.192.0/18) & Cloudflare Spectrum Voice (104.29.128.0/19)
            // Discord delivers 104.29.128.0/19 endpoints as raw IP literals over WSS (zero DNS query!), so static /19 route is required.
            // v2.4.0: Finland GCP 35.217.0.0/16 removed so it is handled via dynamic /32 per *.discord.media only (never captures non-voice GCP traffic).
            new SplitRoutePrefix(66, 22, 192, 0, 18, true),
            new SplitRoutePrefix(104, 29, 128, 0, 19, true),

            // Telegram DC IPv4 ranges (matches PacketDesyncCodec.IsTelegramDcIPv4)
            new SplitRoutePrefix(149, 154, 160, 0, 20, false),
            new SplitRoutePrefix(91, 108, 4, 0, 22, false),
            new SplitRoutePrefix(91, 108, 8, 0, 22, false),
            new SplitRoutePrefix(91, 108, 12, 0, 22, false),
            new SplitRoutePrefix(91, 108, 16, 0, 22, false),
            new SplitRoutePrefix(91, 108, 20, 0, 22, false),
            new SplitRoutePrefix(91, 108, 56, 0, 22, false),
            new SplitRoutePrefix(91, 105, 192, 0, 23, false),
            new SplitRoutePrefix(185, 76, 151, 0, 24, false),
            new SplitRoutePrefix(95, 161, 64, 0, 20, false),
            new SplitRoutePrefix(194, 221, 250, 0, 24, false),

            // Google / YouTube / Shorts / GGC (strictly excludes 8.8.8.8 & 8.8.4.4 DoH!)
            new SplitRoutePrefix(142, 250, 0, 0, 15, false),
            new SplitRoutePrefix(172, 217, 0, 0, 16, false),
            new SplitRoutePrefix(216, 58, 192, 0, 19, false),
            new SplitRoutePrefix(216, 239, 32, 0, 19, false),
            new SplitRoutePrefix(74, 125, 0, 0, 16, false),
            new SplitRoutePrefix(173, 194, 0, 0, 16, false),
            new SplitRoutePrefix(208, 117, 224, 0, 19, false),
            new SplitRoutePrefix(209, 85, 128, 0, 17, false),
            new SplitRoutePrefix(64, 233, 160, 0, 19, false),
            new SplitRoutePrefix(108, 177, 0, 0, 17, false),
            new SplitRoutePrefix(192, 178, 0, 0, 15, false),

            // Discord TCP/Gateway/CDN (narrow 162.159.128.0/20 only — do NOT blanket-route shared Cloudflare 104.16/12, 172.64/13, etc.!)
            new SplitRoutePrefix(162, 159, 128, 0, 20, false),

            // Meta / Instagram / Facebook / WhatsApp
            new SplitRoutePrefix(157, 240, 0, 0, 16, false),
            new SplitRoutePrefix(31, 13, 64, 0, 18, false),
            new SplitRoutePrefix(185, 60, 216, 0, 22, false),
            new SplitRoutePrefix(57, 144, 0, 0, 14, false),

            // AWS EU / US GameLift (deferred on boot unless IspGameThrottlingDetected == true; blanket CloudFront/Fastly/Akamai/VPS removed!)
            new SplitRoutePrefix(3, 64, 0, 0, 12, false),
            new SplitRoutePrefix(3, 120, 0, 0, 13, false),
            new SplitRoutePrefix(18, 184, 0, 0, 15, false),
            new SplitRoutePrefix(18, 192, 0, 0, 13, false),
            new SplitRoutePrefix(35, 156, 0, 0, 14, false),
            new SplitRoutePrefix(52, 28, 0, 0, 15, false),
            new SplitRoutePrefix(52, 57, 0, 0, 16, false),
            new SplitRoutePrefix(52, 58, 0, 0, 15, false),
            new SplitRoutePrefix(54, 93, 0, 0, 16, false),
            new SplitRoutePrefix(52, 16, 0, 0, 14, false),
            new SplitRoutePrefix(54, 72, 0, 0, 13, false),
            new SplitRoutePrefix(3, 208, 0, 0, 12, false),
            new SplitRoutePrefix(52, 0, 0, 0, 13, false)
        };

        public static readonly KeyValuePair<byte[], byte>[] TelegramIpv6Prefixes = new KeyValuePair<byte[], byte>[]
        {
            new KeyValuePair<byte[], byte>(new byte[] { 0x20,0x01,0x0B,0x28,0xF2,0x3C,0,0,0,0,0,0,0,0,0,0 }, 48),
            new KeyValuePair<byte[], byte>(new byte[] { 0x20,0x01,0x0B,0x28,0xF2,0x3D,0,0,0,0,0,0,0,0,0,0 }, 48),
            new KeyValuePair<byte[], byte>(new byte[] { 0x20,0x01,0x0B,0x28,0xF2,0x3F,0,0,0,0,0,0,0,0,0,0 }, 48),
            new KeyValuePair<byte[], byte>(new byte[] { 0x20,0x01,0x06,0x7C,0x04,0xE8,0,0,0,0,0,0,0,0,0,0 }, 48),
            new KeyValuePair<byte[], byte>(new byte[] { 0x2A,0x0A,0xF2,0x80,0,0,0,0,0,0,0,0,0,0,0,0 }, 32)
        };

        private const int SioUdpConnReset = -1744830452;
        private const int MaxUdpSessions = 4096;
        private const int UdpSessionIdleSeconds = 300;
        public const int MaxDynamicDiscordRoutes = 64;
        public const int MaxDynamicForeignRoutes = 8192;
        internal const UserspaceDesyncStrategy ColdStartForeignDefaultStrategy = UserspaceDesyncStrategy.Compact4Tcp16;
        internal const int ActiveBridgeHalfClosedTimeoutSeconds = 120;
        internal const int ActiveBridgeIdleTimeoutMinutes = 20;
        internal const int ActiveBridgeLongLivedIdleTimeoutMinutes = 45;
        internal const int MidStreamThrottleConfirmThreshold = 2;
        internal const int MidStreamThrottleConfirmWindowSeconds = 60;
        private static readonly long MidStreamThrottleConfirmWindowTicks = TimeSpan.FromSeconds(MidStreamThrottleConfirmWindowSeconds).Ticks;
        private static readonly long DynamicDiscordRouteTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        private static readonly long DynamicForeignRouteTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        public const uint PoliteRouteMetric = 35;
        private static readonly byte[] GameUdpDecoyTtls = new byte[] { 2, 3, 4, 4 };
        private int _discordVoiceActive;
        private volatile int _tunMtu = 1460;

        internal enum TunTcpHandlingMode
        {
            DirectPassthrough = 0,
            RfcSafeAntiCheatSplit = 1,
            RfcSafeGameSplit = 2,
            YoutubeShortsOobSplit = 3,
            AdaptiveForeignDesync = 4
        }

        private sealed class DynamicRouteEntry
        {
            public uint IpHostOrder;
            public long LastTouchTicks;
            public long ExpiresAtTicks;
            public bool IsDiscordVoice;
            public string HostHint;
        }

        private sealed class HostHintEntry
        {
            public string Host;
            public long UpdatedAtTicks;
        }

        private sealed class TunStrategyEntry
        {
            public UserspaceDesyncStrategy Strategy;
            public bool PreferPreHeaderOob;
            public int LastHandshakeMs;
            public long UpdatedAtTicks;
        }

        private sealed class Dead443GgcEntry
        {
            public long ExpiresAtTicks;
            public long NextProbeTicks;
            public long ProbeIntervalTicks;
        }

        private sealed class GgcRaceFailureState
        {
            public int ConsecutiveFailures;
            public long LastFailureTicks;
        }

        private sealed class MidStreamThrottleStrikeState
        {
            public int Strikes;
            public long WindowStartTicks;
        }

        internal const int Dead443GgcFailureThreshold = 2;
        internal const int Dead443GgcTtlSeconds = 1800;
        internal const int Dead443GgcProbeIntervalSeconds = 600;
        internal const int LocalIspGgcDead443TtlSeconds = 45;
        internal const int LocalIspGgcDead443ProbeIntervalSeconds = 20;
        internal const int LocalIspGgcSynTimeoutMs = 220;
        internal const int ForeignHttpsSynTimeoutMs = 1500;
        internal const int GgcParallelRaceBudgetMs = 1200;
        internal const int CachedStrategyFastProbeTimeoutMs = 350;
        internal const int LocalIspGgcFastProbeMinMs = 260;
        internal const int LocalIspGgcFastProbeMaxMs = 450;
        internal const int OobHostileParallelRaceBudgetMs = 1200;
        internal const int OobHostileWarmFastProbeMinMs = 350;
        internal const int OobHostileWarmFastProbeMaxMs = 650;
        internal const int ForeignWarmFastProbeMinMs = 450;
        internal const int ForeignWarmFastProbeMaxMs = 900;
        internal const int NonGgcParallelRaceBudgetMs = 1500;
        internal const int NonStrictPlainFirstTimeoutMs = 320;
        internal const int PlainFirstCertSafeStaggerMs = 150;
        internal const int PlainFirstMultiRecordStaggerMs = 150;
        internal const int GameSingleRecordProbeTimeoutMs = 950;
        internal const int GameSingleRecordStaggerMs = 80;
        internal const int GameParallelRaceBudgetMs = 1400;
        internal const int SingleRecordOnlyHostTtlMinutes = 30;
        internal const int PostTlsStallThresholdMs = 4500;
        internal const int GlobalGgcMidVideoStallThresholdMs = 6000;
        internal const long PostTlsStallMaxRxBytes = 65536;
        internal const int PostTlsStallMaxGlobalCallbacks = 6;
        internal const int LocalIspGgcPostTlsStallThresholdMs = 3500;
        internal const int LocalIspGgcRetryStallThresholdMs = 4500;
        internal const int LocalIspGgcReusedPostTlsStallThresholdMs = 6000;
        internal const int ActiveStreamIdleStallThresholdMs = 15000;
        internal const int ActiveUploadGraceMs = 1500;
        internal const long LocalIspGgcReusedMinRxBytes = 262144;
        internal const int LocalIspGgcReusedMinResponses = 4;
        internal const int LocalIspGgcRetryStallWindowMs = 10000;
        internal const int LocalIspGgcRetryStallCountThreshold = 2;
        internal const int LocalIspGgcMinRequestBytesForStall = 80;
        internal const int LocalIspGgcMinWriteBytesForStall = 44;
        private const int MinRealGgcTlsAppDataRecordBytes = 160;
        private const long PostTlsStallThresholdTicks = PostTlsStallThresholdMs * TimeSpan.TicksPerMillisecond;
        private const long GlobalGgcMidVideoStallThresholdTicks = GlobalGgcMidVideoStallThresholdMs * TimeSpan.TicksPerMillisecond;
        private const long LocalIspGgcPostTlsStallThresholdTicks = LocalIspGgcPostTlsStallThresholdMs * TimeSpan.TicksPerMillisecond;
        private const long LocalIspGgcRetryStallThresholdTicks = LocalIspGgcRetryStallThresholdMs * TimeSpan.TicksPerMillisecond;
        private const long LocalIspGgcReusedPostTlsStallThresholdTicks = LocalIspGgcReusedPostTlsStallThresholdMs * TimeSpan.TicksPerMillisecond;
        private const long ActiveStreamIdleStallThresholdTicks = ActiveStreamIdleStallThresholdMs * TimeSpan.TicksPerMillisecond;
        private const long ActiveUploadGraceTicks = ActiveUploadGraceMs * TimeSpan.TicksPerMillisecond;
        private const long LocalIspGgcRetryStallWindowTicks = LocalIspGgcRetryStallWindowMs * TimeSpan.TicksPerMillisecond;
        private static readonly long SingleRecordOnlyHostTtlTicks = TimeSpan.FromMinutes(SingleRecordOnlyHostTtlMinutes).Ticks;
        private static readonly long Dead443ClusterParentTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        private const long Dead443GgcTtlTicks = Dead443GgcTtlSeconds * TimeSpan.TicksPerSecond;
        private const long Dead443GgcProbeIntervalTicks = Dead443GgcProbeIntervalSeconds * TimeSpan.TicksPerSecond;
        private const long LocalIspGgcDead443TtlTicks = LocalIspGgcDead443TtlSeconds * TimeSpan.TicksPerSecond;
        private const long LocalIspGgcDead443ProbeIntervalTicks = LocalIspGgcDead443ProbeIntervalSeconds * TimeSpan.TicksPerSecond;
        private const long GgcRaceFailureWindowTicks = 45L * TimeSpan.TicksPerSecond;

        internal static readonly UserspaceDesyncStrategy[] GgcParallelRaceLegStrategies = new UserspaceDesyncStrategy[]
        {
            UserspaceDesyncStrategy.OobSniSplit,
            UserspaceDesyncStrategy.Compact4Tcp16,
            UserspaceDesyncStrategy.OobSniSplit,
            UserspaceDesyncStrategy.Micro4FullFlush,
            UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
            UserspaceDesyncStrategy.Compact4Record
        };

        internal static readonly UserspaceDesyncStrategy[] OobHostileParallelRaceLegs = new UserspaceDesyncStrategy[]
        {
            UserspaceDesyncStrategy.Compact4Tcp16,
            UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
            UserspaceDesyncStrategy.Micro4FullFlush
        };

        internal static readonly UserspaceDesyncStrategy[] ForeignParallelRaceDefaultLegs = new UserspaceDesyncStrategy[]
        {
            UserspaceDesyncStrategy.Compact4Tcp16,
            UserspaceDesyncStrategy.OobSniSplit,
            UserspaceDesyncStrategy.Micro4FullFlush,
            UserspaceDesyncStrategy.SldRecord3Tcp1BFlush
        };

        internal static int ComputeCachedGgcFastProbeTimeoutMs(uint dstIpHostOrder, int cachedLastMs)
        {
            if (IsLocalIspGgcIpv4(dstIpHostOrder))
            {
                int target = cachedLastMs > 0 ? cachedLastMs + 180 : 300;
                return Math.Max(LocalIspGgcFastProbeMinMs, Math.Min(LocalIspGgcFastProbeMaxMs, target));
            }
            if (!IsGoogleGlobalGgcIpv4(dstIpHostOrder) && cachedLastMs > CachedStrategyFastProbeTimeoutMs)
            {
                return Math.Min(1200, Math.Max(CachedStrategyFastProbeTimeoutMs, cachedLastMs + 250));
            }
            return CachedStrategyFastProbeTimeoutMs;
        }

        internal static int ComputeOobHostileFastProbeTimeoutMs(int cachedLastMs)
        {
            int target = cachedLastMs > 0 ? cachedLastMs + 180 : 400;
            return Math.Max(OobHostileWarmFastProbeMinMs, Math.Min(OobHostileWarmFastProbeMaxMs, target));
        }

        internal static int ComputeForeignFastProbeTimeoutMs(int cachedLastMs)
        {
            int target = cachedLastMs > 0 ? cachedLastMs + 250 : 600;
            return Math.Max(ForeignWarmFastProbeMinMs, Math.Min(ForeignWarmFastProbeMaxMs, target));
        }

        private static readonly UserspaceDesyncStrategy[] TunYoutubeLadder = new UserspaceDesyncStrategy[]
        {
            UserspaceDesyncStrategy.Compact4Tcp16,
            UserspaceDesyncStrategy.OobSniSplit,
            UserspaceDesyncStrategy.Micro4FullFlush,
            UserspaceDesyncStrategy.Compact4Record,
            UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
            UserspaceDesyncStrategy.Hdr2Sni2Bulk,
            UserspaceDesyncStrategy.Micro6SldFlush
        };

        private static readonly UserspaceDesyncStrategy[] TunForeignLadder = new UserspaceDesyncStrategy[]
        {
            UserspaceDesyncStrategy.Compact4Tcp16,
            UserspaceDesyncStrategy.OobSniSplit,
            UserspaceDesyncStrategy.Micro4FullFlush,
            UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
            UserspaceDesyncStrategy.Hdr2Sni2Bulk,
            UserspaceDesyncStrategy.Compact4Record,
            UserspaceDesyncStrategy.Micro6SldFlush
        };

        public static uint ComputeAdaptiveTunMtu(int physMtu)
        {
            int m = (physMtu >= 576 && physMtu <= 9000) ? physMtu : 1500;
            int tun = Math.Min(1460, m - 40);
            if (tun < 1200) tun = 1200;
            return (uint)tun;
        }

        public static bool IsDeferredGcpVoicePrefix(SplitRoutePrefix r)
        {
            return r.IsDiscordVoice && r.NetworkHostOrder == 0x23D80000u && r.PrefixLength == 14;
        }

        /// <summary>
        /// v6.7 Zero-Jitter Gaming: AWS EC2/GameLift match-server CIDR blocks (Dead by Daylight EU-Central-1 / EU-West-1 / US-East-1).
        /// Deferred on boot when the ISP does NOT throttle game traffic so DBD Unreal Engine UDP (7777-7999) flows 100%
        /// through the direct Windows kernel NIC with zero TUN overhead or jitter, while bhvrdbd.com HTTPS API still gets
        /// dynamic /32 routes via OnForeignDomainResolved and full AWS CIDRs activate automatically if ISP game throttling is detected.
        /// </summary>
        public static bool IsAwsGameLiftPrefix(SplitRoutePrefix r)
        {
            if (r.IsDiscordVoice) return false;
            uint n = r.NetworkHostOrder;
            byte p = r.PrefixLength;
            if (n == ((3u << 24) | (64u << 16)) && p == 12) return true;
            if (n == ((3u << 24) | (120u << 16)) && p == 13) return true;
            if (n == ((18u << 24) | (184u << 16)) && p == 15) return true;
            if (n == ((18u << 24) | (192u << 16)) && p == 13) return true;
            if (n == ((35u << 24) | (156u << 16)) && p == 14) return true;
            if (n == ((52u << 24) | (28u << 16)) && p == 15) return true;
            if (n == ((52u << 24) | (57u << 16)) && p == 16) return true;
            if (n == ((52u << 24) | (58u << 16)) && p == 15) return true;
            if (n == ((54u << 24) | (93u << 16)) && p == 16) return true;
            if (n == ((52u << 24) | (16u << 16)) && p == 14) return true;
            if (n == ((54u << 24) | (72u << 16)) && p == 13) return true;
            if (n == ((3u << 24) | (208u << 16)) && p == 12) return true;
            if (n == ((52u << 24) | (0u << 16)) && p == 13) return true;
            return false;
        }

        public static bool ShouldInstallStaticRouteOnBoot(SplitRoutePrefix r, bool discordVoiceActive)
        {
            return ShouldInstallStaticRouteOnBoot(r, discordVoiceActive, WinDivertEngine.IspGameThrottlingDetected);
        }

        public static bool ShouldInstallStaticRouteOnBoot(SplitRoutePrefix r, bool discordVoiceActive, bool ispGameThrottlingDetected)
        {
            // Blanket 35.216.0.0/14 is NEVER installed in v6.2+; dynamic /32 *.discord.media routes are added instead
            if (IsDeferredGcpVoicePrefix(r)) return false;
            // v2.3.0: ALWAYS keep blanket AWS GameLift match-server CIDRs off Wintun (even when IspGameThrottlingDetected flips true)
            // so match-server UDP stays 0ms direct kernel NIC; HTTPS game API /32s are routed dynamically via DohResolver.
            if (IsAwsGameLiftPrefix(r)) return false;
            return true;
        }

        private sealed class GameUdpFlowState
        {
            public long LastSeenTicks;
        }

        private sealed class VoiceFlowState
        {
            public int TotalVoicePackets;
            public int HandshakeCount;
            public bool SawHandshake;
            public bool SetupSent;
            public bool DiscSetupSent;
            public bool StunSetupSent;
            public bool DtlsSetupSent;
            public bool HasLastStunTxId;
            public ulong LastStunTxIdHi;
            public uint LastStunTxIdLo;
            public long LastOutboundStunTicks;
            public long LastOutboundAttemptTicks;
            public long FirstSeenTicks;
            public long FirstHandshakeAttemptTicks;
            public long WindowStartTicks;
            public long LastSeenTicks;
            public long LastInboundReplyTicks;
            public long LastRepunchTicks;
            public long LastPing8SentTicks;
            public long LastPong8RecvTicks;
            public long LastSrtpRecvTicks;
            public long FirstUnansweredPing8Ticks;
            public int UnansweredPing8Count;
            public bool InPlaceEscalationTried;
            public byte[] Cached74BDiscovery;
            public int SuppressNext74BEchoCount;
            private int _escalationLevel;
            public int EscalationCount;

            public UdpDesyncEscalationLevel EscalationLevel
            {
                get => (UdpDesyncEscalationLevel)Volatile.Read(ref _escalationLevel);
                set => Volatile.Write(ref _escalationLevel, (int)value);
            }
        }

        private long _voiceSilentRepunchCount;
        private long _voiceKeepaliveRotations;
        private long _voiceSsrcRebindReplays;
        private long _universalUdpEscalations;
        private long _quicFastFallbacksCount;
        private long _blackholedGgcFastFailsCount;
        private long _postTlsStallPromotions;
        private long _clientCertRejectSelfHeals;
        private long _tunRingFullDrops;
        private long _lazyClientHelloBypasses;
        private long _lazyYoutubeClientHelloUpgrades;
        private long _globalGgcMidVideoStallAborts;
        private int _activeAsyncTcpBridges;
        [ThreadStatic]
        private static int _tlsWorkerAntiThrottleEpochPlusOne;

        public long VoiceSilentRepunchCount { get { return Interlocked.Read(ref _voiceSilentRepunchCount); } }
        public long VoiceKeepaliveRotations { get { return Interlocked.Read(ref _voiceKeepaliveRotations); } }
        public long VoiceSsrcRebindReplays { get { return Interlocked.Read(ref _voiceSsrcRebindReplays); } }
        public long UniversalUdpEscalations { get { return Interlocked.Read(ref _universalUdpEscalations); } }
        public long QuicFastFallbacksCount { get { return Interlocked.Read(ref _quicFastFallbacksCount); } }
        public long BlackholedGgcFastFailsCount { get { return Interlocked.Read(ref _blackholedGgcFastFailsCount); } }
        public long PostTlsStallPromotions { get { return Interlocked.Read(ref _postTlsStallPromotions); } }
        public long ClientCertRejectSelfHeals { get { return Interlocked.Read(ref _clientCertRejectSelfHeals); } }
        internal long TunRingFullDropsForTest { get { return Interlocked.Read(ref _tunRingFullDrops); } }
        internal long LazyClientHelloBypassesForTest { get { return Interlocked.Read(ref _lazyClientHelloBypasses); } }
        internal long LazyYoutubeClientHelloUpgradesForTest { get { return Interlocked.Read(ref _lazyYoutubeClientHelloUpgrades); } }
        internal long GlobalGgcMidVideoStallAbortsForTest { get { return Interlocked.Read(ref _globalGgcMidVideoStallAborts); } }
        public int ActiveAsyncTcpBridges { get { return Volatile.Read(ref _activeAsyncTcpBridges); } }

        private static void SyncWorkerThreadAntiThrottle()
        {
            int localEpoch = _tlsWorkerAntiThrottleEpochPlusOne - 1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref localEpoch);
            _tlsWorkerAntiThrottleEpochPlusOne = localEpoch + 1;
        }

        private struct UdpNatKey : IEquatable<UdpNatKey>
        {
            public readonly uint OrigSrcIp;
            public readonly ushort SrcPort;

            public UdpNatKey(uint origSrcIp, ushort srcPort)
            {
                OrigSrcIp = origSrcIp;
                SrcPort = srcPort;
            }

            public bool Equals(UdpNatKey other) => OrigSrcIp == other.OrigSrcIp && SrcPort == other.SrcPort;
            public override bool Equals(object obj) => obj is UdpNatKey other && Equals(other);
            public override int GetHashCode() => unchecked((int)(OrigSrcIp ^ ((uint)SrcPort << 16)));
        }

        private const int UdpRecvBufferSize = 4096;
        private const int MaxPooledUdpRecvBuffers = 64;
        private static readonly ConcurrentStack<byte[]> UdpRecvBufferPool = new ConcurrentStack<byte[]>();
        private static readonly EndPoint AnyIpv4EndPoint = new IPEndPoint(IPAddress.Any, 0);

        private static byte[] RentUdpRecvBuffer()
        {
            byte[] buf;
            return UdpRecvBufferPool.TryPop(out buf) ? buf : new byte[UdpRecvBufferSize];
        }

        private static void ReturnUdpRecvBuffer(byte[] buf)
        {
            if (buf != null && buf.Length == UdpRecvBufferSize && UdpRecvBufferPool.Count < MaxPooledUdpRecvBuffers)
            {
                UdpRecvBufferPool.Push(buf);
            }
        }

        private static void TrimUdpRecvBufferPool(int maxBuffers)
        {
            byte[] dropped;
            while (UdpRecvBufferPool.Count > maxBuffers && UdpRecvBufferPool.TryPop(out dropped)) { }
        }

        private sealed class UdpRelaySession : IDisposable
        {
            private readonly WintunHybridEngine _owner;
            public readonly UdpNatKey Key;
            private Socket _outSocket;
            private int _socketGen;
            public readonly object SendLock = new object();
            public long LastActivityTicks;
            private uint _lastDstIp;
            private ushort _lastDstPort;
            private IPEndPoint _lastDstEp;
            private int _rxErrors;
            private int _disposed;
            private bool _voiceBuffersUpgraded;
            private int _isPinnedGameOrVoice;

            public Socket OutSocket => Volatile.Read(ref _outSocket);
            public uint LastDstIp => Volatile.Read(ref _lastDstIp);
            public bool IsPinnedGameOrVoice => Volatile.Read(ref _isPinnedGameOrVoice) != 0;

            public void MarkGameOrVoice()
            {
                if (Interlocked.Exchange(ref _isPinnedGameOrVoice, 1) == 0)
                {
                    Socket s = Volatile.Read(ref _outSocket);
                    if (s != null)
                    {
                        try { s.ReceiveBufferSize = 524288; s.SendBufferSize = 524288; } catch { }
                        try { s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.TypeOfService, 0xB8); } catch { }
                    }
                }
            }

            public IPEndPoint GetOrCreateDstEndpointLocked(uint dstIpHostOrder, ushort dstPort)
            {
                if (_lastDstEp != null && _lastDstIp == dstIpHostOrder && _lastDstPort == dstPort)
                    return _lastDstEp;
                uint netOrderIp = ((dstIpHostOrder & 0xFFu) << 24) |
                                  ((dstIpHostOrder & 0xFF00u) << 8) |
                                  ((dstIpHostOrder >> 8) & 0xFF00u) |
                                  (dstIpHostOrder >> 24);
                Volatile.Write(ref _lastDstIp, dstIpHostOrder);
                _lastDstPort = dstPort;
                _lastDstEp = new IPEndPoint(new IPAddress(netOrderIp), dstPort);
                return _lastDstEp;
            }

            public void UpgradeBuffersForVoiceLocked()
            {
                MarkGameOrVoice();
                if (_voiceBuffersUpgraded) return;
                _voiceBuffersUpgraded = true;
                Socket s = Volatile.Read(ref _outSocket);
                if (s != null)
                {
                    try { s.ReceiveBufferSize = 524288; s.SendBufferSize = 524288; } catch { }
                    try { s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.TypeOfService, 0xB8); } catch { }
                }
            }

            private static Socket CreateAndBindOutSocket(bool voiceBulk = false)
            {
                Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try { s.IOControl((IOControlCode)SioUdpConnReset, new byte[] { 0, 0, 0, 0 }, null); } catch { }
                int bufSz = voiceBulk ? 524288 : 131072;
                try { s.ReceiveBufferSize = bufSz; s.SendBufferSize = bufSz; } catch { }
                if (voiceBulk)
                {
                    try { s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.TypeOfService, 0xB8); } catch { } // DSCP EF (46) for game/voice only
                }
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s);
                s.Bind(new IPEndPoint(IPAddress.Any, 0));
                return s;
            }

            public UdpRelaySession(WintunHybridEngine owner, UdpNatKey key)
            {
                _owner = owner;
                Key = key;
                LastActivityTicks = DateTime.UtcNow.Ticks;
                _outSocket = CreateAndBindOutSocket();
            }

            public void StartReceive()
            {
                Socket s = Volatile.Read(ref _outSocket);
                int gen = Volatile.Read(ref _socketGen);
                if (s != null)
                {
                    BeginRecv(s, gen, RentUdpRecvBuffer());
                }
            }

            /// <summary>
            /// Rotates the outbound UDP socket to a fresh ephemeral local port under SendLock,
            /// escaping any TSPU-blackholed 5-tuple instantaneously before sending an escalated voice burst.
            /// </summary>
            public void RotateOutSocketLocked()
            {
                if (Volatile.Read(ref _disposed) != 0 || !_owner._running) return;
                Socket next = null;
                try
                {
                    next = CreateAndBindOutSocket(_voiceBuffersUpgraded);
                }
                catch
                {
                    try { next?.Close(); } catch { }
                    return;
                }

                Socket prev = _outSocket;
                int nextGen = Interlocked.Increment(ref _socketGen);
                Volatile.Write(ref _outSocket, next);
                Interlocked.Exchange(ref _rxErrors, 0);
                BeginRecv(next, nextGen, RentUdpRecvBuffer());
                try { prev?.Close(); } catch { }
            }

            public void ReapplyPhysicalBypass()
            {
                if (Volatile.Read(ref _disposed) != 0) return;
                lock (SendLock)
                {
                    if (Volatile.Read(ref _disposed) != 0) return;
                    Socket s = Volatile.Read(ref _outSocket);
                    if (s != null)
                    {
                        PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s);
                    }
                }
            }

            private void BeginRecv(Socket sock, int gen, byte[] buf)
            {
                if (sock == null || Volatile.Read(ref _disposed) != 0 || !_owner._running || gen != Volatile.Read(ref _socketGen))
                {
                    ReturnUdpRecvBuffer(buf);
                    return;
                }
                EndPoint remoteEp = AnyIpv4EndPoint;
                try
                {
                    sock.BeginReceiveFrom(buf, 28, buf.Length - 28, SocketFlags.None, ref remoteEp, ar =>
                    {
                        SyncWorkerThreadAntiThrottle();
                        bool fatalError = false;
                        try
                        {
                            if (Volatile.Read(ref _disposed) != 0 || !_owner._running || gen != Volatile.Read(ref _socketGen))
                                return;
                            EndPoint srcEp = AnyIpv4EndPoint;
                            int n = sock.EndReceiveFrom(ar, ref srcEp);
                            Interlocked.Exchange(ref _rxErrors, 0);
                            var peer = srcEp as IPEndPoint;
                            if (n > 0 && peer != null && peer.AddressFamily == AddressFamily.InterNetwork)
                            {
                                long nowTicks = DateTime.UtcNow.Ticks;
                                Interlocked.Exchange(ref LastActivityTicks, nowTicks);
                                byte[] sb = peer.Address.GetAddressBytes();
                                uint remoteIp = ((uint)sb[0] << 24) | ((uint)sb[1] << 16) | ((uint)sb[2] << 8) | sb[3];
                                // Update voice flow health on ANY inbound UDP packet (tracking 8B pongs, >=12B SRTP/RTCP, and synthetic 74B rebind echoes separately!)
                                bool suppressInboundToTun = false;
                                if (!_owner._voiceFlows.IsEmpty)
                                {
                                    bool isPong8 = PacketDesyncCodec.IsDiscordKeepalivePing8B(buf, 28, n);
                                    bool isDisc74Resp = (n == 74 && buf[28] == 0x00 && buf[29] == 0x02 && buf[30] == 0x00 && buf[31] == 0x46);
                                    bool isSrtpOrRtcp = !isPong8 && !isDisc74Resp && n >= 12 && (buf[28] & 0xFF) >= 0x80;
                                    _owner.ObserveInboundTunUdpReplyDetailed(
                                        Key.SrcPort, (ushort)peer.Port, remoteIp, nowTicks,
                                        isPong8, isSrtpOrRtcp, isDisc74Resp, out suppressInboundToTun);
                                }
                                if (suppressInboundToTun)
                                {
                                    // Suppress synthetic 74B IP-Discovery echo generated by SSRC rebind replay so Discord.exe never glitches
                                    return;
                                }
                                int totalLen = 28 + n;
                                if (totalLen <= 65535)
                                {
                                    buf[0] = 0x45;
                                    buf[1] = 0x00;
                                    PacketDesyncCodec.WriteUInt16Be(buf, 2, (ushort)totalLen);
                                    PacketDesyncCodec.WriteUInt16Be(buf, 4, (ushort)(peer.Port ^ Key.SrcPort));
                                    buf[6] = 0x40; buf[7] = 0x00;
                                    buf[8] = 64;
                                    buf[9] = 17;
                                    buf[10] = 0; buf[11] = 0;
                                    PacketDesyncCodec.WriteUInt32Be(buf, 12, remoteIp);
                                    PacketDesyncCodec.WriteUInt32Be(buf, 16, Key.OrigSrcIp);
                                    PacketDesyncCodec.WriteUInt16Be(buf, 20, (ushort)peer.Port);
                                    PacketDesyncCodec.WriteUInt16Be(buf, 22, Key.SrcPort);
                                    PacketDesyncCodec.WriteUInt16Be(buf, 24, (ushort)(8 + n));
                                    buf[26] = 0; buf[27] = 0;
                                    PacketDesyncCodec.UpdateChecksums(buf, totalLen);
                                    _owner.WriteHighPriorityPacketToTun(buf, totalLen);
                                }
                            }
                        }
                        catch (ObjectDisposedException)
                        {
                            if (gen == Volatile.Read(ref _socketGen))
                                fatalError = true;
                        }
                        catch (SocketException se)
                        {
                            if (gen != Volatile.Read(ref _socketGen))
                                return;
                            if (se.SocketErrorCode == SocketError.NotSocket ||
                                se.SocketErrorCode == SocketError.Shutdown ||
                                se.SocketErrorCode == SocketError.OperationAborted ||
                                se.SocketErrorCode == SocketError.Interrupted ||
                                Interlocked.Increment(ref _rxErrors) >= 8)
                            {
                                fatalError = true;
                            }
                        }
                        catch
                        {
                            if (gen == Volatile.Read(ref _socketGen) && Interlocked.Increment(ref _rxErrors) >= 8)
                                fatalError = true;
                        }
                        finally
                        {
                            if (gen != Volatile.Read(ref _socketGen))
                            {
                                // Socket intentionally rotated; return retired buffer
                                ReturnUdpRecvBuffer(buf);
                            }
                            else if (fatalError)
                            {
                                ReturnUdpRecvBuffer(buf);
                                Dispose();
                            }
                            else if (Volatile.Read(ref _disposed) == 0 && _owner._running)
                            {
                                BeginRecv(sock, gen, buf);
                            }
                            else
                            {
                                ReturnUdpRecvBuffer(buf);
                            }
                        }
                    }, null);
                }
                catch
                {
                    ReturnUdpRecvBuffer(buf);
                    if (gen == Volatile.Read(ref _socketGen))
                    {
                        Dispose();
                    }
                }
            }

            public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
                Interlocked.Increment(ref _socketGen);
                try
                {
                    UdpRelaySession cur;
                    if (_owner._udpSessions.TryGetValue(Key, out cur) && ReferenceEquals(cur, this))
                    {
                        _owner._udpSessions.TryRemove(Key, out cur);
                    }
                }
                catch { }
                Socket s = Interlocked.Exchange(ref _outSocket, null);
                try { s?.Close(); } catch { }
            }
        }

        private IntPtr _adapter = IntPtr.Zero;
        private IntPtr _session = IntPtr.Zero;
        private IntPtr _stopEvent = IntPtr.Zero;
        private ulong _adapterLuid;
        private uint _adapterIfIndex;
        private Thread _rxThread;
        private Timer _cleanupTimer;
        private readonly object _cleanupTimerLock = new object();
        private int _cleanupTimerArmed;
        private int _cleanupTimerIntervalMs;
        private long _lastSlowCleanupTicks;
        private int _cleanupInFlight;
        private Timer _networkChangeTimer;
        private Timer _resumeRetryTimer1;
        private Timer _resumeRetryTimer2;
        private int _lastPhysicalIfIndex;
        private IPAddress _lastPhysicalDnsForChange;
        private UserspaceTcpStack _tcpStack;
        private volatile bool _running;
        private bool _poolOwned;
        private int _networkEventsSubscribed;
        private string _lastNetworkFingerprint;
        private readonly object _lifecycleLock = new object();
        private readonly object _tunSendLock = new object();
        private readonly object _tunBulkLock = new object();
        private readonly object _tunHighPrioGate = new object();
        private int _tunHighPrioPending;
        private readonly object _networkChangeLock = new object();
        private readonly object _dynamicRouteLock = new object();
        private readonly byte[] _rstScratch = new byte[128];
        private readonly byte[] _quicVnScratch = new byte[256];
        private readonly byte[] _dnsReplyScratch = new byte[4096];
        private int _pendingTunDnsDohQueries;
        private int _pendingTunDnsPhysicalQueries;
        private long _tunDnsHandledCount;
        internal const int MaxConcurrentTlsRaceLegs = 48;
        internal const int ReservedGgcTlsRaceLegs = 16;
        internal const int MaxBackgroundTlsRaceLegs = MaxConcurrentTlsRaceLegs - ReservedGgcTlsRaceLegs; // 32 background + 16 reserved GGC (safely below MinThreads=64)
        internal const int WintunRingFullMaxRetries = 64;
        private static int _tlsRaceLegsActive;
        private static long _tlsRaceInlineFallbacks;
        internal static int ActiveTlsRaceLegsForTest => Volatile.Read(ref _tlsRaceLegsActive);
        internal static long TlsRaceInlineFallbacksForTest => Interlocked.Read(ref _tlsRaceInlineFallbacks);

        internal static bool TryAcquireTlsRaceLegSlot(bool isPriorityGgc = false)
        {
            int limit = isPriorityGgc ? MaxConcurrentTlsRaceLegs : MaxBackgroundTlsRaceLegs;
            while (true)
            {
                int cur = Volatile.Read(ref _tlsRaceLegsActive);
                if (cur >= limit) return false;
                if (Interlocked.CompareExchange(ref _tlsRaceLegsActive, cur + 1, cur) == cur)
                    return true;
            }
        }

        internal static void ReleaseTlsRaceLegSlot()
        {
            while (true)
            {
                int cur = Volatile.Read(ref _tlsRaceLegsActive);
                if (cur <= 0) return;
                if (Interlocked.CompareExchange(ref _tlsRaceLegsActive, cur - 1, cur) == cur)
                    return;
            }
        }

        private int _ggcBridgesAwaitingRemoteCount;
        private long _lastYoutubeOrGgcActivityTicks;
        private long _backgroundDeadGgcProbesTriggered;
        private volatile bool _nrptInstalledByUs;
        private volatile bool _vpnPausedRoutes;
        private volatile IPAddress _cachedPhysicalDnsServer;
        internal bool IsVpnSymbiosisPaused => _vpnPausedRoutes;
        private ProcessPriorityClass _savedProcessPriority = ProcessPriorityClass.Normal;
        private bool _elevatedProcessPriority;
        private volatile bool _awsGameLiftRoutesInstalled;

        internal Func<string, int, bool> TcpProbeOverrideForTest { get; set; }
        internal Func<string, IPAddress[]> DohProbeOverrideForTest { get; set; }
        internal Func<uint, bool> BackgroundDeadGgcProbeOverrideForTest { get; set; }
        internal Action<TunTcpStream, uint, ushort, string, byte[]> LazyYoutubeUpgradeHandlerOverrideForTest { get; set; }
        public long TunDnsHandledCount => Interlocked.Read(ref _tunDnsHandledCount);
        internal long BackgroundDeadGgcProbesTriggered => Interlocked.Read(ref _backgroundDeadGgcProbesTriggered);

        private readonly ConcurrentDictionary<UdpNatKey, UdpRelaySession> _udpSessions =
            new ConcurrentDictionary<UdpNatKey, UdpRelaySession>();
        private readonly ConcurrentDictionary<ulong, VoiceFlowState> _voiceFlows =
            new ConcurrentDictionary<ulong, VoiceFlowState>();
        private readonly ConcurrentDictionary<ulong, GameUdpFlowState> _gameUdpFlows =
            new ConcurrentDictionary<ulong, GameUdpFlowState>();
        private readonly ConcurrentDictionary<uint, long> _dynamicDiscordVoiceIps =
            new ConcurrentDictionary<uint, long>();
        private readonly Dictionary<uint, DynamicRouteEntry> _dynamicRoutes =
            new Dictionary<uint, DynamicRouteEntry>(64);
        private readonly ConcurrentDictionary<uint, HostHintEntry> _hostHintByIp =
            new ConcurrentDictionary<uint, HostHintEntry>();
        private readonly ConcurrentDictionary<string, TunStrategyEntry> _wintunStrategyCache =
            new ConcurrentDictionary<string, TunStrategyEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, long> _singleRecordOnlyHosts =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<uint, Dead443GgcEntry> _dead443GgcIps =
            new ConcurrentDictionary<uint, Dead443GgcEntry>();
        private static readonly long LocalGgcClusterLiveTtlTicks = TimeSpan.FromMinutes(5).Ticks;
        private readonly ConcurrentDictionary<string, ConcurrentDictionary<uint, long>> _liveLocalGgcClusterIps =
            new ConcurrentDictionary<string, ConcurrentDictionary<uint, long>>(StringComparer.OrdinalIgnoreCase);
        private int _localGgcSiblingRr;
        private sealed class LocalIspGgcStallEntry
        {
            public long LastStallTicks;
            public int StallCount;
        }
        private readonly ConcurrentDictionary<uint, LocalIspGgcStallEntry> _localIspGgcLastStallTicks =
            new ConcurrentDictionary<uint, LocalIspGgcStallEntry>();
        private readonly ConcurrentDictionary<string, long> _dead443ClusterParentKeys =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<uint, byte> _backgroundDeadGgcProbesInFlight =
            new ConcurrentDictionary<uint, byte>();
        private readonly ConcurrentDictionary<uint, GgcRaceFailureState> _ggcRaceFailureStreaks =
            new ConcurrentDictionary<uint, GgcRaceFailureState>();
        private readonly ConcurrentDictionary<string, MidStreamThrottleStrikeState> _midStreamThrottleStrikes =
            new ConcurrentDictionary<string, MidStreamThrottleStrikeState>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<int, TunAsyncTcpBridge> _activeBridges =
            new ConcurrentDictionary<int, TunAsyncTcpBridge>();
        private readonly ConcurrentDictionary<uint, long> _knownDynamicRouteExpiry =
            new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentQueue<PendingDynamicRouteWork> _pendingDynamicRouteQueue =
            new ConcurrentQueue<PendingDynamicRouteWork>();
        private int _dynamicRouteWorkerRunning;
        private int _nextBridgeId;

        private sealed class PendingDynamicRouteWork
        {
            public readonly string Host;
            public readonly IPAddress[] Ips;
            public readonly bool IsDiscordMedia;

            public PendingDynamicRouteWork(string host, IPAddress[] ips, bool isDiscordMedia)
            {
                Host = host;
                Ips = ips;
                IsDiscordMedia = isDiscordMedia;
            }
        }

        internal Func<long> UtcNowTicksOverrideForTest { get; set; }
        internal Func<uint, bool> RouteAddOverrideForTest { get; set; }
        internal Action<uint> RouteDeleteOverrideForTest { get; set; }
        internal int MaxDynamicForeignRoutesForTest { get; set; }

        public bool IsRunning => _running;
        public string ActivePhysicalInterfaceName => PhysicalInterfaceRouter.ActivePhysicalInterfaceName;
        public int ActiveUdpSessions => _udpSessions.Count;
        public int ActiveUdpSessionCount => _udpSessions.Count;
        public int ActiveBridgeCount => _activeBridges.Count;
        public int ActiveTcpFlows => _tcpStack != null ? _tcpStack.ActiveFlowCount : 0;
        public int DynamicForeignRouteCount { get { lock (_dynamicRouteLock) return _dynamicRoutes.Count; } }
        public int DynamicRouteCount { get { lock (_dynamicRouteLock) return _dynamicRoutes.Count; } }
        public int DynamicVoiceRouteCount => DynamicForeignRouteCount;

        public event Action<string> OnLogEvent;

        public static void CleanupStaleAdapterIfPresent()
        {
            CleanupStaleNrptRulesIfPresent();
            string ignoredPath, ignoredErr;
            if (!WintunNative.EnsureNativeLoaded(out ignoredPath, out ignoredErr)) return;
            try
            {
                IntPtr stale = WintunNative.WintunOpenAdapter(AdapterName);
                if (stale != IntPtr.Zero)
                {
                    try
                    {
                        ulong staleLuid;
                        WintunNative.WintunGetAdapterLUID(stale, out staleLuid);
                        if (staleLuid != 0)
                        {
                            WintunNative.MIB_IPINTERFACE_ROW ifRow;
                            WintunNative.InitializeIpInterfaceEntry(out ifRow);
                            ifRow.Family = WintunNative.AfInet;
                            ifRow.InterfaceLuid = staleLuid;
                            if (WintunNative.GetIpInterfaceEntry(ref ifRow) == 0 && ifRow.InterfaceIndex != 0)
                            {
                                DeleteAllStaticRoutes(staleLuid, ifRow.InterfaceIndex);
                            }
                            else
                            {
                                WintunNative.DeleteAllRoutesForInterface(staleLuid, 0);
                            }
                        }
                    }
                    catch { }
                    WintunNative.WintunCloseAdapter(stale);
                    Thread.Sleep(50);
                }
            }
            catch { }
        }

        [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache", SetLastError = true)]
        private static extern bool NativeDnsFlushResolverCache();

        private static void FlushWindowsDnsCacheSafe()
        {
            try { NativeDnsFlushResolverCache(); } catch { }
        }

        internal static bool InstallScopedWintunDnsNrptRule()
        {
            return InstallScopedWintunDnsNrptRule(null);
        }

        internal static bool InstallScopedWintunDnsNrptRule(IPAddress physicalDnsOverride)
        {
            try
            {
                bool useTestHive = !string.IsNullOrEmpty(NrptPolicyRootOverrideForTest);
                RegistryKey rootHive = useTestHive ? Registry.CurrentUser : Registry.LocalMachine;
                string rootPath = useTestHive ? NrptPolicyRootOverrideForTest : DefaultNrptPolicyRoot;
                string dohServers = TunnelDnsIpv4String;

                // Rule 1: Priority scoped blocked/game namespaces -> in-TUN DoH ONLY (zero plaintext UDP:53 failover!)
                using (RegistryKey key = rootHive.CreateSubKey(rootPath + "\\" + NrptRuleGuid))
                {
                    if (key == null) { RemoveScopedWintunDnsNrptRule(); return false; }
                    key.SetValue("Version", 2, RegistryValueKind.DWord);
                    key.SetValue("ConfigOptions", 8, RegistryValueKind.DWord);
                    key.SetValue("GenericDNSServers", dohServers, RegistryValueKind.String);
                    key.SetValue("Name", WintunNrptNamespaces, RegistryValueKind.MultiString);
                    key.SetValue("DisplayName", "NetPulse Wintun DoH DNS", RegistryValueKind.String);
                    key.SetValue("Comment", NrptRuleComment, RegistryValueKind.String);
                    key.SetValue("IPSECCARestriction", "", RegistryValueKind.String);
                }

                // Rule 2: Universal catch-all (".") -> in-TUN DoH ONLY (10.254.254.1) so Windows Dnscache never races plaintext UDP:53!
                using (RegistryKey catchAllKey = rootHive.CreateSubKey(rootPath + "\\" + NrptUniversalCatchAllGuid))
                {
                    if (catchAllKey == null) { RemoveScopedWintunDnsNrptRule(); return false; }
                    catchAllKey.SetValue("Version", 2, RegistryValueKind.DWord);
                    catchAllKey.SetValue("ConfigOptions", 8, RegistryValueKind.DWord);
                    catchAllKey.SetValue("GenericDNSServers", dohServers, RegistryValueKind.String);
                    catchAllKey.SetValue("Name", new string[] { "." }, RegistryValueKind.MultiString);
                    catchAllKey.SetValue("DisplayName", "NetPulse Wintun Universal DoH DNS", RegistryValueKind.String);
                    catchAllKey.SetValue("Comment", NrptRuleComment, RegistryValueKind.String);
                    catchAllKey.SetValue("IPSECCARestriction", "", RegistryValueKind.String);
                }

                // Rule 3: Higher-specificity longest-suffix direct bypass exclusions (.ru/LAN/NCSI/banks -> physical router DNS)
                IPAddress physDns = physicalDnsOverride ?? PhysicalInterfaceRouter.FindPhysicalIpv4DnsServer();
                string directServers = (physDns != null && physDns.AddressFamily == AddressFamily.InterNetwork &&
                                        !IPAddress.IsLoopback(physDns) && !physDns.Equals(IPAddress.Any))
                    ? physDns.ToString()
                    : "1.1.1.1;8.8.8.8";
                using (RegistryKey bypassKey = rootHive.CreateSubKey(rootPath + "\\" + NrptBypassExclusionsGuid))
                {
                    if (bypassKey == null) { RemoveScopedWintunDnsNrptRule(); return false; }
                    bypassKey.SetValue("Version", 2, RegistryValueKind.DWord);
                    bypassKey.SetValue("ConfigOptions", 8, RegistryValueKind.DWord);
                    bypassKey.SetValue("GenericDNSServers", directServers, RegistryValueKind.String);
                    bypassKey.SetValue("Name", WintunNrptDirectBypassNamespaces, RegistryValueKind.MultiString);
                    bypassKey.SetValue("DisplayName", "NetPulse Wintun Direct Bypass DNS", RegistryValueKind.String);
                    bypassKey.SetValue("Comment", NrptRuleComment, RegistryValueKind.String);
                    bypassKey.SetValue("IPSECCARestriction", "", RegistryValueKind.String);
                }

                if (!useTestHive)
                {
                    FlushWindowsDnsCacheSafe();
                }

                return true;
            }
            catch
            {
                try { RemoveScopedWintunDnsNrptRule(); } catch { }
                return false;
            }
        }

        internal static void RemoveScopedWintunDnsNrptRule()
        {
            try
            {
                bool useTestHive = !string.IsNullOrEmpty(NrptPolicyRootOverrideForTest);
                RegistryKey rootHive = useTestHive ? Registry.CurrentUser : Registry.LocalMachine;
                string rootPath = useTestHive ? NrptPolicyRootOverrideForTest : DefaultNrptPolicyRoot;
                using (RegistryKey parent = rootHive.OpenSubKey(rootPath, true))
                {
                    if (parent != null)
                    {
                        try { parent.DeleteSubKeyTree(NrptRuleGuid, false); } catch { }
                        try { parent.DeleteSubKeyTree(NrptUniversalCatchAllGuid, false); } catch { }
                        try { parent.DeleteSubKeyTree(NrptBypassExclusionsGuid, false); } catch { }
                    }
                }
                if (!useTestHive)
                {
                    FlushWindowsDnsCacheSafe();
                }
            }
            catch { }
        }

        public static void CleanupStaleNrptRulesIfPresent()
        {
            if (IsAnyInstanceRunning && string.IsNullOrEmpty(NrptPolicyRootOverrideForTest))
                return;
            RemoveScopedWintunDnsNrptRule();
        }

        internal static void DeleteAllStaticRoutes(ulong luid, uint ifIdx)
        {
            if (luid == 0 && ifIdx == 0) return;
            try
            {
                WintunNative.DeleteAllRoutesForInterface(luid, ifIdx);
            }
            catch { }
            if (luid == 0 || ifIdx == 0) return;
            for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
            {
                SplitRoutePrefix r = StaticSplitRoutesV4[i];
                DeleteSplitRouteV4(luid, ifIdx, r.NetworkHostOrder, r.PrefixLength);
            }
            for (int i = 0; i < TelegramIpv6Prefixes.Length; i++)
            {
                DeleteSplitRouteV6(luid, ifIdx, TelegramIpv6Prefixes[i].Key, TelegramIpv6Prefixes[i].Value);
            }
        }

        private static void DeleteSplitRouteV6(ulong luid, uint ifIdx, byte[] prefix16, byte prefixLen)
        {
            if (luid == 0 || ifIdx == 0 || prefix16 == null || prefix16.Length != 16) return;
            try
            {
                WintunNative.MIB_IPFORWARD_ROW2 row;
                WintunNative.InitializeIpForwardEntry(out row);
                row.InterfaceLuid = luid;
                row.InterfaceIndex = ifIdx;
                row.DestinationPrefix.Prefix.SetIPv6(prefix16);
                row.DestinationPrefix.PrefixLength = prefixLen;
                row.NextHop.SetIPv6(new byte[16]);
                row.Metric = PoliteRouteMetric;
                row.Protocol = WintunNative.MibIpProtoNetMgmt;
                WintunNative.DeleteIpForwardEntry2(ref row);
            }
            catch { }
        }

        public static bool ShouldEmitVoiceDecoyOnPacket(byte[] buf, int off, int plen, uint dstIpHostOrder, ushort dstPort, bool isLearnedDiscordIp)
        {
            if (buf == null || off < 0 || plen <= 0 || off + plen > buf.Length) return false;
            if (dstPort < 1024 || dstPort == 1900 || dstPort == 5353 || dstPort == 15000) return false;
            if (PacketDesyncCodec.IsKnownGameUdpPort(dstPort) || WinDivertEngine.IsStandardNonDiscordGameUdpPort(dstPort)) return false;
            if (!IsPublicUnicastHostOrderIPv4(dstIpHostOrder)) return false;
            if (IsDomesticRussianKnownIpv4(dstIpHostOrder)) return false;

            bool isRtpMedia = (buf[off] & 0xFF) >= 0x80;
            if (isRtpMedia) return false;

            bool isDiscordDisc = PacketDesyncCodec.IsDiscordIpDiscovery(buf, off, plen, dstPort);
            bool isConfirmedDiscordEndpoint = isDiscordDisc ||
                isLearnedDiscordIp ||
                PacketDesyncCodec.IsDiscordVoiceRangeIPv4(dstIpHostOrder, dstPort) ||
                PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(dstIpHostOrder, dstPort);

            // Gate voice decoys strictly to confirmed Discord endpoints — never flood arbitrary game/WebRTC/P2P STUN or DTLS!
            if (!isConfirmedDiscordEndpoint)
                return false;

            bool isStunOrDtls = !isDiscordDisc &&
                (PacketDesyncCodec.IsStunPacket(buf, off, plen) || PacketDesyncCodec.IsDtlsHandshake(buf, off, plen));

            return isDiscordDisc || isStunOrDtls;
        }

        public static bool ShouldTrackVoiceKeepalivePing8B(
            byte[] buf, int off, int plen, uint dstIpHostOrder, ushort dstPort, bool isLearnedOrTrackedDiscordFlow)
        {
            if (!PacketDesyncCodec.IsDiscordKeepalivePing8B(buf, off, plen)) return false;
            if (dstPort < 1024 || dstPort == 1900 || dstPort == 5353 || dstPort == 15000) return false;
            if (PacketDesyncCodec.IsKnownGameUdpPort(dstPort) || WinDivertEngine.IsStandardNonDiscordGameUdpPort(dstPort)) return false;
            if (!IsPublicUnicastHostOrderIPv4(dstIpHostOrder)) return false;
            if (IsDomesticRussianKnownIpv4(dstIpHostOrder)) return false;
            return isLearnedOrTrackedDiscordFlow ||
                   PacketDesyncCodec.IsDiscordVoiceRangeIPv4(dstIpHostOrder, dstPort) ||
                   PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(dstIpHostOrder, dstPort);
        }

        public static bool ShouldEmitGameUdpAntiThrottle(
            byte[] buf, int off, int plen, uint dstIpHostOrder, ushort dstPort,
            int handshakeCount, bool burstAlreadySent, bool ispThrottlingDetected,
            bool vpnSymbiosisActive = false)
        {
            if (buf == null || off < 0 || plen <= 0 || off + plen > buf.Length) return false;
            if (dstPort < 1024 || dstPort == 5353) return false;
            if (!IsPublicUnicastHostOrderIPv4(dstIpHostOrder)) return false;
            if (PacketDesyncCodec.IsDiscordVoiceRangeIPv4(dstIpHostOrder, dstPort)) return false;
            if (vpnSymbiosisActive || !ispThrottlingDetected) return false;

            bool isGameHandshake =
                PacketDesyncCodec.IsRakNetGameHandshake(buf, off, plen) ||
                PacketDesyncCodec.IsStunPacket(buf, off, plen) ||
                PacketDesyncCodec.IsDtlsHandshake(buf, off, plen);
            if (!isGameHandshake) return false;
            if (burstAlreadySent || handshakeCount < 1 || handshakeCount > 3) return false;

            return true;
        }

        private static bool IsPublicUnicastHostOrderIPv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFF;
            uint b1 = (ip >> 16) & 0xFF;
            if (b0 == 0 || b0 == 10 || b0 == 127) return false;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return false;
            if (b0 == 169 && b1 == 254) return false;
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return false;
            if (b0 == 192 && b1 == 168) return false;
            if (b0 >= 224) return false;
            return true;
        }

        internal static bool IsRobloxSubnetIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            return b0 == 128u && b1 == 116u;
        }

        public static bool IsDomesticRussianKnownIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFF;
            uint b1 = (ip >> 16) & 0xFF;
            uint b2 = (ip >> 8) & 0xFF;
            // Yandex & Yandex Cloud
            if (b0 == 77 && b1 == 88) return true;
            if (b0 == 213 && b1 == 180 && b2 >= 192) return true;
            if (b0 == 5 && b1 == 255 && b2 >= 192) return true;
            if (b0 == 87 && b1 == 250 && b2 >= 224) return true;
            if (b0 == 93 && b1 == 158 && b2 >= 128 && b2 <= 191) return true;
            if (b0 == 89 && b1 == 169) return true;
            if (b0 == 130 && b1 == 193 && b2 >= 32 && b2 <= 63) return true;
            // VK / Mail.ru / Selectel RU
            if (b0 == 87 && b1 == 240 && b2 >= 128 && b2 <= 191) return true;
            if (b0 == 95 && b1 == 142 && b2 >= 192 && b2 <= 207) return true;
            if (b0 == 93 && b1 == 186 && b2 >= 224 && b2 <= 239) return true;
            if (b0 == 95 && b1 == 213) return true;
            // Gosuslugi / Russian banks & domestic infrastructure
            if (b0 == 109 && b1 == 207 && b2 <= 15) return true;
            if (b0 == 194 && b1 == 186) return true;
            if (b0 == 195 && b1 == 208) return true;
            if (b0 == 185 && b1 == 157 && b2 >= 96 && b2 <= 99) return true;
            return false;
        }

        public static bool IsSafeForTunRoute(uint ipHostOrder)
        {
            if (!IsPublicUnicastHostOrderIPv4(ipHostOrder)) return false;
            uint b0 = (ipHostOrder >> 24) & 0xFF;
            uint b1 = (ipHostOrder >> 16) & 0xFF;
            if (b0 == 25 || b0 == 26) return false;                    // Hamachi / Radmin VPN
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return false;     // Clash / Sing-box Fake-IP
            if (WinDivertEngine.IsExcludedDoHIpv4(ipHostOrder)) return false;
            if (IsDomesticRussianKnownIpv4(ipHostOrder)) return false;
            if (DohResolver.IsCachedDomesticOrGameIpv4Fast(ipHostOrder, false)) return false;
            return true;
        }

        private bool IsCoveredByActiveStaticSplitRoute(uint ipHostOrder)
        {
            bool includeAwsGame = _awsGameLiftRoutesInstalled;
            for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
            {
                SplitRoutePrefix r = StaticSplitRoutesV4[i];
                if (!ShouldInstallStaticRouteOnBoot(r, true, includeAwsGame)) continue;
                if (r.PrefixLength == 0 || r.PrefixLength > 32) continue;
                uint mask = r.PrefixLength == 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - r.PrefixLength));
                if ((ipHostOrder & mask) == (r.NetworkHostOrder & mask))
                    return true;
            }
            return false;
        }

        public static bool IsCoveredByStaticSplitRoute(uint ipHostOrder)
        {
            for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
            {
                SplitRoutePrefix r = StaticSplitRoutesV4[i];
                if (r.PrefixLength == 0 || r.PrefixLength > 32) continue;
                uint mask = r.PrefixLength == 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - r.PrefixLength));
                if ((ipHostOrder & mask) == (r.NetworkHostOrder & mask))
                    return true;
            }
            return false;
        }

        public static bool IsNcsiOrConnectivityCheckDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            return h == "msftconnecttest.com" || h.EndsWith(".msftconnecttest.com", StringComparison.Ordinal) ||
                   h == "msftncsi.com" || h.EndsWith(".msftncsi.com", StringComparison.Ordinal) ||
                   h == "connectivitycheck.gstatic.com" || h == "clients3.google.com" ||
                   h == "captive.apple.com" || h == "detectportal.firefox.com" ||
                   h == "nmcheck.gnome.org";
        }

        internal static TunTcpHandlingMode ClassifyTunTcpMode(string sni, bool fullTunnelVpnActive)
        {
            if (fullTunnelVpnActive)
                return TunTcpHandlingMode.DirectPassthrough;
            if (!string.IsNullOrEmpty(sni))
            {
                if (PacketDesyncCodec.IsPureDomesticDomain(sni) || IsNcsiOrConnectivityCheckDomain(sni))
                    return TunTcpHandlingMode.DirectPassthrough;
                if (PacketDesyncCodec.IsAntiCheatDomain(sni))
                    return TunTcpHandlingMode.RfcSafeAntiCheatSplit;
                if (PacketDesyncCodec.IsPassthroughGameDomain(sni))
                    return TunTcpHandlingMode.RfcSafeGameSplit;
                if (PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(sni))
                    return TunTcpHandlingMode.YoutubeShortsOobSplit;
            }
            return TunTcpHandlingMode.AdaptiveForeignDesync;
        }

        public bool Start(out string error)
        {
            error = null;
            lock (_lifecycleLock)
            {
                if (_running) return true;

                // v2.4.0: Synchronously seed IPv6 connectivity state (<2ms, zero network I/O) before any DNS lookup can leak AAAA.
                DohResolver.SeedIpv6ConnectivityFast();

                if (!WinDivertNative.IsAdministrator())
                {
                    error = "Требуются права администратора для создания адаптера Wintun.";
                    return false;
                }

                string dllPath;
                if (!WintunNative.EnsureNativeLoaded(out dllPath, out error))
                {
                    return false;
                }

                // v6.5 VPN Symbiosis: skip Wintun ONLY when a full-tunnel 3rd-party VPN owns the default route.
                // Split-tunnel / overlay VPNs (Radmin, Hamachi, Tailscale, ZeroTier, split WireGuard/Hiddify) coexist seamlessly!
                NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow();
                var vpnSnap = NetworkAccelerator.GetVpnSymbiosisSnapshot();
                if (vpnSnap.FullTunnelVpnActive)
                {
                    error = "Активен полнотуннельный VPN (" + vpnSnap.ActiveVpnName + ") — синхронизация в режиме пропуска без конфликтов.";
                    return false;
                }

                int physV4, physV6;
                string physName;
                if (!PhysicalInterfaceRouter.FindPhysicalInternetInterface(out physV4, out physV6, out physName))
                {
                    error = "Не найден активный физический сетевой адаптер с шлюзом интернета.";
                    return false;
                }
                PhysicalInterfaceRouter.SetActivePhysicalInterface(physV4, physV6, physName);

                CleanupStaleAdapterIfPresent();

                Guid g = AdapterGuid;
                IntPtr adapter = WintunNative.WintunCreateAdapter(AdapterName, TunnelType, ref g);
                if (adapter == IntPtr.Zero)
                {
                    Thread.Sleep(150);
                    CleanupStaleAdapterIfPresent();
                    g = AdapterGuid;
                    adapter = WintunNative.WintunCreateAdapter(AdapterName, TunnelType, ref g);
                }
                if (adapter == IntPtr.Zero)
                {
                    int winErr = Marshal.GetLastWin32Error();
                    PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                    error = "WintunCreateAdapter error " + winErr;
                    return false;
                }

                ulong luid;
                WintunNative.WintunGetAdapterLUID(adapter, out luid);
                uint ifIdx = 0;

                try
                {
                    if (!ConfigureAdapterIpAndRoutes(luid, out ifIdx, out error))
                    {
                        DeleteAllStaticRoutes(luid, ifIdx);
                        WintunNative.WintunCloseAdapter(adapter);
                        PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                        return false;
                    }

                    IntPtr session = WintunNative.WintunStartSession(adapter, WintunRingCapacity);
                    if (session == IntPtr.Zero)
                    {
                        int sErr = Marshal.GetLastWin32Error();
                        DeleteAllStaticRoutes(luid, ifIdx);
                        WintunNative.WintunCloseAdapter(adapter);
                        PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                        error = "WintunStartSession error " + sErr;
                        return false;
                    }

                    IntPtr stopEvt = WintunNative.CreateEventW(IntPtr.Zero, true, false, null);
                    if (stopEvt == IntPtr.Zero)
                    {
                        WintunNative.WintunEndSession(session);
                        DeleteAllStaticRoutes(luid, ifIdx);
                        WintunNative.WintunCloseAdapter(adapter);
                        PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                        error = "CreateEventW failed";
                        return false;
                    }

                    _adapter = adapter;
                    _adapterLuid = luid;
                    _adapterIfIndex = ifIdx;
                    _session = session;
                    _stopEvent = stopEvt;
                    _cachedPhysicalDnsServer = PhysicalInterfaceRouter.FindPhysicalIpv4DnsServer();

                    _tcpStack = new UserspaceTcpStack(
                        TunnelIpv4HostOrder,
                        WritePacketToTun,
                        HandleAcceptedTcpStream,
                        Log,
                        _tunMtu,
                        WritePacketsBatchToTun);

                    TelegramWssFront.PrewarmedWsPool.AcquireOwner();
                    _poolOwned = true;

                    _lastNetworkFingerprint = DohResolver.GetActiveNetworkFingerprint();
                    lock (_networkChangeLock)
                    {
                        _lastPhysicalIfIndex = physV4;
                        _lastPhysicalDnsForChange = _cachedPhysicalDnsServer;
                    }
                    LoadPersistedDead443GlobalGgcIps();
                    _running = true;
                    Interlocked.Increment(ref _runningInstanceCount);

                    // Subscribe BEFORE DohResolver.StartBackgroundPreWarm() so zero early pre-warmed IPs miss /32 injection!
                    DohResolver.OnForeignIpsResolved += OnForeignDomainResolved;
                    DohResolver.OnDiscordAddressesResolved += OnDiscordDomainResolved;
                    DohResolver.OnBlockedGameAddressesResolved += OnBlockedGameDomainResolved;
                    WinDivertEngine.OnIspGameThrottlingDetected += SyncExistingBlockedGameRoutes;
                    SubscribeNetworkEvents();
                    DohResolver.StartBackgroundPreWarm();

                    Interlocked.Exchange(ref _cleanupTimerArmed, 0);
                    Volatile.Write(ref _cleanupTimerIntervalMs, 0);
                    Interlocked.Exchange(ref _lastSlowCleanupTicks, 0);
                    _cleanupTimer = new Timer(delegate(object state) { try { SweepUdpAndVoiceState(); } catch { } }, null, Timeout.Infinite, Timeout.Infinite);
                    try
                    {
                        using (var proc = Process.GetCurrentProcess())
                        {
                            ProcessPriorityClass curPrio = proc.PriorityClass;
                            if (curPrio != ProcessPriorityClass.AboveNormal &&
                                curPrio != ProcessPriorityClass.High &&
                                curPrio != ProcessPriorityClass.RealTime)
                            {
                                _savedProcessPriority = curPrio;
                                proc.PriorityClass = ProcessPriorityClass.AboveNormal;
                                _elevatedProcessPriority = true;
                            }
                            else if (curPrio == ProcessPriorityClass.High)
                            {
                                _savedProcessPriority = ProcessPriorityClass.Normal;
                                proc.PriorityClass = ProcessPriorityClass.AboveNormal;
                                _elevatedProcessPriority = true;
                            }
                        }
                    }
                    catch { }
                    NetworkAccelerator.ApplyProcessAntiThrottle();

                    // Start RxLoop & Universal 3-Rule NRPT IMMEDIATELY (<150ms handoff!) before bulk route seeding
                    // so DBD/EAC/Vanguard game launch never experiences a pause or DNS blackout!
                    _rxThread = new Thread(RxLoop)
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.AboveNormal,
                        Name = "NetPulse-Wintun-Rx"
                    };
                    _rxThread.Start();

                    if (InstallScopedWintunDnsNrptRule(_cachedPhysicalDnsServer))
                    {
                        _nrptInstalledByUs = true;
                    }

                    // Synchronously pre-seed only critical cached GGC/Discord routes (<10ms), then hydrate full DoH cache off-thread!
                    SyncCriticalCachedRoutesFast();
                    if (DynamicForeignRouteCount > 0) EnsureCleanupTimerArmed();
                    Task.Run(() =>
                    {
                        try
                        {
                            if (!_running) return;
                            SyncExistingForeignRoutesFromDohCache();
                            if (WinDivertEngine.IspGameThrottlingDetected)
                            {
                                SyncExistingBlockedGameRoutes();
                            }
                            WinDivertEngine.StartBackgroundGameIspProbe(Log);
                        }
                        catch { }
                    });

                    Log("Wintun Full-Parity активен (" + physName + " if=" + physV4 + " · DoH DNS " + TunnelDnsIpv4String + " · YouTube/Shorts/Discord/Telegram/Игры/Все сайты · Античит-совместим)");
                    return true;
                }
                catch (Exception ex)
                {
                    DohResolver.OnForeignIpsResolved -= OnForeignDomainResolved;
                    DohResolver.OnDiscordAddressesResolved -= OnDiscordDomainResolved;
                    DohResolver.OnBlockedGameAddressesResolved -= OnBlockedGameDomainResolved;
                    WinDivertEngine.OnIspGameThrottlingDetected -= SyncExistingBlockedGameRoutes;
                    UnsubscribeNetworkEvents();
                    if (_running)
                    {
                        _running = false;
                        Interlocked.Decrement(ref _runningInstanceCount);
                    }
                    try { RemoveScopedWintunDnsNrptRule(); } catch { }
                    _nrptInstalledByUs = false;
                    try { DeleteAllStaticRoutes(luid, ifIdx); } catch { }
                    try { WintunNative.WintunCloseAdapter(adapter); } catch { }
                    PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                    error = ex.Message;
                    return false;
                }
            }
        }

        /// <summary>
        /// Immediately verifies real post-start connectivity while Wintun is active:
        /// 1. Confirms physical NIC IP_UNICAST_IF uplink reaches 1.1.1.1/8.8.8.8:443 (zero routing loop).
        /// 2. Confirms unpoisoned DoH resolution for www.youtube.com returns valid public IPv4 (zero NXDOMAIN).
        /// Callers must call Stop() immediately on failure so ZERO orphaned routes or DNS rules remain.
        /// </summary>
        public bool VerifyLiveConnectivity(out string diagnostic, int timeoutMs = 2500)
        {
            diagnostic = "OK";
            Func<string, int, bool> tcpOverride = TcpProbeOverrideForTest;
            Func<string, IPAddress[]> dohOverride = DohProbeOverrideForTest;
            bool isMocked = (tcpOverride != null || dohOverride != null);

            if (!isMocked)
            {
                if (!_running || _adapterLuid == 0 || _adapterIfIndex == 0)
                {
                    diagnostic = "Wintun engine not running";
                    return false;
                }
                if (PhysicalInterfaceRouter.ActivePhysicalIpv4IfIndex <= 0)
                {
                    diagnostic = "PhysicalInterfaceRouter has no active physical NIC";
                    return false;
                }
            }

            int probeTimeout = Math.Max(800, Math.Min(4000, timeoutMs));
            bool tcpOk = false;
            string[] uplinkIps = new[] { "1.1.1.1", "8.8.8.8" };
            for (int i = 0; i < uplinkIps.Length && !tcpOk; i++)
            {
                if (tcpOverride != null)
                {
                    try { tcpOk = tcpOverride(uplinkIps[i], 443); } catch { tcpOk = false; }
                }
                else
                {
                    Socket s = DialPhysicalOutboundTcp(IPAddress.Parse(uplinkIps[i]), 443, probeTimeout / 2);
                    if (s != null)
                    {
                        tcpOk = true;
                        try { s.Close(); } catch { }
                    }
                }
            }
            if (!tcpOk)
            {
                diagnostic = "Physical NIC uplink TCP:443 check failed (1.1.1.1 / 8.8.8.8 unreachable)";
                return false;
            }

            IPAddress[] ytIps = null;
            try
            {
                ytIps = dohOverride != null
                    ? dohOverride("www.youtube.com")
                    : DohResolver.Resolve("www.youtube.com", probeTimeout);
            }
            catch { ytIps = null; }

            bool hasValidYtIp = false;
            if (ytIps != null)
            {
                for (int i = 0; i < ytIps.Length; i++)
                {
                    if (ytIps[i] != null && ytIps[i].AddressFamily == AddressFamily.InterNetwork && DohResolver.IsValidPublicUnicastIp(ytIps[i]))
                    {
                        hasValidYtIp = true;
                        break;
                    }
                }
            }
            if (!hasValidYtIp)
            {
                diagnostic = "DoH DNS self-check failed for www.youtube.com";
                return false;
            }

            diagnostic = "Physical uplink + DoH DNS OK";
            return true;
        }

        public void Stop()
        {
            lock (_lifecycleLock)
            {
                DohResolver.OnForeignIpsResolved -= OnForeignDomainResolved;
                DohResolver.OnDiscordAddressesResolved -= OnDiscordDomainResolved;
                DohResolver.OnBlockedGameAddressesResolved -= OnBlockedGameDomainResolved;
                WinDivertEngine.OnIspGameThrottlingDetected -= SyncExistingBlockedGameRoutes;
                UnsubscribeNetworkEvents();

                if (_nrptInstalledByUs)
                {
                    _nrptInstalledByUs = false;
                    RemoveScopedWintunDnsNrptRule();
                }

                if (!_running && _adapter == IntPtr.Zero && _session == IntPtr.Zero)
                {
                    return;
                }

                if (_running)
                {
                    _running = false;
                    Interlocked.Decrement(ref _runningInstanceCount);
                }
                Interlocked.Exchange(ref _cleanupTimerArmed, 0);
                Volatile.Write(ref _cleanupTimerIntervalMs, 0);
                PhysicalInterfaceRouter.ClearActivePhysicalInterface();

                if (_stopEvent != IntPtr.Zero)
                {
                    try { WintunNative.SetEvent(_stopEvent); } catch { }
                }

                if (_rxThread != null)
                {
                    try { _rxThread.Join(1500); } catch { }
                    _rxThread = null;
                }

                try
                {
                    if (_elevatedProcessPriority)
                    {
                        using (var proc = Process.GetCurrentProcess())
                        {
                            if (proc.PriorityClass == ProcessPriorityClass.High ||
                                proc.PriorityClass == ProcessPriorityClass.AboveNormal)
                                proc.PriorityClass = _savedProcessPriority;
                        }
                        _elevatedProcessPriority = false;
                    }
                }
                catch { }
                if (!WinDivertEngine.IsAnyInstanceRunning)
                {
                    NetworkAccelerator.RestoreProcessAntiThrottle();
                }
                _awsGameLiftRoutesInstalled = false;
                _vpnPausedRoutes = false;

                lock (_cleanupTimerLock)
                {
                    Volatile.Write(ref _cleanupTimerArmed, 0);
                    Volatile.Write(ref _cleanupTimerIntervalMs, 0);
                    try { if (_cleanupTimer != null) _cleanupTimer.Dispose(); } catch { }
                    _cleanupTimer = null;
                }

                foreach (var kv in _activeBridges)
                {
                    try { kv.Value.AbortBridge(); } catch { }
                }
                _activeBridges.Clear();

                PendingDynamicRouteWork ignoredRouteWork;
                while (_pendingDynamicRouteQueue.TryDequeue(out ignoredRouteWork)) { }
                _knownDynamicRouteExpiry.Clear();

                if (_tcpStack != null)
                {
                    try { _tcpStack.Dispose(); } catch { }
                    _tcpStack = null;
                }

                foreach (var kv in _udpSessions)
                {
                    try { kv.Value.Dispose(); } catch { }
                }
                _udpSessions.Clear();
                _voiceFlows.Clear();
                _gameUdpFlows.Clear();
                _dynamicDiscordVoiceIps.Clear();
                _hostHintByIp.Clear();
                _wintunStrategyCache.Clear();
                _singleRecordOnlyHosts.Clear();
                _dead443GgcIps.Clear();
                _liveLocalGgcClusterIps.Clear();
                _localIspGgcLastStallTicks.Clear();
                _dead443ClusterParentKeys.Clear();
                _backgroundDeadGgcProbesInFlight.Clear();
                Interlocked.Exchange(ref _ggcBridgesAwaitingRemoteCount, 0);
                Interlocked.Exchange(ref _lastYoutubeOrGgcActivityTicks, 0);
                _ggcRaceFailureStreaks.Clear();
                _midStreamThrottleStrikes.Clear();
                try { IspStrategyCore.ClearBlackholedTcp443Ips(); } catch { }
                ClearAllDynamicRoutes();
                try { DeleteAllStaticRoutes(_adapterLuid, _adapterIfIndex); } catch { }

                if (_session != IntPtr.Zero)
                {
                    try { WintunNative.WintunEndSession(_session); } catch { }
                    _session = IntPtr.Zero;
                }
                if (_adapter != IntPtr.Zero)
                {
                    try { WintunNative.WintunCloseAdapter(_adapter); } catch { }
                    _adapter = IntPtr.Zero;
                }
                if (_stopEvent != IntPtr.Zero)
                {
                    try { WintunNative.CloseHandle(_stopEvent); } catch { }
                    _stopEvent = IntPtr.Zero;
                }

                if (_poolOwned)
                {
                    _poolOwned = false;
                    TelegramWssFront.PrewarmedWsPool.ReleaseOwner();
                }
                _adapterLuid = 0;
                _adapterIfIndex = 0;
                TrimIdleBufferPools(2, 2);
                TrimUdpRecvBufferPool(4);
                Log("Wintun Split-Tunnel остановлен, виртуальный адаптер и маршруты удалены.");
            }
        }

        private bool ConfigureAdapterIpAndRoutes(ulong luid, out uint ifIdx, out string error)
        {
            ifIdx = 0;
            error = null;

            WintunNative.MIB_UNICASTIPADDRESS_ROW ipRow;
            WintunNative.InitializeUnicastIpAddressEntry(out ipRow);
            ipRow.InterfaceLuid = luid;
            ipRow.Address.SetIPv4(TunnelIpv4HostOrder);
            ipRow.OnLinkPrefixLength = TunnelIpv4PrefixLength;
            ipRow.PrefixOrigin = WintunNative.IpPrefixOriginManual;
            ipRow.SuffixOrigin = WintunNative.IpSuffixOriginManual;
            ipRow.DadState = WintunNative.IpDadStatePreferred;

            uint rc = WintunNative.CreateUnicastIpAddressEntry(ref ipRow);
            if (rc != 0 && rc != (uint)WintunNative.ErrorAlreadyExists && rc != unchecked((uint)WintunNative.ErrorObjectAlreadyExists))
            {
                error = "CreateUnicastIpAddressEntry(IPv4) error " + rc;
                return false;
            }

            WintunNative.MIB_IPINTERFACE_ROW ifRow;
            WintunNative.InitializeIpInterfaceEntry(out ifRow);
            ifRow.Family = WintunNative.AfInet;
            ifRow.InterfaceLuid = luid;
            rc = WintunNative.GetIpInterfaceEntry(ref ifRow);
            if (rc != 0)
            {
                error = "GetIpInterfaceEntry(IPv4) error " + rc;
                return false;
            }

            uint tunMtu = ComputeAdaptiveTunMtu(NetworkAccelerator.GetCachedOrRefreshActiveMtu(5000));
            _tunMtu = (int)tunMtu;
            bool discordActiveNow = Volatile.Read(ref _discordVoiceActive) != 0 || !DohResolver.DiscordAddressCache.IsEmpty;

            ifIdx = ifRow.InterfaceIndex;
            ifRow.SitePrefixLength = 0; // Required on IPv4 before SetIpInterfaceEntry
            ifRow.UseAutomaticMetric = 0;
            ifRow.Metric = PoliteRouteMetric;
            ifRow.NlMtu = tunMtu;
            ifRow.WeakHostReceive = 1; // Allow receiving RST/UDP replies addressed to pre-launch NIC IP
            ifRow.DisableDefaultRoutes = 1; // Prevent Windows NCSI/NLA from treating split-tunnel adapter as default gateway
            rc = WintunNative.SetIpInterfaceEntry(ref ifRow);
            if (rc != 0)
            {
                error = "SetIpInterfaceEntry(IPv4) error " + rc;
                return false;
            }

            bool gameThrottleNow = WinDivertEngine.IspGameThrottlingDetected;
            _awsGameLiftRoutesInstalled = false;
            for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
            {
                SplitRoutePrefix r = StaticSplitRoutesV4[i];
                if (!ShouldInstallStaticRouteOnBoot(r, discordActiveNow, gameThrottleNow))
                    continue;
                if (!AddSplitRouteV4(luid, ifIdx, r.NetworkHostOrder, r.PrefixLength, PoliteRouteMetric, out rc))
                {
                    // Core routes (first 12: Discord Voice 66.22.192/18 + 104.29.128/19 + Telegram DCs) are mandatory; extended CDN CIDRs are best-effort
                    if (i < 12)
                    {
                        error = "CreateIpForwardEntry2(IPv4) error " + rc + " for " + PacketDesyncCodec.FormatIPv4(r.NetworkHostOrder) + "/" + r.PrefixLength;
                        return false;
                    }
                }
            }

            // Optional IPv6 ULA + Telegram IPv6 fail-fast routes (best-effort if IPv6 enabled on host)
            try
            {
                WintunNative.MIB_UNICASTIPADDRESS_ROW ip6Row;
                WintunNative.InitializeUnicastIpAddressEntry(out ip6Row);
                ip6Row.InterfaceLuid = luid;
                ip6Row.Address.SetIPv6(TunnelIpv6Ula);
                ip6Row.OnLinkPrefixLength = 126;
                ip6Row.PrefixOrigin = WintunNative.IpPrefixOriginManual;
                ip6Row.SuffixOrigin = WintunNative.IpSuffixOriginManual;
                ip6Row.DadState = WintunNative.IpDadStatePreferred;
                uint rc6 = WintunNative.CreateUnicastIpAddressEntry(ref ip6Row);
                if (rc6 == 0 || rc6 == (uint)WintunNative.ErrorAlreadyExists || rc6 == unchecked((uint)WintunNative.ErrorObjectAlreadyExists))
                {
                    WintunNative.MIB_IPINTERFACE_ROW if6Row;
                    WintunNative.InitializeIpInterfaceEntry(out if6Row);
                    if6Row.Family = WintunNative.AfInet6;
                    if6Row.InterfaceLuid = luid;
                    if (WintunNative.GetIpInterfaceEntry(ref if6Row) == 0)
                    {
                        if6Row.UseAutomaticMetric = 0;
                        if6Row.Metric = PoliteRouteMetric;
                        if6Row.NlMtu = (uint)Math.Max(1280, Math.Min(1460, _tunMtu));
                        if6Row.WeakHostReceive = 1;
                        if6Row.DisableDefaultRoutes = 1;
                        WintunNative.SetIpInterfaceEntry(ref if6Row);
                    }
                    for (int i = 0; i < TelegramIpv6Prefixes.Length; i++)
                    {
                        AddSplitRouteV6(luid, ifIdx, TelegramIpv6Prefixes[i].Key, TelegramIpv6Prefixes[i].Value, PoliteRouteMetric);
                    }
                }
            }
            catch { }

            return true;
        }

        private static bool AddSplitRouteV4(ulong luid, uint ifIdx, uint networkHostOrder, byte prefixLen, uint metric, out uint errCode)
        {
            WintunNative.MIB_IPFORWARD_ROW2 row;
            WintunNative.InitializeIpForwardEntry(out row);
            row.InterfaceLuid = luid;
            row.InterfaceIndex = ifIdx;
            row.DestinationPrefix.Prefix.SetIPv4(networkHostOrder);
            row.DestinationPrefix.PrefixLength = prefixLen;
            row.NextHop.SetIPv4(0); // On-link TUN route
            row.Metric = metric;
            row.Protocol = WintunNative.MibIpProtoNetMgmt;

            errCode = WintunNative.CreateIpForwardEntry2(ref row);
            return errCode == 0 || errCode == (uint)WintunNative.ErrorAlreadyExists || errCode == unchecked((uint)WintunNative.ErrorObjectAlreadyExists);
        }

        private static void DeleteSplitRouteV4(ulong luid, uint ifIdx, uint networkHostOrder, byte prefixLen)
        {
            if (luid == 0 || ifIdx == 0) return;
            try
            {
                WintunNative.MIB_IPFORWARD_ROW2 row;
                WintunNative.InitializeIpForwardEntry(out row);
                row.InterfaceLuid = luid;
                row.InterfaceIndex = ifIdx;
                row.DestinationPrefix.Prefix.SetIPv4(networkHostOrder);
                row.DestinationPrefix.PrefixLength = prefixLen;
                row.NextHop.SetIPv4(0);
                row.Metric = PoliteRouteMetric;
                row.Protocol = WintunNative.MibIpProtoNetMgmt;
                WintunNative.DeleteIpForwardEntry2(ref row);
            }
            catch { }
        }

        private static void AddSplitRouteV6(ulong luid, uint ifIdx, byte[] prefix16, byte prefixLen, uint metric)
        {
            WintunNative.MIB_IPFORWARD_ROW2 row;
            WintunNative.InitializeIpForwardEntry(out row);
            row.InterfaceLuid = luid;
            row.InterfaceIndex = ifIdx;
            row.DestinationPrefix.Prefix.SetIPv6(prefix16);
            row.DestinationPrefix.PrefixLength = prefixLen;
            row.NextHop.SetIPv6(new byte[16]);
            row.Metric = metric;
            row.Protocol = WintunNative.MibIpProtoNetMgmt;
            WintunNative.CreateIpForwardEntry2(ref row);
        }

        private bool HasCleanupWork()
        {
            return !_udpSessions.IsEmpty || !_voiceFlows.IsEmpty || !_gameUdpFlows.IsEmpty ||
                   !_dynamicDiscordVoiceIps.IsEmpty || DynamicForeignRouteCount > 0 ||
                   !_activeBridges.IsEmpty;
        }

        private int ComputeDesiredCleanupIntervalMs()
        {
            if (Volatile.Read(ref _ggcBridgesAwaitingRemoteCount) > 0)
                return 200;
            if (!_activeBridges.IsEmpty)
                return 1000;
            return 30000;
        }

        private void EnsureCleanupTimerArmed()
        {
            lock (_cleanupTimerLock)
            {
                if (!_running) return;
                Timer t = _cleanupTimer;
                if (t == null) return;
                int desiredMs = ComputeDesiredCleanupIntervalMs();
                int prev = Volatile.Read(ref _cleanupTimerIntervalMs);
                if (prev == desiredMs && Volatile.Read(ref _cleanupTimerArmed) != 0) return;
                if (prev == 0 || desiredMs < prev || Volatile.Read(ref _cleanupTimerArmed) == 0)
                {
                    try
                    {
                        t.Change(desiredMs, desiredMs);
                        Volatile.Write(ref _cleanupTimerIntervalMs, desiredMs);
                        Volatile.Write(ref _cleanupTimerArmed, 1);
                    }
                    catch
                    {
                        Volatile.Write(ref _cleanupTimerIntervalMs, 0);
                        Volatile.Write(ref _cleanupTimerArmed, 0);
                    }
                }
            }
        }

        private static IPAddress[] FilterGgcOnlyIpv4(IPAddress[] cachedTargets)
        {
            if (cachedTargets == null || cachedTargets.Length == 0) return null;
            List<IPAddress> ggcOnly = new List<IPAddress>(cachedTargets.Length);
            for (int i = 0; i < cachedTargets.Length; i++)
            {
                IPAddress cip = cachedTargets[i];
                if (cip == null || cip.AddressFamily != AddressFamily.InterNetwork) continue;
                byte[] cb = cip.GetAddressBytes();
                uint ipU32 = ((uint)cb[0] << 24) | ((uint)cb[1] << 16) | ((uint)cb[2] << 8) | cb[3];
                if (IsLocalIspGgcIpv4(ipU32) || IsGoogleGlobalGgcIpv4(ipU32) || IsKnownGgcSubnetIpv4(ipU32))
                {
                    ggcOnly.Add(cip);
                }
            }
            return ggcOnly.Count > 0 ? ggcOnly.ToArray() : null;
        }

        private void SyncCriticalCachedRoutesFast()
        {
            try
            {
                SyncExistingDiscordMediaRoutes();
                // v2.4.0: Seed ONLY confirmed GGC / Google cached IPs (never re-inject non-GGC / game IPs on boot!)
                IPAddress[] ggcOnly = FilterGgcOnlyIpv4(IspStrategyCore.GetCachedTargetIpv4Addresses());
                if (ggcOnly != null && ggcOnly.Length > 0)
                {
                    AddDynamicForeignRoutes(null, ggcOnly, isDiscordMedia: false);
                }
                // Pre-seed blocked Epic/DBD auth endpoints already in DoH cache without scanning hundreds of unrelated entries
                string[] priorityAuthHosts = new string[] { "api.epicgames.dev", "steam.live.bhvrdbd.com", "prod.bhvrdbd.com" };
                for (int i = 0; i < priorityAuthHosts.Length; i++)
                {
                    IPAddress[] ips;
                    if (DohResolver.AddressCache.TryGetValue(priorityAuthHosts[i], out ips) && ips != null && ips.Length > 0)
                    {
                        AddDynamicForeignRoutes(priorityAuthHosts[i], ips, isDiscordMedia: false);
                    }
                }
            }
            catch { }
        }

        private void SyncExistingDiscordMediaRoutes()
        {
            if (_vpnPausedRoutes) return;
            try
            {
                foreach (var kv in DohResolver.DiscordAddressCache)
                {
                    if (IsDiscordMediaHost(kv.Key) && kv.Value != null)
                    {
                        AddDynamicForeignRoutes(kv.Key, kv.Value, isDiscordMedia: true);
                    }
                }
            }
            catch { }
        }

        private void SyncExistingForeignRoutesFromDohCache()
        {
            if (_vpnPausedRoutes) return;
            try
            {
                foreach (var kv in DohResolver.AddressCache)
                {
                    if (kv.Value != null && kv.Value.Length > 0 && !PacketDesyncCodec.IsPureDomesticDomain(kv.Key))
                    {
                        AddDynamicForeignRoutes(kv.Key, kv.Value, isDiscordMedia: IsDiscordMediaHost(kv.Key));
                    }
                }
                // v2.4.0: Seed ONLY confirmed GGC / Google cached IPs (e.g. 95.181.16.12/.13/.14) from IspStrategyCore —
                // NEVER re-inject stale AWS EC2 / DBD game-server IPs (e.g. 52.59.*, 54.186.*, 54.187.*) into Wintun!
                IPAddress[] ggcOnly = FilterGgcOnlyIpv4(IspStrategyCore.GetCachedTargetIpv4Addresses());
                if (ggcOnly != null && ggcOnly.Length > 0)
                {
                    AddDynamicForeignRoutes(null, ggcOnly, isDiscordMedia: false);
                }
            }
            catch { }
        }

        private void OnForeignDomainResolved(string host, IPAddress[] ips)
        {
            if (!_running || ips == null || ips.Length == 0 || string.IsNullOrWhiteSpace(host))
                return;
            if (PacketDesyncCodec.IsPureDomesticDomain(host))
                return;
            AddDynamicForeignRoutes(host, ips, isDiscordMedia: IsDiscordMediaHost(host));
        }

        private void OnDiscordDomainResolved(string host, IPAddress[] ips)
        {
            if (!_running || ips == null || ips.Length == 0 || !IsDiscordMediaHost(host))
                return;
            AddDynamicForeignRoutes(host, ips, isDiscordMedia: true);
        }

        private void SyncExistingBlockedGameRoutes()
        {
            if (!_running || _vpnPausedRoutes) return;
            try
            {
                // v2.3.0: Even when IspGameThrottlingDetected flips true, NEVER install blanket AWS GameLift CIDRs
                // on Wintun (keeps match-server UDP at 0ms direct kernel NIC). Route only resolved HTTPS API /32s!
                foreach (var kv in DohResolver.AddressCache)
                {
                    if (kv.Value != null && kv.Value.Length > 0 && IsEligibleBlockedGameRouteHost(kv.Key))
                    {
                        AddDynamicForeignRoutes(kv.Key, kv.Value, isDiscordMedia: false);
                    }
                }
            }
            catch { }
        }

        private void OnBlockedGameDomainResolved(string host, IPAddress[] ips)
        {
            if (!_running || ips == null || ips.Length == 0)
                return;
            if (!IsEligibleBlockedGameRouteHost(host))
                return;
            AddDynamicForeignRoutes(host, ips, isDiscordMedia: false);
        }

        private static bool IsEligibleBlockedGameRouteHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            if (PacketDesyncCodec.IsPureDomesticDomain(host) ||
                PacketDesyncCodec.IsAntiCheatDomain(host) ||
                IsDiscordMediaHost(host))
                return false;
            return DohResolver.ShouldRescueGameDns(host) ||
                   PacketDesyncCodec.IsPassthroughGameDomain(host);
        }

        internal static bool IsExcludedDoHHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0) return false;
            return h == "dns.google" || h.EndsWith(".dns.google", StringComparison.Ordinal) ||
                   h == "cloudflare-dns.com" || h.EndsWith(".cloudflare-dns.com", StringComparison.Ordinal) ||
                   h == "one.one.one.one" ||
                   h == "dns.quad9.net" || h.EndsWith(".quad9.net", StringComparison.Ordinal) ||
                   h == "dns.adguard-dns.com" || h == "dns.adguard.com" || h.EndsWith(".adguard-dns.com", StringComparison.Ordinal) ||
                   h == "dns.alidns.com" ||
                   h == "doh.opendns.com" || h == "dns.opendns.com" ||
                   h == "dns.nextdns.io" || h.EndsWith(".dns.nextdns.io", StringComparison.Ordinal) ||
                   h == "doh.dns.sb" ||
                   h == "dns.comss.one" ||
                   h == "doh.cleanbrowsing.org" ||
                   h == "dns.controld.com" || h.EndsWith(".freedns.controld.com", StringComparison.Ordinal);
        }

        internal static bool IsPureGameMatchServerHost(string h)
        {
            if (string.IsNullOrEmpty(h)) return false;
            if (h.EndsWith(".amazonaws.com", StringComparison.Ordinal))
            {
                if (h.StartsWith("gamelift.", StringComparison.Ordinal) ||
                    h.IndexOf(".gamelift.", StringComparison.Ordinal) >= 0 ||
                    h.StartsWith("ec2.", StringComparison.Ordinal) ||
                    h.IndexOf(".ec2.", StringComparison.Ordinal) >= 0 ||
                    h.StartsWith("ec2-", StringComparison.Ordinal))
                {
                    return true;
                }
            }
            return h == "steamserver.net" || h.EndsWith(".steamserver.net", StringComparison.Ordinal) ||
                   h == "multiplay.com" || h.EndsWith(".multiplay.com", StringComparison.Ordinal) ||
                   h == "hathora.dev" || h.EndsWith(".hathora.dev", StringComparison.Ordinal) ||
                   h == "edgegap.com" || h.EndsWith(".edgegap.com", StringComparison.Ordinal) ||
                   h == "photonengine.com" || h.EndsWith(".photonengine.com", StringComparison.Ordinal) ||
                   h == "photoncloud.com" || h.EndsWith(".photoncloud.com", StringComparison.Ordinal) ||
                   h == "i3d.net" || h.EndsWith(".i3d.net", StringComparison.Ordinal) ||
                   h == "zenlayer.com" || h.EndsWith(".zenlayer.com", StringComparison.Ordinal);
        }

        internal static bool IsDynamicTunRouteEligibleHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return true; // IP-only cached ISP strategy entries
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0) return false;
            if (PacketDesyncCodec.IsLocalOnlyHostname(h) ||
                PacketDesyncCodec.IsNcsiOrConnectivityDomain(h) ||
                IsNcsiOrConnectivityCheckDomain(h) ||
                PacketDesyncCodec.IsPureDomesticDomain(h) ||
                BypassProxyEngine.IsPureDomesticOrLocalHost(h) ||
                PacketDesyncCodec.IsAntiCheatDomain(h) ||
                IsExcludedDoHHost(h))
                return false;

            if (IsPureGameMatchServerHost(h))
                return false;

            // v2.4.0: Exclude pure AWS S3 endpoints from auto-/32 dynamic routing
            // so normal downloads/assets stay direct kernel NIC with zero fake-SYN-ACK overhead.
            // Keep CloudFront eligible so direct blocked CloudFront assets work during AC-Wintun fallback.
            if (h == "s3.amazonaws.com" ||
                (h.EndsWith(".amazonaws.com", StringComparison.Ordinal) &&
                 (h.StartsWith("s3.", StringComparison.Ordinal) ||
                  h.IndexOf(".s3.", StringComparison.Ordinal) >= 0 ||
                  h.StartsWith("s3-", StringComparison.Ordinal) ||
                  h.IndexOf(".s3-", StringComparison.Ordinal) >= 0)))
                return false;

            IPAddress parsedIp;
            if (IPAddress.TryParse(h, out parsedIp))
            {
                if (parsedIp.AddressFamily != AddressFamily.InterNetwork) return false;
                byte[] b = parsedIp.GetAddressBytes();
                uint ipHost = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                return IsSafeForTunRoute(ipHost);
            }

            // NetPulse V2.1.3 exclusion-based universal foreign routing: route ALL public foreign domains
            // (including unlisted blocked/throttled sites) through Wintun's pure-native DPI bypass while
            // strictly excluding local/LAN, NCSI, domestic Russian domains, anti-cheats, and DoH endpoints.
            return true;
        }

        private HashSet<uint> SnapshotActiveDestinationIps()
        {
            var active = new HashSet<uint>();
            UserspaceTcpStack stack = _tcpStack;
            if (stack != null)
            {
                try
                {
                    foreach (uint ip in stack.SnapshotActiveServerIps())
                    {
                        if (ip != 0u) active.Add(ip);
                    }
                }
                catch { }
            }
            if (!_activeBridges.IsEmpty)
            {
                foreach (var kv in _activeBridges)
                {
                    if (kv.Value != null && kv.Value.DstIpHostOrder != 0u)
                        active.Add(kv.Value.DstIpHostOrder);
                }
            }
            if (!_udpSessions.IsEmpty)
            {
                foreach (var kv in _udpSessions)
                {
                    UdpRelaySession s = kv.Value;
                    if (s != null && !s.IsDisposed && s.LastDstIp != 0u)
                        active.Add(s.LastDstIp);
                }
            }
            return active;
        }

        private void TouchDynamicRouteIfPresent(uint dstIpHostOrder)
        {
            if (dstIpHostOrder == 0u || _knownDynamicRouteExpiry.IsEmpty) return;
            long knownExp;
            if (!_knownDynamicRouteExpiry.TryGetValue(dstIpHostOrder, out knownExp)) return;
            long now = NowUtcTicks();
            // Refresh only once every ~15 minutes per active destination IP to keep RxLoop lock-free on the hot path
            if ((knownExp - now) > (DynamicForeignRouteTtlTicks / 2)) return;

            lock (_dynamicRouteLock)
            {
                DynamicRouteEntry entry;
                if (_dynamicRoutes.TryGetValue(dstIpHostOrder, out entry))
                {
                    long ttl = entry.IsDiscordVoice ? DynamicDiscordRouteTtlTicks : DynamicForeignRouteTtlTicks;
                    entry.LastTouchTicks = now;
                    entry.ExpiresAtTicks = Math.Max(entry.ExpiresAtTicks, now + ttl);
                    _knownDynamicRouteExpiry[dstIpHostOrder] = entry.ExpiresAtTicks;
                }
            }
        }

        private static bool IsDiscordMediaHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return host.Equals("discord.media", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discord.media", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("discord.gg", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discord.gg", StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsDiscordTcpRaceHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0) return false;
            return h == "discord.media" || h.EndsWith(".discord.media", StringComparison.Ordinal) ||
                   h == "discord.gg" || h.EndsWith(".discord.gg", StringComparison.Ordinal) ||
                   h == "discord.com" || h.EndsWith(".discord.com", StringComparison.Ordinal) ||
                   h == "discordapp.com" || h.EndsWith(".discordapp.com", StringComparison.Ordinal) ||
                   h == "discordapp.net" || h.EndsWith(".discordapp.net", StringComparison.Ordinal);
        }

        /// <summary>
        /// Maps per-shard CDN/Discord hostnames to their parent strategy cache cluster key:
        /// - "rr3---sn-xapbiu-ov1e.googlevideo.com" -> "sn-xapbiu-ov1e.googlevideo.com"
        /// - "c-arn06-46b5038d.discord.media" -> "discord.media"
        /// - "gateway.discord.gg" -> "discord.gg"
        /// - "canary.discord.com" -> "discord.com"
        /// </summary>
        public static string GetParentCacheKey(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return null;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0) return null;

            // Ignore IP literals
            IPAddress parsedIp;
            if (IPAddress.TryParse(h, out parsedIp)) return null;

            if (h.EndsWith(".googlevideo.com", StringComparison.Ordinal) ||
                h.EndsWith(".c.youtube.com", StringComparison.Ordinal))
            {
                int dashSn = h.IndexOf("---sn-", StringComparison.Ordinal);
                if (dashSn >= 0 && dashSn + 3 < h.Length)
                {
                    return h.Substring(dashSn + 3);
                }
                int dotSn = h.IndexOf(".sn-", StringComparison.Ordinal);
                if (dotSn >= 0 && dotSn + 1 < h.Length)
                {
                    return h.Substring(dotSn + 1);
                }
                return h.EndsWith(".googlevideo.com", StringComparison.Ordinal) ? "googlevideo.com" : "c.youtube.com";
            }

            if (h == "discord.media" || h.EndsWith(".discord.media", StringComparison.Ordinal))
                return "discord.media";
            if (h == "discord.gg" || h.EndsWith(".discord.gg", StringComparison.Ordinal))
                return "discord.gg";
            if (h == "discord.com" || h.EndsWith(".discord.com", StringComparison.Ordinal))
                return "discord.com";
            if (h == "discordapp.com" || h.EndsWith(".discordapp.com", StringComparison.Ordinal))
                return "discordapp.com";
            if (h == "discordapp.net" || h.EndsWith(".discordapp.net", StringComparison.Ordinal))
                return "discordapp.net";

            if (PacketDesyncCodec.IsOobHostileOrCloudFrontHost(h))
                return null;

            int firstDot = h.IndexOf('.');
            if (firstDot > 0 && firstDot < h.Length - 1)
            {
                string parent = h.Substring(firstDot + 1);
                if (parent.IndexOf('.') > 0)
                {
                    return parent;
                }
            }
            return null;
        }

        internal void AddDynamicForeignRoutesForTest(string host, IPAddress[] ips)
        {
            AddDynamicForeignRoutes(host, ips, isDiscordMedia: IsDiscordMediaHost(host), bypassRunningCheck: true);
        }

        internal void ClearDynamicRoutesForTest()
        {
            ClearAllDynamicRoutes();
        }

        internal bool ContainsDynamicRouteForTest(uint ipHostOrder)
        {
            lock (_dynamicRouteLock)
            {
                return _dynamicRoutes.ContainsKey(ipHostOrder);
            }
        }

        private void AddDynamicForeignRoutes(string host, IPAddress[] ips, bool isDiscordMedia, bool bypassRunningCheck = false)
        {
            if (ips == null || ips.Length == 0) return;
            if (!bypassRunningCheck && (!_running || _adapterLuid == 0 || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive)) return;
            if (!string.IsNullOrEmpty(host) &&
                (PacketDesyncCodec.IsLocalOnlyHostname(host) ||
                 PacketDesyncCodec.IsNcsiOrConnectivityDomain(host) ||
                 PacketDesyncCodec.IsPureDomesticDomain(host) ||
                 BypassProxyEngine.IsPureDomesticOrLocalHost(host) ||
                 IsNcsiOrConnectivityCheckDomain(host) ||
                 IsExcludedDoHHost(host)))
                return;

            // NEVER route Anti-Cheat domains into Wintun (even when IspGameThrottlingDetected == true)!
            if (!string.IsNullOrEmpty(host) && PacketDesyncCodec.IsAntiCheatDomain(host))
                return;

            // Exclusion-based universal foreign routing: install dynamic /32 routes for all eligible public
            // foreign domains (IP-level IsSafeForTunRoute & IsDomesticRussianKnownIpv4 guards still apply below).
            if (!bypassRunningCheck && !isDiscordMedia && !string.IsNullOrEmpty(host) && !IsDynamicTunRouteEligibleHost(host))
                return;

            if (isDiscordMedia)
            {
                Volatile.Write(ref _discordVoiceActive, 1);
            }

            long now = NowUtcTicks();
            long expires = now + (isDiscordMedia ? DynamicDiscordRouteTtlTicks : DynamicForeignRouteTtlTicks);
            int maxCap = MaxDynamicForeignRoutesForTest > 0 ? MaxDynamicForeignRoutesForTest : MaxDynamicForeignRoutes;

            for (int i = 0; i < ips.Length; i++)
            {
                IPAddress ip = ips[i];
                if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork || !DohResolver.IsValidPublicUnicastIp(ip))
                    continue;
                byte[] b = ip.GetAddressBytes();
                uint hostIp = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                if (!IsSafeForTunRoute(hostIp))
                    continue;

                if (!string.IsNullOrEmpty(host))
                {
                    if (_hostHintByIp.Count >= 2048)
                    {
                        EvictHalfEntries(_hostHintByIp, e => e.UpdatedAtTicks, now - TimeSpan.FromMinutes(60).Ticks, 1024);
                    }
                    _hostHintByIp[hostIp] = new HostHintEntry { Host = host, UpdatedAtTicks = now };
                }
                if (isDiscordMedia)
                {
                    _dynamicDiscordVoiceIps[hostIp] = expires;
                }

                // Skip installing redundant /32 route if already covered by an ACTIVE static split route
                if (IsCoveredByActiveStaticSplitRoute(hostIp))
                    continue;

                List<uint> toDelete = null;
                bool shouldAdd = false;
                bool needActiveSnapshot = false;
                lock (_dynamicRouteLock)
                {
                    needActiveSnapshot = !_dynamicRoutes.ContainsKey(hostIp) && _dynamicRoutes.Count >= maxCap;
                }
                HashSet<uint> activeDestIps = needActiveSnapshot ? SnapshotActiveDestinationIps() : null;

                lock (_dynamicRouteLock)
                {
                    DynamicRouteEntry existing;
                    if (_dynamicRoutes.TryGetValue(hostIp, out existing))
                    {
                        existing.LastTouchTicks = now;
                        existing.ExpiresAtTicks = Math.Max(existing.ExpiresAtTicks, expires);
                        if (isDiscordMedia) existing.IsDiscordVoice = true;
                        if (!string.IsNullOrEmpty(host)) existing.HostHint = host;
                        _knownDynamicRouteExpiry[hostIp] = existing.ExpiresAtTicks;
                    }
                    else
                    {
                        if (_dynamicRoutes.Count >= maxCap)
                        {
                            if (activeDestIps == null) activeDestIps = SnapshotActiveDestinationIps();
                            // 1. Prune expired entries first (NEVER expire an IP with an active TCP/bridge/UDP flow!)
                            foreach (var kv in _dynamicRoutes)
                            {
                                if (kv.Value.ExpiresAtTicks <= now)
                                {
                                    if (activeDestIps.Contains(kv.Key))
                                    {
                                        long ttl = kv.Value.IsDiscordVoice ? DynamicDiscordRouteTtlTicks : DynamicForeignRouteTtlTicks;
                                        kv.Value.LastTouchTicks = now;
                                        kv.Value.ExpiresAtTicks = now + ttl;
                                        _knownDynamicRouteExpiry[kv.Key] = kv.Value.ExpiresAtTicks;
                                        continue;
                                    }
                                    if (toDelete == null) toDelete = new List<uint>(8);
                                    toDelete.Add(kv.Key);
                                }
                            }
                            if (toDelete != null)
                            {
                                for (int d = 0; d < toDelete.Count; d++)
                                    _dynamicRoutes.Remove(toDelete[d]);
                            }

                            // 2. LRU eviction if still at cap (NEVER evict any IP used by an active TCP/bridge/UDP flow!)
                            while (_dynamicRoutes.Count >= maxCap)
                            {
                                uint victimKey = 0;
                                long oldestTicks = long.MaxValue;
                                bool foundNonVoice = false;
                                foreach (var kv in _dynamicRoutes)
                                {
                                    if (activeDestIps.Contains(kv.Key)) continue;
                                    bool isVoice = kv.Value.IsDiscordVoice;
                                    if (!isVoice && (!foundNonVoice || kv.Value.LastTouchTicks < oldestTicks))
                                    {
                                        foundNonVoice = true;
                                        oldestTicks = kv.Value.LastTouchTicks;
                                        victimKey = kv.Key;
                                    }
                                    else if (!foundNonVoice && kv.Value.LastTouchTicks < oldestTicks)
                                    {
                                        oldestTicks = kv.Value.LastTouchTicks;
                                        victimKey = kv.Key;
                                    }
                                }
                                if (victimKey == 0) break;
                                _dynamicRoutes.Remove(victimKey);
                                if (toDelete == null) toDelete = new List<uint>(4);
                                toDelete.Add(victimKey);
                            }
                        }

                        _dynamicRoutes[hostIp] = new DynamicRouteEntry
                        {
                            IpHostOrder = hostIp,
                            LastTouchTicks = now,
                            ExpiresAtTicks = expires,
                            IsDiscordVoice = isDiscordMedia,
                            HostHint = host ?? ""
                        };
                        shouldAdd = true;
                    }
                }

                if (toDelete != null)
                {
                    for (int d = 0; d < toDelete.Count; d++)
                    {
                        long ignoredExp;
                        _knownDynamicRouteExpiry.TryRemove(toDelete[d], out ignoredExp);
                        DeleteDynamicRouteOs(toDelete[d]);
                    }
                }

                if (shouldAdd)
                {
                    bool added = AddDynamicRouteOs(hostIp);
                    if (!added)
                    {
                        lock (_dynamicRouteLock) { _dynamicRoutes.Remove(hostIp); }
                        long ignoredExp;
                        _knownDynamicRouteExpiry.TryRemove(hostIp, out ignoredExp);
                    }
                    else
                    {
                        _knownDynamicRouteExpiry[hostIp] = expires;
                        EnsureCleanupTimerArmed();
                    }
                }
            }
        }

        private bool AddDynamicRouteOs(uint hostIp)
        {
            Func<uint, bool> hook = RouteAddOverrideForTest;
            if (hook != null) return hook(hostIp);
            if (_adapterLuid == 0 || _adapterIfIndex == 0) return false;
            uint ignored;
            return AddSplitRouteV4(_adapterLuid, _adapterIfIndex, hostIp, 32, PoliteRouteMetric, out ignored);
        }

        private void DeleteDynamicRouteOs(uint hostIp)
        {
            Action<uint> hook = RouteDeleteOverrideForTest;
            if (hook != null) { hook(hostIp); return; }
            DeleteSplitRouteV4(_adapterLuid, _adapterIfIndex, hostIp, 32);
        }

        private void ClearAllDynamicRoutes()
        {
            _knownDynamicRouteExpiry.Clear();
            List<uint> snapshot = null;
            lock (_dynamicRouteLock)
            {
                if (_dynamicRoutes.Count > 0)
                {
                    snapshot = new List<uint>(_dynamicRoutes.Keys);
                    _dynamicRoutes.Clear();
                }
            }
            if (snapshot != null)
            {
                for (int i = 0; i < snapshot.Count; i++)
                {
                    DeleteDynamicRouteOs(snapshot[i]);
                }
            }
        }

        private void PruneExpiredDynamicRoutes(long nowTicks)
        {
            HashSet<uint> activeDestIps = SnapshotActiveDestinationIps();

            foreach (var kv in _dynamicDiscordVoiceIps)
            {
                if (kv.Value <= nowTicks)
                {
                    if (activeDestIps.Contains(kv.Key))
                    {
                        _dynamicDiscordVoiceIps[kv.Key] = nowTicks + DynamicDiscordRouteTtlTicks;
                        continue;
                    }
                    long ignored;
                    _dynamicDiscordVoiceIps.TryRemove(kv.Key, out ignored);
                }
            }

            List<uint> expired = null;
            lock (_dynamicRouteLock)
            {
                foreach (var kv in _dynamicRoutes)
                {
                    if (kv.Value.ExpiresAtTicks <= nowTicks)
                    {
                        if (activeDestIps.Contains(kv.Key))
                        {
                            // Never drop a dynamic /32 route while an active TCB/bridge/UDP session uses it!
                            long ttl = kv.Value.IsDiscordVoice ? DynamicDiscordRouteTtlTicks : DynamicForeignRouteTtlTicks;
                            kv.Value.LastTouchTicks = nowTicks;
                            kv.Value.ExpiresAtTicks = nowTicks + ttl;
                            _knownDynamicRouteExpiry[kv.Key] = kv.Value.ExpiresAtTicks;
                            continue;
                        }
                        if (expired == null) expired = new List<uint>(8);
                        expired.Add(kv.Key);
                    }
                }
                if (expired != null)
                {
                    for (int i = 0; i < expired.Count; i++)
                        _dynamicRoutes.Remove(expired[i]);
                }
            }
            if (expired != null)
            {
                for (int i = 0; i < expired.Count; i++)
                {
                    long ignoredExp;
                    _knownDynamicRouteExpiry.TryRemove(expired[i], out ignoredExp);
                    DeleteDynamicRouteOs(expired[i]);
                }
            }

            // Defensively prune any orphaned entries in _knownDynamicRouteExpiry so it stays strictly bounded to _dynamicRoutes
            if (_knownDynamicRouteExpiry.Count > MaxDynamicForeignRoutes)
            {
                foreach (var kv in _knownDynamicRouteExpiry)
                {
                    bool exists;
                    lock (_dynamicRouteLock) { exists = _dynamicRoutes.ContainsKey(kv.Key); }
                    if (!exists)
                    {
                        long ignoredExp;
                        _knownDynamicRouteExpiry.TryRemove(kv.Key, out ignoredExp);
                    }
                }
            }
        }

        private void RxLoop()
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            {
                IntPtr readEvt = WintunNative.WintunGetReadWaitEvent(_session);
                IntPtr[] waitHandles = new IntPtr[] { readEvt, _stopEvent };
                byte[] rxBuf = new byte[65536];
                int consecutiveErrors = 0;
                int lastTrafficNotifyTick = unchecked(Environment.TickCount - 2000);

                while (_running)
                {
                    try
                    {
                        NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
                        bool drainedAny = false;
                        while (_running)
                        {
                            uint pktLen;
                            IntPtr pktPtr = WintunNative.WintunReceivePacket(_session, out pktLen);
                            if (pktPtr == IntPtr.Zero)
                            {
                                int err = Marshal.GetLastWin32Error();
                                if (err == WintunNative.ErrorNoMoreItems)
                                {
                                    consecutiveErrors = 0;
                                    break;
                                }
                                if (!_running) return;
                                consecutiveErrors++;
                                // Fatal adapter/session handle errors: exit loop instead of spinning forever
                                if (err == 6 || err == 38 || err == 1167) // ERROR_INVALID_HANDLE / ERROR_HANDLE_EOF / ERROR_DEVICE_NOT_CONNECTED
                                {
                                    Log("Wintun RxLoop: фатальная ошибка сессии Win32=" + err + ", остановка приёма.");
                                    return;
                                }
                                if (consecutiveErrors == 1 || consecutiveErrors == 50)
                                {
                                    Log("Wintun RxLoop: ошибка WintunReceivePacket Win32=" + err + " (x" + consecutiveErrors + ")");
                                }
                                Thread.Sleep(consecutiveErrors < 5 ? 5 : (consecutiveErrors < 25 ? 25 : 100));
                                break;
                            }

                            consecutiveErrors = 0;
                            drainedAny = true;
                            int len = (int)pktLen;
                            if (len > 0 && len <= rxBuf.Length)
                            {
                                Marshal.Copy(pktPtr, rxBuf, 0, len);
                            }
                            WintunNative.WintunReleaseReceivePacket(_session, pktPtr);

                            if (len < 20 || len > rxBuf.Length) continue;
                            int tickNow = Environment.TickCount;
                            if (unchecked(tickNow - lastTrafficNotifyTick) >= 2000)
                            {
                                lastTrafficNotifyTick = tickNow;
                                NetworkAccelerator.NotifyTrafficActivity();
                            }
                            DispatchTunPacket(rxBuf, len);
                        }

                        if (!_running) break;
                        if (!drainedAny)
                        {
                            uint w = WintunNative.WaitForMultipleObjects(2, waitHandles, false, 1000);
                            if (w == WintunNative.WaitObject0 + 1) break;
                            if (w == 0xFFFFFFFFu) // WAIT_FAILED
                            {
                                int werr = Marshal.GetLastWin32Error();
                                consecutiveErrors++;
                                if (consecutiveErrors == 1 || consecutiveErrors == 50)
                                {
                                    Log("Wintun RxLoop: WaitForMultipleObjects WAIT_FAILED Win32=" + werr);
                                }
                                if (werr == 6) return; // ERROR_INVALID_HANDLE
                                Thread.Sleep(Math.Min(200, 10 * consecutiveErrors));
                            }
                        }
                    }
                    catch
                    {
                        if (!_running) break;
                        try { Thread.Sleep(10); } catch { }
                    }
                }
            }
        }

        private void DispatchTunPacket(byte[] rxBuf, int len)
        {
            try
            {
                int ipVer = (rxBuf[0] >> 4) & 0x0F;
                ParsedPacket pkt;
                if (!ParsedPacket.TryParse(rxBuf, len, out pkt))
                    return;

                if (ipVer == 6)
                {
                    // Instant fail-fast RST+ACK for IPv6 Telegram DC SYNs on dual-stack ISPs
                    if (pkt.Protocol == 6 &&
                        (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                        (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0 &&
                        PacketDesyncCodec.IsTelegramDcIPv6Dst(rxBuf, len))
                    {
                        int rstLen = PacketDesyncCodec.BuildInboundTcpRstForSynInto(rxBuf, pkt, _rstScratch);
                        if (rstLen > 0)
                        {
                            WritePacketToTun(_rstScratch, rstLen);
                        }
                    }
                    return;
                }

                if (ipVer != 4) return;
                uint b0 = (pkt.IPv4DstAddr >> 24) & 0xFF;
                if (pkt.IPv4DstAddr == TunnelIpv4HostOrder || b0 == 0 || b0 == 127 || b0 >= 224)
                    return;

                TouchDynamicRouteIfPresent(pkt.IPv4DstAddr);

                if (pkt.Protocol == 17)
                {
                    HandleTunUdpPacket(rxBuf, len, pkt);
                }
                else if (pkt.Protocol == 6)
                {
                    if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                        (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0 &&
                        PacketDesyncCodec.IsTelegramDcIPv4(pkt.IPv4DstAddr))
                    {
                        try { TelegramWssFront.MarkTelegramProxyActivity(); } catch { }
                    }
                    _tcpStack?.ProcessOutboundPacket(rxBuf, len, pkt);
                }
            }
            catch { }
        }

        internal bool InspectTunUdpForQuicVnForTest(byte[] rxBuf, int len, out byte[] vnPacket)
        {
            vnPacket = null;
            ParsedPacket pkt;
            if (!ParsedPacket.TryParse(rxBuf, len, out pkt) || pkt.IsIPv6 || pkt.Protocol != 17)
                return false;
            if (pkt.DstPort != 443 ||
                (IspStrategyCore.ActiveProfile != null && IspStrategyCore.ActiveProfile.IsCleanIsp && !IspStrategyCore.ActiveProfile.DirectQuicBlocked) ||
                WinDivertEngine.IsExcludedDoHIpv4(pkt.IPv4DstAddr) ||
                !PacketDesyncCodec.IsQuicInitial(rxBuf, pkt.PayloadOffset, pkt.PayloadLength))
            {
                return false;
            }
            vnPacket = PacketDesyncCodec.BuildInboundQuicVersionNegotiation(rxBuf, len, pkt);
            return vnPacket != null && vnPacket.Length > 0;
        }

        internal static bool IsKnownQuicBlockedHost(string hostHint)
        {
            if (string.IsNullOrWhiteSpace(hostHint)) return false;
            if (PacketDesyncCodec.IsPureDomesticDomain(hostHint) ||
                PacketDesyncCodec.IsAntiCheatDomain(hostHint) ||
                PacketDesyncCodec.IsPassthroughGameDomain(hostHint) ||
                PacketDesyncCodec.IsNcsiOrConnectivityDomain(hostHint))
                return false;
            return PacketDesyncCodec.IsStrictTspuTargetHost(hostHint) ||
                   PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(hostHint) ||
                   PacketDesyncCodec.IsSoundCloudHost(hostHint) ||
                   IsDiscordTcpRaceHost(hostHint);
        }

        private bool IsKnownQuicBlockedTarget(uint dstIpHostOrder)
        {
            return IsKnownQuicBlockedTargetInternal(dstIpHostOrder, null);
        }

        internal bool IsKnownQuicBlockedTargetForTest(uint dstIpHostOrder, string hostHintOverride = null)
        {
            return IsKnownQuicBlockedTargetInternal(dstIpHostOrder, hostHintOverride);
        }

        private bool IsKnownQuicBlockedTargetInternal(uint dstIpHostOrder, string hostHintOverride)
        {
            if (DohResolver.IsCachedDomesticOrGameIpv4Fast(dstIpHostOrder, false) ||
                WinDivertEngine.IsExcludedDoHIpv4(dstIpHostOrder) ||
                IsDomesticRussianKnownIpv4(dstIpHostOrder) ||
                IsRobloxSubnetIpv4(dstIpHostOrder))
                return false;

            string hostHint = hostHintOverride;
            if (string.IsNullOrEmpty(hostHint))
            {
                HostHintEntry hintEntry;
                if (_hostHintByIp.TryGetValue(dstIpHostOrder, out hintEntry) && hintEntry != null)
                {
                    hostHint = hintEntry.Host;
                }
            }
            if (!string.IsNullOrEmpty(hostHint))
            {
                if (PacketDesyncCodec.IsPureDomesticDomain(hostHint) ||
                    BypassProxyEngine.IsPureDomesticOrLocalHost(hostHint) ||
                    PacketDesyncCodec.IsLocalOnlyHostname(hostHint) ||
                    PacketDesyncCodec.IsAntiCheatDomain(hostHint) ||
                    PacketDesyncCodec.IsPassthroughGameDomain(hostHint) ||
                    PacketDesyncCodec.IsNcsiOrConnectivityDomain(hostHint) ||
                    IsNcsiOrConnectivityCheckDomain(hostHint) ||
                    IsExcludedDoHHost(hostHint))
                    return false;
                if (IsKnownQuicBlockedHost(hostHint))
                    return true;
                // On ISPs with DirectQuicBlocked == true (non-clean ISP), fast-fallback unlisted foreign HTTP/3 domains
                // to TCP:443 immediately (never domestic, AC, game, NCSI, or DoH!) to prevent 300-2000ms QUIC timeout stalls.
                IspTopologyProfile prof = IspStrategyCore.ActiveProfile;
                if (prof == null || (!prof.IsCleanIsp && prof.DirectQuicBlocked))
                {
                    return true;
                }
            }

            // Known TSPU-throttled QUIC subnets: Google/YouTube/GGC (global + local ISP GGC), Meta/Instagram, Discord TCP
            if (IsGoogleGlobalGgcIpv4(dstIpHostOrder) ||
                IsLocalIspGgcIpv4(dstIpHostOrder))
                return true;
            uint b0 = (dstIpHostOrder >> 24) & 0xFFu;
            uint b1 = (dstIpHostOrder >> 16) & 0xFFu;
            uint b2 = (dstIpHostOrder >> 8) & 0xFFu;
            if ((b0 == 162u && b1 == 159u && b2 >= 128u && b2 <= 143u) || // Discord TCP/edge
                (b0 == 157u && b1 == 240u) ||                             // Meta/Instagram
                (b0 == 31u && b1 == 13u && b2 >= 64u && b2 <= 127u) ||    // Meta
                (b0 == 185u && b1 == 60u && b2 >= 216u && b2 <= 219u) ||  // Meta
                (b0 == 57u && b1 >= 144u && b1 <= 147u))                  // Meta
                return true;

            // v2.3.3: On DirectQuicBlocked ISPs, treat dynamic-routed non-domestic/non-game/non-DoH UDP:443 targets
            // as QUIC-blocked even when _hostHintByIp is null (e.g. cached regional ISP GGCs seeded without host hints).
            if (string.IsNullOrEmpty(hostHint) && _knownDynamicRouteExpiry.ContainsKey(dstIpHostOrder))
            {
                IspTopologyProfile dynProf = IspStrategyCore.ActiveProfile;
                if (dynProf == null || (!dynProf.IsCleanIsp && dynProf.DirectQuicBlocked))
                {
                    return true;
                }
            }

            return false;
        }

        private void EvictOldestUdpSessionsIfAtCap()
        {
            if (_udpSessions.Count < MaxUdpSessions) return;
            long now = NowUtcTicks();
            long udpCutoff = now - TimeSpan.FromSeconds(UdpSessionIdleSeconds).Ticks;
            foreach (var kv in _udpSessions)
            {
                if (kv.Value.IsDisposed || Interlocked.Read(ref kv.Value.LastActivityTicks) < udpCutoff)
                {
                    UdpRelaySession removed;
                    if (_udpSessions.TryRemove(kv.Key, out removed))
                    {
                        try { removed.Dispose(); } catch { }
                    }
                }
            }
            // Enforce hard MaxUdpSessions cap by evicting oldest NON-pinned session first so active game/voice flows survive churn
            while (_udpSessions.Count >= MaxUdpSessions)
            {
                UdpNatKey oldestKey = default(UdpNatKey);
                UdpRelaySession oldestSess = null;
                long oldestTicks = long.MaxValue;
                UdpNatKey oldestPinnedKey = default(UdpNatKey);
                UdpRelaySession oldestPinnedSess = null;
                long oldestPinnedTicks = long.MaxValue;
                foreach (var kv in _udpSessions)
                {
                    long act = Interlocked.Read(ref kv.Value.LastActivityTicks);
                    if (kv.Value.IsPinnedGameOrVoice)
                    {
                        if (act < oldestPinnedTicks)
                        {
                            oldestPinnedTicks = act;
                            oldestPinnedKey = kv.Key;
                            oldestPinnedSess = kv.Value;
                        }
                    }
                    else
                    {
                        if (act < oldestTicks)
                        {
                            oldestTicks = act;
                            oldestKey = kv.Key;
                            oldestSess = kv.Value;
                        }
                    }
                }
                UdpNatKey victimKey = oldestSess != null ? oldestKey : oldestPinnedKey;
                UdpRelaySession victimSess = oldestSess ?? oldestPinnedSess;
                if (victimSess == null) break;
                UdpRelaySession evicted;
                if (_udpSessions.TryRemove(victimKey, out evicted))
                {
                    try { evicted.Dispose(); } catch { }
                }
                else
                {
                    break;
                }
            }
        }

        private static bool IsQuicLongHeaderInitialOrGrease(byte[] buf, int off, int len)
        {
            if (buf == null || off < 0 || len < 7 || off + len > buf.Length) return false;
            byte first = buf[off];
            if ((first & 0x80) == 0) return false; // Must be QUIC Long Header
            int dcidLen = buf[off + 5] & 0xFF;
            if (dcidLen > 20 || 6 + dcidLen >= len) return false;
            int scidLen = buf[off + 6 + dcidLen] & 0xFF;
            if (scidLen > 20 || 7 + dcidLen + scidLen > len) return false;
            uint ver = ParsedPacket.ReadUInt32Be(buf, off + 1);
            if ((ver & 0x0F0F0F0Fu) == 0x0A0A0A0Au) return true; // RFC 9000 §15 GREASE version
            if (ver == 0x00000001u && (first & 0x30) == 0x00) return true; // <1200B QUIC v1 Initial
            if (ver == 0x6B3343CFu && (first & 0x30) == 0x10) return true; // <1200B QUIC v2 Initial
            if ((ver & 0xFFFFFF00u) == 0xFF000000u && (first & 0x30) == 0x00) return true; // <1200B draft Initial
            return false;
        }

        private void HandleTunUdpPacket(byte[] rxBuf, int len, in ParsedPacket pkt)
        {
            if (pkt.PayloadLength <= 0 || pkt.PayloadOffset + pkt.PayloadLength > len || pkt.DstPort == 0)
                return;

            // Virtual in-TUN DoH DNS server on 10.254.254.1:53 (zero port-53 conflict, zero ISP NXDOMAIN poisoning!)
            if (pkt.IPv4DstAddr == TunnelDnsIpv4HostOrder && pkt.DstPort == 53)
            {
                HandleTunDnsUdpPacket(rxBuf, len, pkt);
                return;
            }

            bool fullVpn = NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;

            // <0.2ms polymorphic QUIC Version Negotiation + ICMP fallback scoped strictly to known TSPU-blocked QUIC targets
            // (never kills arbitrary HTTP/3 endpoints or game launchers on non-blocked CDNs!)
            if (!fullVpn && pkt.DstPort == 443 &&
                (IspStrategyCore.ActiveProfile == null || !IspStrategyCore.ActiveProfile.IsCleanIsp || IspStrategyCore.ActiveProfile.DirectQuicBlocked) &&
                !WinDivertEngine.IsExcludedDoHIpv4(pkt.IPv4DstAddr) &&
                !IsDomesticRussianKnownIpv4(pkt.IPv4DstAddr) &&
                IsKnownQuicBlockedTarget(pkt.IPv4DstAddr))
            {
                if (PacketDesyncCodec.IsQuicInitial(rxBuf, pkt.PayloadOffset, pkt.PayloadLength))
                {
                    int vnLen = PacketDesyncCodec.BuildInboundQuicVersionNegotiationInto(rxBuf, len, pkt, _quicVnScratch);
                    if (vnLen > 0)
                    {
                        WriteHighPriorityPacketToTun(_quicVnScratch, vnLen);
                    }
                    int icmpLen = PacketDesyncCodec.BuildInboundIcmpPortUnreachableInto(rxBuf, len, pkt, _quicVnScratch);
                    if (icmpLen > 0)
                    {
                        WriteHighPriorityPacketToTun(_quicVnScratch, icmpLen);
                    }
                    Interlocked.Increment(ref _quicFastFallbacksCount);
                    return;
                }
                else if (IsQuicLongHeaderInitialOrGrease(rxBuf, pkt.PayloadOffset, pkt.PayloadLength) ||
                         IspStrategyCore.ActiveProfile == null ||
                         (!IspStrategyCore.ActiveProfile.IsCleanIsp && IspStrategyCore.ActiveProfile.DirectQuicBlocked))
                {
                    // GREASE-version / <1200B QUIC Initials or non-Initial UDP:443 to a known QUIC-blocked target:
                    // emit ICMP Port Unreachable immediately instead of relaying into a TSPU blackhole!
                    int icmpLen = PacketDesyncCodec.BuildInboundIcmpPortUnreachableInto(rxBuf, len, pkt, _quicVnScratch);
                    if (icmpLen > 0)
                    {
                        WriteHighPriorityPacketToTun(_quicVnScratch, icmpLen);
                    }
                    Interlocked.Increment(ref _quicFastFallbacksCount);
                    return;
                }
            }

            var natKey = new UdpNatKey(pkt.IPv4SrcAddr, pkt.SrcPort);
            UdpRelaySession session;
            if (!_udpSessions.TryGetValue(natKey, out session) || session.IsDisposed)
            {
                if (session != null && session.IsDisposed)
                {
                    UdpRelaySession stale;
                    _udpSessions.TryRemove(natKey, out stale);
                }
                if (_udpSessions.Count >= MaxUdpSessions) EvictOldestUdpSessionsIfAtCap();
                var created = new UdpRelaySession(this, natKey);
                if (_udpSessions.TryAdd(natKey, created))
                {
                    created.StartReceive();
                    EnsureCleanupTimerArmed();
                    session = created;
                }
                else
                {
                    created.Dispose();
                    if (!_udpSessions.TryGetValue(natKey, out session) || session.IsDisposed) return;
                }
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            Interlocked.Exchange(ref session.LastActivityTicks, nowTicks);

            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;

            // v2.3.2 Zero-Jitter Fast-Path: standard game UDP ports (DBD 7777-7999, Valve, Riot, PUBG, Warframe, Photon, HoYoverse)
            // plus Roblox 128.116.0.0/16 (ports 49152-65535) bypass ALL Discord/STUN/DTLS inspection & decoys with 512KB buffers + DSCP EF.
            if (PacketDesyncCodec.IsKnownGameUdpPort(pkt.DstPort) ||
                WinDivertEngine.IsStandardNonDiscordGameUdpPort(pkt.DstPort) ||
                IsRobloxSubnetIpv4(pkt.IPv4DstAddr))
            {
                session.MarkGameOrVoice();
                bool disposeDead = false;
                lock (session.SendLock)
                {
                    if (!_running) return;
                    Socket fastSock = session.OutSocket;
                    if (fastSock == null) return;
                    IPEndPoint fastEp = session.GetOrCreateDstEndpointLocked(pkt.IPv4DstAddr, pkt.DstPort);
                    try
                    {
                        fastSock.SendTo(rxBuf, off, plen, SocketFlags.None, fastEp);
                    }
                    catch (SocketException se)
                    {
                        SocketError err = se.SocketErrorCode;
                        if (err == SocketError.NotSocket || err == SocketError.NetworkDown || err == SocketError.Shutdown)
                        {
                            disposeDead = true;
                        }
                        // Ignore transient WouldBlock / HostUnreachable / ConnectionReset / MessageSize so live matches never NAT-rebind!
                    }
                    catch (ObjectDisposedException)
                    {
                        disposeDead = true;
                    }
                }
                if (disposeDead)
                {
                    try { session.Dispose(); } catch { }
                }
                return;
            }

            bool isPing8 = PacketDesyncCodec.IsDiscordKeepalivePing8B(rxBuf, off, plen);
            bool isRtpMedia = !isPing8 && (rxBuf[off] & 0xFF) >= 0x80;
            bool isDiscordDisc = !isRtpMedia && !isPing8 && PacketDesyncCodec.IsDiscordIpDiscovery(rxBuf, off, plen, pkt.DstPort);
            long dynExp;
            bool isLearned = _dynamicDiscordVoiceIps.TryGetValue(pkt.IPv4DstAddr, out dynExp) && dynExp > nowTicks;

            // Unambiguously learn ANY public unicast voice endpoint on 74B IP Discovery (00 01 00 46)
            // or known Discord Cloudflare Spectrum / Finland GCP Voice endpoints!
            if (!fullVpn &&
                (isDiscordDisc || PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(pkt.IPv4DstAddr, pkt.DstPort)) &&
                pkt.DstPort >= 1024 &&
                !PacketDesyncCodec.IsKnownGameUdpPort(pkt.DstPort) &&
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(pkt.DstPort) &&
                !IsRobloxSubnetIpv4(pkt.IPv4DstAddr) &&
                IsSafeForTunRoute(pkt.IPv4DstAddr))
            {
                _dynamicDiscordVoiceIps[pkt.IPv4DstAddr] = nowTicks + DynamicDiscordRouteTtlTicks;
                isLearned = true;
            }

            bool emitDecoy = false;
            UdpDesyncEscalationLevel escalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
            bool shouldRotateSocket = false;
            bool shouldReplay74B = false;
            byte[] replay74BPayload = null;
            VoiceFlowState replayVoiceFlow = null;
            bool isCandidate = !fullVpn && !isPing8 && ShouldEmitVoiceDecoyOnPacket(rxBuf, off, plen, pkt.IPv4DstAddr, pkt.DstPort, isLearned);
            if (isCandidate)
            {
                ulong vKey = WinDivertEngine.BuildFlowKey(pkt);
                VoiceFlowState vState = _voiceFlows.GetOrAdd(vKey, _ => new VoiceFlowState
                {
                    FirstSeenTicks = nowTicks,
                    FirstHandshakeAttemptTicks = nowTicks,
                    WindowStartTicks = nowTicks,
                    LastSeenTicks = nowTicks
                });

                bool isStunNow = !isDiscordDisc && PacketDesyncCodec.IsStunPacket(rxBuf, off, plen);
                bool isDtlsNow = !isDiscordDisc && !isStunNow && PacketDesyncCodec.IsDtlsHandshake(rxBuf, off, plen);
                ulong stunTxHi = 0;
                uint stunTxLo = 0;
                bool hasStunTxId = isStunNow && plen >= 20;
                if (hasStunTxId)
                {
                    stunTxHi = ParsedPacket.ReadUInt64Be(rxBuf, off + 8);
                    stunTxLo = ParsedPacket.ReadUInt32Be(rxBuf, off + 16);
                }

                lock (vState)
                {
                    if (isDiscordDisc && plen == 74)
                    {
                        byte[] copy74 = new byte[74];
                        Buffer.BlockCopy(rxBuf, off, copy74, 0, 74);
                        vState.Cached74BDiscovery = copy74;
                    }
                    bool wasRepunch;
                    emitDecoy = EvaluateVoiceFlowDecoyLocked(
                        vState, isDiscordDisc, isStunNow, isDtlsNow,
                        hasStunTxId, stunTxHi, stunTxLo, nowTicks,
                        out wasRepunch, out escalationLevel, out shouldRotateSocket);
                    if (wasRepunch)
                    {
                        Interlocked.Increment(ref _voiceSilentRepunchCount);
                        Interlocked.Increment(ref _universalUdpEscalations);
                    }
                }
            }
            else if (!fullVpn && isPing8)
            {
                // SSRC-safe Discord 8-byte keepalive recovery:
                // 1. NEVER rotate socket while inbound SRTP/RTCP arrived within < 3000ms.
                // 2. On 2 missed 8B pings without recent SRTP: escalate in-place TTL=128 decoys on the SAME port first.
                // 3. ONLY if still dead (>=5.5s no pong & no recent SRTP): rotate socket + replay cached 74B IP-Discovery
                //    (suppressing synthetic 74B echo to Discord.exe) so Spectrum seamlessly re-binds client SSRC!
                ulong vKey = WinDivertEngine.BuildFlowKey(pkt);
                VoiceFlowState existingVoiceFlow;
                bool hasTrackedFlow = _voiceFlows.TryGetValue(vKey, out existingVoiceFlow);
                if (ShouldTrackVoiceKeepalivePing8B(rxBuf, off, plen, pkt.IPv4DstAddr, pkt.DstPort, isLearned || hasTrackedFlow))
                {
                    VoiceFlowState vState = existingVoiceFlow;
                    if (vState == null)
                    {
                        vState = _voiceFlows.GetOrAdd(vKey, _ => new VoiceFlowState
                        {
                            FirstSeenTicks = nowTicks,
                            FirstHandshakeAttemptTicks = nowTicks,
                            WindowStartTicks = nowTicks,
                            LastSeenTicks = nowTicks
                        });
                    }
                    lock (vState)
                    {
                        emitDecoy = EvaluateVoiceKeepalivePing8Locked(
                            vState, nowTicks, true,
                            out escalationLevel, out shouldRotateSocket, out shouldReplay74B);
                        if (shouldRotateSocket)
                        {
                            Interlocked.Increment(ref _voiceKeepaliveRotations);
                            Interlocked.Increment(ref _voiceSilentRepunchCount);
                            Interlocked.Increment(ref _universalUdpEscalations);
                            if (shouldReplay74B && vState.Cached74BDiscovery != null && vState.Cached74BDiscovery.Length == 74)
                            {
                                replay74BPayload = vState.Cached74BDiscovery;
                                replayVoiceFlow = vState;
                            }
                        }
                        else if (emitDecoy)
                        {
                            Interlocked.Increment(ref _voiceSilentRepunchCount);
                            Interlocked.Increment(ref _universalUdpEscalations);
                        }
                    }
                }
            }
            bool isVoiceTraffic = isCandidate || isPing8 || isLearned ||
                PacketDesyncCodec.IsDiscordVoiceRangeIPv4(pkt.IPv4DstAddr, pkt.DstPort) ||
                PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(pkt.IPv4DstAddr, pkt.DstPort);

            bool disposeUdpSession = false;
            lock (session.SendLock)
            {
                if (!_running) return;
                if (isVoiceTraffic)
                {
                    session.UpgradeBuffersForVoiceLocked();
                }
                if (shouldRotateSocket)
                {
                    session.RotateOutSocketLocked();
                }
                Socket outSock = session.OutSocket;
                if (outSock == null) return;
                IPEndPoint dstEp = session.GetOrCreateDstEndpointLocked(pkt.IPv4DstAddr, pkt.DstPort);
                if (emitDecoy)
                {
                    try
                    {
                        // Live-wire proven universal 4-tier escalation: full-TTL (128) valid-checksum voice decoys
                        // (6x L0 -> 8x L1 -> 8x ZERO64 L2 -> 6x pre + 2x post L3; zero <=8 TTL cap, zero QUIC Initials!)
                        byte[] decoyTtls = IspStrategyCore.GetEscalatedUdpDecoyTtls(escalationLevel, 0);
                        if (decoyTtls != null && decoyTtls.Length > 0)
                        {
                            for (int q = 0; q < decoyTtls.Length; q++)
                            {
                                byte[] decoy = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(escalationLevel);
                                if (decoy == null || decoy.Length == 0) continue;
                                outSock.Ttl = decoyTtls[q];
                                outSock.SendTo(decoy, 0, decoy.Length, SocketFlags.None, dstEp);
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        try { outSock.Ttl = 128; } catch { }
                    }
                }
                if (shouldRotateSocket && shouldReplay74B && replay74BPayload != null && replay74BPayload.Length == 74)
                {
                    try
                    {
                        if (replayVoiceFlow != null)
                        {
                            Interlocked.Increment(ref replayVoiceFlow.SuppressNext74BEchoCount);
                        }
                        outSock.Ttl = 128;
                        outSock.SendTo(replay74BPayload, 0, 74, SocketFlags.None, dstEp);
                        Interlocked.Increment(ref _voiceSsrcRebindReplays);
                    }
                    catch { }
                }
                try
                {
                    outSock.SendTo(rxBuf, off, plen, SocketFlags.None, dstEp);
                }
                catch (SocketException)
                {
                    disposeUdpSession = true;
                }
                catch (ObjectDisposedException)
                {
                    disposeUdpSession = true;
                }
                if (!disposeUdpSession && emitDecoy && escalationLevel == UdpDesyncEscalationLevel.PostRealAndPad)
                {
                    try
                    {
                        outSock.Ttl = 128;
                        for (int p = 0; p < 2; p++)
                        {
                            byte[] postDecoy = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(UdpDesyncEscalationLevel.PostRealAndPad);
                            if (postDecoy != null && postDecoy.Length > 0)
                            {
                                outSock.SendTo(postDecoy, 0, postDecoy.Length, SocketFlags.None, dstEp);
                            }
                        }
                    }
                    catch { }
                }
            }
            if (disposeUdpSession)
            {
                try { session.Dispose(); } catch { }
            }
        }

        private static bool EvaluateVoiceFlowDecoyLocked(
            VoiceFlowState vState,
            bool isDiscordDisc,
            bool isStunNow,
            bool isDtlsNow,
            bool hasStunTxId,
            ulong stunTxHi,
            uint stunTxLo,
            long nowTicks,
            out bool wasRepunch,
            out UdpDesyncEscalationLevel escalationLevel,
            out bool shouldRotateSocket)
        {
            wasRepunch = false;
            shouldRotateSocket = false;
            Interlocked.Exchange(ref vState.LastSeenTicks, nowTicks);
            vState.TotalVoicePackets++;
            vState.HandshakeCount++;
            vState.SawHandshake = true;

            long lastInbound = Interlocked.Read(ref vState.LastInboundReplyTicks);
            if (lastInbound > 0 && lastInbound >= vState.LastOutboundAttemptTicks)
            {
                vState.EscalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
            }
            escalationLevel = vState.EscalationLevel;

            bool newStage = (isDiscordDisc && !vState.DiscSetupSent) ||
                            (isStunNow && !vState.StunSetupSent) ||
                            (isDtlsNow && !vState.DtlsSetupSent);

            if (!vState.SetupSent || newStage)
            {
                vState.SetupSent = true;
                if (isDiscordDisc) vState.DiscSetupSent = true;
                else if (isStunNow)
                {
                    vState.StunSetupSent = true;
                    if (hasStunTxId)
                    {
                        vState.HasLastStunTxId = true;
                        vState.LastStunTxIdHi = stunTxHi;
                        vState.LastStunTxIdLo = stunTxLo;
                    }
                    vState.LastOutboundStunTicks = nowTicks;
                }
                else if (isDtlsNow) vState.DtlsSetupSent = true;
                vState.LastRepunchTicks = nowTicks;
                vState.LastOutboundAttemptTicks = nowTicks;
                if (vState.FirstHandshakeAttemptTicks == 0 || lastInbound > 0)
                {
                    vState.FirstHandshakeAttemptTicks = nowTicks;
                }
                escalationLevel = (lastInbound > 0) ? UdpDesyncEscalationLevel.TtlLowRtp : vState.EscalationLevel;
                return true;
            }

            long silence1500Ticks = TimeSpan.FromMilliseconds(1500).Ticks;

            if (isStunNow)
            {
                bool sameStunTxId = hasStunTxId && vState.HasLastStunTxId &&
                    vState.LastStunTxIdHi == stunTxHi && vState.LastStunTxIdLo == stunTxLo;
                long prevStunTicks = vState.LastOutboundStunTicks;
                if (hasStunTxId)
                {
                    vState.HasLastStunTxId = true;
                    vState.LastStunTxIdHi = stunTxHi;
                    vState.LastStunTxIdLo = stunTxLo;
                }
                vState.LastOutboundStunTicks = nowTicks;

                // Healthy established voice calls: fresh periodic 5s STUN keepalives (new TxID after inbound reply)
                // pass through with 0 decoys. Escalate on STUN retransmit (same TxID) or >= 900ms unanswered STUN silence!
                bool stunUnanswered = prevStunTicks > 0 && lastInbound < prevStunTicks &&
                    (nowTicks - prevStunTicks) >= TimeSpan.FromMilliseconds(900).Ticks;
                bool repunchCooldownOk = (nowTicks - vState.LastRepunchTicks) >= TimeSpan.FromMilliseconds(900).Ticks;
                if ((sameStunTxId || stunUnanswered) && repunchCooldownOk)
                {
                    int nextLevel = Math.Min((int)vState.EscalationLevel + 1, (int)UdpDesyncEscalationLevel.PostRealAndPad);
                    vState.EscalationLevel = (UdpDesyncEscalationLevel)nextLevel;
                    vState.EscalationCount++;
                    escalationLevel = vState.EscalationLevel;
                    bool longSilence = (nowTicks - vState.FirstHandshakeAttemptTicks) >= silence1500Ticks ||
                                       (prevStunTicks > 0 && (nowTicks - prevStunTicks) >= silence1500Ticks);
                    shouldRotateSocket = (lastInbound == 0 && longSilence);
                    vState.LastRepunchTicks = nowTicks;
                    vState.LastOutboundAttemptTicks = nowTicks;
                    wasRepunch = true;
                    return true;
                }
                vState.LastOutboundAttemptTicks = nowTicks;
                return false;
            }

            bool universalSilence = (lastInbound == 0 || lastInbound < vState.LastOutboundAttemptTicks) &&
                                    (nowTicks - vState.LastRepunchTicks) >= silence1500Ticks;
            if (universalSilence ||
                WinDivertEngine.ShouldTriggerVoiceSilenceRepunch(
                    vState.FirstHandshakeAttemptTicks, lastInbound, vState.HandshakeCount, vState.LastRepunchTicks, nowTicks, true))
            {
                int nextLevel = Math.Min((int)vState.EscalationLevel + 1, (int)UdpDesyncEscalationLevel.PostRealAndPad);
                vState.EscalationLevel = (UdpDesyncEscalationLevel)nextLevel;
                vState.EscalationCount++;
                escalationLevel = vState.EscalationLevel;
                shouldRotateSocket = (lastInbound == 0 && (nowTicks - vState.FirstHandshakeAttemptTicks) >= silence1500Ticks);
                vState.LastRepunchTicks = nowTicks;
                vState.LastOutboundAttemptTicks = nowTicks;
                wasRepunch = true;
                return true;
            }
            return false;
        }

        internal bool EvaluateTunVoiceStunForTest(
            ushort localPort, ushort remotePort, uint remoteIpHostOrder,
            byte[] stunPayload, long nowTicks, out bool wasRepunch)
        {
            UdpDesyncEscalationLevel ignoredLevel;
            bool ignoredRotate;
            return EvaluateTunVoiceStunForTest(localPort, remotePort, remoteIpHostOrder, stunPayload, nowTicks,
                out wasRepunch, out ignoredLevel, out ignoredRotate);
        }

        internal bool EvaluateTunVoiceStunForTest(
            ushort localPort, ushort remotePort, uint remoteIpHostOrder,
            byte[] stunPayload, long nowTicks,
            out bool wasRepunch, out UdpDesyncEscalationLevel escalationLevel, out bool shouldRotateSocket)
        {
            ulong key = ((ulong)localPort << 48) ^ ((ulong)remotePort << 32) ^ remoteIpHostOrder;
            VoiceFlowState vState = _voiceFlows.GetOrAdd(key, _ => new VoiceFlowState
            {
                FirstSeenTicks = nowTicks,
                FirstHandshakeAttemptTicks = nowTicks,
                WindowStartTicks = nowTicks,
                LastSeenTicks = nowTicks
            });
            bool hasTx = stunPayload != null && stunPayload.Length >= 20;
            ulong hi = hasTx ? ParsedPacket.ReadUInt64Be(stunPayload, 8) : 0;
            uint lo = hasTx ? ParsedPacket.ReadUInt32Be(stunPayload, 16) : 0;
            lock (vState)
            {
                bool emit = EvaluateVoiceFlowDecoyLocked(
                    vState, false, true, false, hasTx, hi, lo, nowTicks,
                    out wasRepunch, out escalationLevel, out shouldRotateSocket);
                if (wasRepunch)
                {
                    Interlocked.Increment(ref _voiceSilentRepunchCount);
                    Interlocked.Increment(ref _universalUdpEscalations);
                }
                return emit;
            }
        }

        private const long VoiceKeepalivePing8TimeoutTicks = 5500L * TimeSpan.TicksPerMillisecond;
        private const long VoiceKeepaliveMinTwoPingSpacingTicks = 4500L * TimeSpan.TicksPerMillisecond;
        private const long VoiceKeepaliveRecentSrtpGuardTicks = 3000L * TimeSpan.TicksPerMillisecond;

        private static bool EvaluateVoiceKeepalivePing8Locked(
            VoiceFlowState vState,
            long nowTicks,
            bool tryInPlaceFirst,
            out UdpDesyncEscalationLevel escalationLevel,
            out bool shouldRotateSocket,
            out bool shouldReplay74B)
        {
            shouldRotateSocket = false;
            shouldReplay74B = false;
            Interlocked.Exchange(ref vState.LastSeenTicks, nowTicks);
            vState.TotalVoicePackets++;

            long lastPong8 = Interlocked.Read(ref vState.LastPong8RecvTicks);
            if (lastPong8 > 0 && vState.LastPing8SentTicks > 0 && lastPong8 >= vState.LastPing8SentTicks)
            {
                Volatile.Write(ref vState.UnansweredPing8Count, 0);
                vState.FirstUnansweredPing8Ticks = 0;
                vState.InPlaceEscalationTried = false;
            }

            // SSRC protection: NEVER rotate OutSocket OR accumulate UnansweredPing8Count while live SRTP/RTCP arrived within < 3000ms!
            long lastSrtp = Interlocked.Read(ref vState.LastSrtpRecvTicks);
            bool srtpRecentlyActive = lastSrtp > 0 && nowTicks >= lastSrtp && (nowTicks - lastSrtp) < VoiceKeepaliveRecentSrtpGuardTicks;
            if (srtpRecentlyActive)
            {
                Volatile.Write(ref vState.UnansweredPing8Count, 0);
                vState.FirstUnansweredPing8Ticks = 0;
                vState.LastPing8SentTicks = nowTicks;
                vState.LastOutboundAttemptTicks = nowTicks;
                vState.InPlaceEscalationTried = false;
                escalationLevel = vState.EscalationLevel;
                return false;
            }

            int count = Volatile.Read(ref vState.UnansweredPing8Count) + 1;
            Volatile.Write(ref vState.UnansweredPing8Count, count);
            if (count == 1 || vState.FirstUnansweredPing8Ticks == 0)
            {
                vState.FirstUnansweredPing8Ticks = nowTicks;
            }
            vState.LastPing8SentTicks = nowTicks;
            vState.LastOutboundAttemptTicks = nowTicks;

            long elapsedSinceFirstUnanswered = nowTicks - vState.FirstUnansweredPing8Ticks;
            long noPongAnchor = lastPong8 > 0 ? lastPong8 : vState.FirstSeenTicks;
            long elapsedWithoutPong = noPongAnchor > 0 ? (nowTicks - noPongAnchor) : elapsedSinceFirstUnanswered;

            bool timedOut = count >= 2 &&
                (elapsedSinceFirstUnanswered >= VoiceKeepalivePing8TimeoutTicks ||
                 (elapsedSinceFirstUnanswered >= VoiceKeepaliveMinTwoPingSpacingTicks &&
                  elapsedWithoutPong >= VoiceKeepalivePing8TimeoutTicks));

            if (timedOut)
            {
                int nextLevel = Math.Min((int)vState.EscalationLevel + 1, (int)UdpDesyncEscalationLevel.PostRealAndPad);
                if (nextLevel < (int)UdpDesyncEscalationLevel.TtlMidQuic)
                {
                    nextLevel = (int)UdpDesyncEscalationLevel.TtlMidQuic;
                }
                vState.EscalationLevel = (UdpDesyncEscalationLevel)nextLevel;
                vState.EscalationCount++;
                escalationLevel = vState.EscalationLevel;
                vState.LastRepunchTicks = nowTicks;

                // Stage 1: Escalate TTL=128 decoys IN-PLACE on the SAME NAT port first to preserve Spectrum SSRC binding!
                if (tryInPlaceFirst && !vState.InPlaceEscalationTried)
                {
                    vState.InPlaceEscalationTried = true;
                    shouldRotateSocket = false;
                    shouldReplay74B = false;
                    return true;
                }

                // Stage 2: Still dead (no SRTP < 3s AND no pong >= 5.5s after in-place attempt) -> rotate socket & replay 74B IP-Discovery!
                vState.InPlaceEscalationTried = false;
                shouldRotateSocket = true;
                shouldReplay74B = (vState.Cached74BDiscovery != null && vState.Cached74BDiscovery.Length == 74);
                Volatile.Write(ref vState.UnansweredPing8Count, 0);
                vState.FirstUnansweredPing8Ticks = 0;
                return true;
            }

            escalationLevel = vState.EscalationLevel;
            return false;
        }

        internal bool EvaluateTunVoiceKeepalivePing8ForTest(
            ushort localPort, ushort remotePort, uint remoteIpHostOrder,
            byte[] ping8Payload, long nowTicks,
            out bool shouldRotateSocket, out UdpDesyncEscalationLevel escalationLevel)
        {
            shouldRotateSocket = false;
            escalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
            if (!PacketDesyncCodec.IsDiscordKeepalivePing8B(ping8Payload, 0, ping8Payload != null ? ping8Payload.Length : 0))
                return false;

            ulong key = ((ulong)localPort << 48) ^ ((ulong)remotePort << 32) ^ remoteIpHostOrder;
            VoiceFlowState vState = _voiceFlows.GetOrAdd(key, _ => new VoiceFlowState
            {
                FirstSeenTicks = nowTicks,
                FirstHandshakeAttemptTicks = nowTicks,
                WindowStartTicks = nowTicks,
                LastSeenTicks = nowTicks
            });
            lock (vState)
            {
                bool ignoredReplay74B;
                bool emit = EvaluateVoiceKeepalivePing8Locked(
                    vState, nowTicks, false,
                    out escalationLevel, out shouldRotateSocket, out ignoredReplay74B);
                if (shouldRotateSocket)
                {
                    Interlocked.Increment(ref _voiceKeepaliveRotations);
                    Interlocked.Increment(ref _voiceSilentRepunchCount);
                    Interlocked.Increment(ref _universalUdpEscalations);
                }
                return emit;
            }
        }

        internal bool EvaluateTunVoiceKeepalivePing8WithSrtpForTest(
            ushort localPort, ushort remotePort, uint remoteIpHostOrder,
            byte[] ping8Payload, byte[] cached74BDiscovery, long lastSrtpTicks, long nowTicks,
            out bool shouldRotateSocket, out bool shouldReplay74B, out UdpDesyncEscalationLevel escalationLevel)
        {
            shouldRotateSocket = false;
            shouldReplay74B = false;
            escalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
            if (!PacketDesyncCodec.IsDiscordKeepalivePing8B(ping8Payload, 0, ping8Payload != null ? ping8Payload.Length : 0))
                return false;

            ulong key = ((ulong)localPort << 48) ^ ((ulong)remotePort << 32) ^ remoteIpHostOrder;
            VoiceFlowState vState = _voiceFlows.GetOrAdd(key, _ => new VoiceFlowState
            {
                FirstSeenTicks = nowTicks,
                FirstHandshakeAttemptTicks = nowTicks,
                WindowStartTicks = nowTicks,
                LastSeenTicks = nowTicks
            });
            lock (vState)
            {
                if (cached74BDiscovery != null && cached74BDiscovery.Length == 74)
                {
                    byte[] copy74 = new byte[74];
                    Buffer.BlockCopy(cached74BDiscovery, 0, copy74, 0, 74);
                    vState.Cached74BDiscovery = copy74;
                }
                if (lastSrtpTicks > 0)
                {
                    Interlocked.Exchange(ref vState.LastSrtpRecvTicks, lastSrtpTicks);
                    Interlocked.Exchange(ref vState.LastInboundReplyTicks, lastSrtpTicks);
                }

                bool emit = EvaluateVoiceKeepalivePing8Locked(
                    vState, nowTicks, true,
                    out escalationLevel, out shouldRotateSocket, out shouldReplay74B);
                if (shouldRotateSocket)
                {
                    Interlocked.Increment(ref _voiceKeepaliveRotations);
                    Interlocked.Increment(ref _voiceSilentRepunchCount);
                    Interlocked.Increment(ref _universalUdpEscalations);
                    if (shouldReplay74B)
                    {
                        Interlocked.Increment(ref _voiceSsrcRebindReplays);
                    }
                }
                else if (emit)
                {
                    Interlocked.Increment(ref _voiceSilentRepunchCount);
                    Interlocked.Increment(ref _universalUdpEscalations);
                }
                return emit;
            }
        }

        internal int GetVoiceFlowUnansweredPing8CountForTest(ushort localPort, ushort remotePort, uint remoteIpHostOrder)
        {
            ulong key = ((ulong)localPort << 48) ^ ((ulong)remotePort << 32) ^ remoteIpHostOrder;
            VoiceFlowState vState;
            if (_voiceFlows.TryGetValue(key, out vState))
            {
                return Volatile.Read(ref vState.UnansweredPing8Count);
            }
            return 0;
        }

        internal void ObserveInboundTunUdpReply(ushort localPort, ushort remotePort, uint remoteIpHostOrder, long nowTicks)
        {
            ObserveInboundTunUdpReply(localPort, remotePort, remoteIpHostOrder, nowTicks, false);
        }

        internal void ObserveInboundTunUdpReply(ushort localPort, ushort remotePort, uint remoteIpHostOrder, long nowTicks, bool isKeepalivePong8B)
        {
            bool ignoredSuppress;
            ObserveInboundTunUdpReplyDetailed(localPort, remotePort, remoteIpHostOrder, nowTicks, isKeepalivePong8B, !isKeepalivePong8B, false, out ignoredSuppress);
        }

        private void ObserveInboundTunUdpReplyDetailed(
            ushort localPort, ushort remotePort, uint remoteIpHostOrder, long nowTicks,
            bool isKeepalivePong8B, bool isSrtpOrRtcp, bool isDisc74Response, out bool suppressToTun)
        {
            suppressToTun = false;
            if (_voiceFlows.IsEmpty) return;
            ulong revKey = ((ulong)localPort << 48) ^ ((ulong)remotePort << 32) ^ remoteIpHostOrder;
            VoiceFlowState vState;
            if (_voiceFlows.TryGetValue(revKey, out vState))
            {
                Interlocked.Exchange(ref vState.LastInboundReplyTicks, nowTicks);
                if (isDisc74Response)
                {
                    int pendingSuppress = Volatile.Read(ref vState.SuppressNext74BEchoCount);
                    if (pendingSuppress > 0 && Interlocked.Decrement(ref vState.SuppressNext74BEchoCount) >= 0)
                    {
                        suppressToTun = true;
                        return;
                    }
                    if (Volatile.Read(ref vState.SuppressNext74BEchoCount) < 0)
                    {
                        Volatile.Write(ref vState.SuppressNext74BEchoCount, 0);
                    }
                }
                if (isSrtpOrRtcp)
                {
                    Interlocked.Exchange(ref vState.LastSrtpRecvTicks, nowTicks);
                }
                if (isKeepalivePong8B)
                {
                    lock (vState)
                    {
                        Interlocked.Exchange(ref vState.LastPong8RecvTicks, nowTicks);
                        Volatile.Write(ref vState.UnansweredPing8Count, 0);
                        vState.FirstUnansweredPing8Ticks = 0;
                        vState.InPlaceEscalationTried = false;
                        vState.EscalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
                    }
                }
                else if (Volatile.Read(ref vState.UnansweredPing8Count) == 0)
                {
                    vState.EscalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
                }
            }
        }

        internal static void AbortCloseRaceSocket(Socket s)
        {
            if (s == null) return;
            try { s.LingerState = new LingerOption(true, 0); } catch { }
            try { s.Close(); } catch { }
        }

        private static readonly byte[] DefaultOutboundKeepAliveValues = BuildTcpKeepAliveValues(1, 60000, 10000);
        private const int DefaultOutboundSocketBufferSize = 4194304; // 4 MB kernel R/S buffers (Window Scale negotiated on SYN; 0 bytes process WS!)
        private const int RaceLegSocketBufferSize = 131072;          // 128 KB kernel R/S buffers for speculative race legs (upsized only on winning socket!)

        private static byte[] BuildTcpKeepAliveValues(uint onOff, uint keepAliveTimeMs, uint keepAliveIntervalMs)
        {
            byte[] buf = new byte[12];
            BitConverter.GetBytes(onOff).CopyTo(buf, 0);
            BitConverter.GetBytes(keepAliveTimeMs).CopyTo(buf, 4);
            BitConverter.GetBytes(keepAliveIntervalMs).CopyTo(buf, 8);
            return buf;
        }

        private static void ApplyDefaultTcpKeepAlive(Socket s)
        {
            try { s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true); } catch { }
            try { s.IOControl(IOControlCode.KeepAliveValues, DefaultOutboundKeepAliveValues, null); } catch { }
        }

        private sealed class AsyncConnectWaitState
        {
            public bool Completed;
            public SocketError Error = SocketError.TimedOut;
            public int Refs = 2; // caller + async completion callback when ConnectAsync returns true
            public SocketAsyncEventArgs Saea;
            public EventHandler<SocketAsyncEventArgs> Handler;

            public void Release()
            {
                if (Interlocked.Decrement(ref Refs) == 0)
                {
                    SocketAsyncEventArgs saea = Saea;
                    if (saea != null)
                    {
                        EventHandler<SocketAsyncEventArgs> handler = Handler;
                        if (handler != null)
                        {
                            try { saea.Completed -= handler; } catch { }
                        }
                        try { saea.Dispose(); } catch { }
                    }
                    Saea = null;
                    Handler = null;
                }
            }
        }

        private Socket DialPhysicalOutboundTcp(IPAddress dstIp, ushort dstPort, int timeoutMs)
        {
            int ignoredRtt;
            return DialPhysicalOutboundTcp(dstIp, dstPort, timeoutMs, out ignoredRtt, null, null);
        }

        private Socket DialPhysicalOutboundTcp(
            IPAddress dstIp,
            ushort dstPort,
            int timeoutMs,
            out int synRttMs,
            Action<Socket> registerInFlightSocket = null,
            Func<bool> isCancelled = null,
            int socketBufferSize = DefaultOutboundSocketBufferSize)
        {
            synRttMs = 0;
            if (isCancelled != null && isCancelled()) return null;
            Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                int sockBufSize = socketBufferSize > 0 ? socketBufferSize : DefaultOutboundSocketBufferSize;
                try { s.NoDelay = true; } catch { }
                try { s.ReceiveBufferSize = sockBufSize; } catch { }
                try { s.SendBufferSize = sockBufSize; } catch { }
                ApplyDefaultTcpKeepAlive(s);
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, dstIp);
                if (registerInFlightSocket != null)
                {
                    registerInFlightSocket(s);
                    if (isCancelled != null && isCancelled())
                    {
                        AbortCloseRaceSocket(s);
                        return null;
                    }
                }
                var sw = Stopwatch.StartNew();
                var saea = new SocketAsyncEventArgs();
                saea.RemoteEndPoint = new IPEndPoint(dstIp, dstPort);
                var waitState = new AsyncConnectWaitState { Saea = saea };
                EventHandler<SocketAsyncEventArgs> onCompleted = delegate(object sender, SocketAsyncEventArgs e)
                {
                    lock (waitState)
                    {
                        waitState.Error = e.SocketError;
                        waitState.Completed = true;
                        Monitor.Pulse(waitState);
                    }
                    waitState.Release();
                };
                waitState.Handler = onCompleted;
                saea.Completed += onCompleted;
                bool pending;
                try
                {
                    pending = s.ConnectAsync(saea);
                }
                catch
                {
                    waitState.Refs = 1;
                    waitState.Release();
                    AbortCloseRaceSocket(s);
                    return null;
                }

                if (!pending)
                {
                    SocketError syncErr = saea.SocketError;
                    waitState.Refs = 1;
                    waitState.Release();
                    if (syncErr != SocketError.Success)
                    {
                        AbortCloseRaceSocket(s);
                        return null;
                    }
                }
                else
                {
                    bool timedOut = false;
                    SocketError asyncErr = SocketError.TimedOut;
                    lock (waitState)
                    {
                        if (!waitState.Completed && timeoutMs > 0)
                        {
                            Monitor.Wait(waitState, timeoutMs);
                        }
                        if (waitState.Completed)
                        {
                            asyncErr = waitState.Error;
                        }
                        else
                        {
                            timedOut = true;
                        }
                    }
                    if (timedOut)
                    {
                        try { Socket.CancelConnectAsync(saea); } catch { }
                        AbortCloseRaceSocket(s);
                        waitState.Release();
                        return null;
                    }
                    waitState.Release();
                    if (asyncErr != SocketError.Success)
                    {
                        AbortCloseRaceSocket(s);
                        return null;
                    }
                }
                sw.Stop();
                synRttMs = Math.Max(1, (int)Math.Min(int.MaxValue, sw.ElapsedMilliseconds));
                return s;
            }
            catch
            {
                AbortCloseRaceSocket(s);
                return null;
            }
        }

        private static void EvictHalfEntries<TKey, TVal>(
            ConcurrentDictionary<TKey, TVal> dict,
            Func<TVal, long> getTimestampTicks,
            long expiredBeforeTicks,
            int targetCount)
        {
            if (dict == null || dict.Count <= targetCount) return;
            // Pass 1: evict expired entries first
            foreach (var kv in dict)
            {
                if (getTimestampTicks(kv.Value) <= expiredBeforeTicks)
                {
                    TVal ignored;
                    dict.TryRemove(kv.Key, out ignored);
                }
            }
            if (dict.Count <= targetCount) return;

            // Pass 2: evict oldest entries down to targetCount (never blunt .Clear() wipe!)
            var entries = new List<KeyValuePair<TKey, long>>(dict.Count);
            foreach (var kv in dict)
            {
                entries.Add(new KeyValuePair<TKey, long>(kv.Key, getTimestampTicks(kv.Value)));
            }
            entries.Sort((a, b) => a.Value.CompareTo(b.Value));
            int toRemove = Math.Max(1, entries.Count - targetCount);
            for (int i = 0; i < toRemove && i < entries.Count; i++)
            {
                TVal ignored;
                dict.TryRemove(entries[i].Key, out ignored);
            }
        }

        private bool TryGetCachedTunStrategy(string hostKey, out UserspaceDesyncStrategy strategy, out bool preferPreHeaderOob)
        {
            int ignoredMs;
            return TryGetCachedTunStrategy(hostKey, out strategy, out preferPreHeaderOob, out ignoredMs);
        }

        private bool TryGetCachedTunStrategy(string hostKey, out UserspaceDesyncStrategy strategy, out bool preferPreHeaderOob, out int lastHandshakeMs)
        {
            strategy = ColdStartForeignDefaultStrategy;
            preferPreHeaderOob = false;
            lastHandshakeMs = 0;
            if (!string.IsNullOrEmpty(hostKey))
            {
                TunStrategyEntry entry;
                long cutoff = NowUtcTicks() - TimeSpan.FromMinutes(30).Ticks;
                if (_wintunStrategyCache.TryGetValue(hostKey, out entry) && entry.UpdatedAtTicks >= cutoff)
                {
                    strategy = entry.Strategy;
                    preferPreHeaderOob = entry.PreferPreHeaderOob;
                    lastHandshakeMs = entry.LastHandshakeMs;
                    return true;
                }
                // Parent cluster / domain cache inheritance (e.g. rr3---sn-xapbiu-ov1e.googlevideo.com -> sn-xapbiu-ov1e.googlevideo.com,
                // c-arn06-46b5038d.discord.media -> discord.media) eliminates cold races on rapid Shorts swipes & Discord voice/WSS shards!
                // Never inherit across sibling shards from clusters with confirmed dead-443 nodes (e.g. sn-u14g55-*).
                string parentKey = GetParentCacheKey(hostKey);
                if (!string.IsNullOrEmpty(parentKey) &&
                    !string.Equals(parentKey, hostKey, StringComparison.OrdinalIgnoreCase) &&
                    !IsDead443ClusterParentKey(parentKey) &&
                    _wintunStrategyCache.TryGetValue(parentKey, out entry) &&
                    entry.UpdatedAtTicks >= cutoff)
                {
                    strategy = entry.Strategy;
                    preferPreHeaderOob = entry.PreferPreHeaderOob;
                    lastHandshakeMs = entry.LastHandshakeMs;
                    return true;
                }
            }
            return false;
        }

        private UserspaceDesyncStrategy GetCachedOrDefaultTunStrategy(string hostKey, bool isYoutube)
        {
            UserspaceDesyncStrategy cached;
            bool ignoredPreOob;
            if (TryGetCachedTunStrategy(hostKey, out cached, out ignoredPreOob))
                return cached;
            return isYoutube ? UserspaceDesyncStrategy.OobSniSplit : ColdStartForeignDefaultStrategy;
        }

        private void RecordTunStrategySuccess(string hostKey, UserspaceDesyncStrategy strategy)
        {
            RecordTunStrategySuccess(hostKey, strategy, strategy == UserspaceDesyncStrategy.OobSniSplit, 0, null, true);
        }

        private void RecordTunStrategySuccess(
            string hostKey,
            UserspaceDesyncStrategy strategy,
            bool preferPreHeaderOob,
            int lastHandshakeMs = 0,
            string dstIpStr = null,
            bool recordIspTelemetry = true)
        {
            if (string.IsNullOrEmpty(hostKey)) return;
            long now = NowUtcTicks();
            if (_wintunStrategyCache.Count >= 1024)
            {
                EvictHalfEntries(_wintunStrategyCache, e => e.UpdatedAtTicks, now - TimeSpan.FromMinutes(30).Ticks, 512);
            }
            int smoothedMs = lastHandshakeMs > 0 ? lastHandshakeMs : 0;
            TunStrategyEntry prevEntry;
            if (smoothedMs > 0 && _wintunStrategyCache.TryGetValue(hostKey, out prevEntry) &&
                prevEntry != null && prevEntry.Strategy == strategy && prevEntry.LastHandshakeMs > 0)
            {
                smoothedMs = ((prevEntry.LastHandshakeMs * 3) + smoothedMs) / 4;
            }
            TunStrategyEntry entry = new TunStrategyEntry
            {
                Strategy = strategy,
                PreferPreHeaderOob = preferPreHeaderOob,
                LastHandshakeMs = smoothedMs,
                UpdatedAtTicks = now
            };
            _wintunStrategyCache[hostKey] = entry;
            string parentKey = GetParentCacheKey(hostKey);
            if (!string.IsNullOrEmpty(parentKey) &&
                !string.Equals(parentKey, hostKey, StringComparison.OrdinalIgnoreCase) &&
                !IsDead443ClusterParentKey(parentKey))
            {
                _wintunStrategyCache[parentKey] = entry;
            }
            if (recordIspTelemetry)
            {
                IspStrategyCore.RecordProvisionalSuccess(hostKey, dstIpStr, MapUserspaceToKernelStrategy(strategy));
            }
        }

        private static KernelTlsStrategy MapUserspaceToKernelStrategy(UserspaceDesyncStrategy strategy)
        {
            switch (strategy)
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

        internal bool IsSingleRecordOnlyHost(string hostKey)
        {
            if (string.IsNullOrEmpty(hostKey)) return false;
            long now = NowUtcTicks();
            long expires;
            if (_singleRecordOnlyHosts.TryGetValue(hostKey, out expires))
            {
                if (now < expires) return true;
                long ignored;
                _singleRecordOnlyHosts.TryRemove(hostKey, out ignored);
            }
            string parentKey = GetParentCacheKey(hostKey);
            if (!string.IsNullOrEmpty(parentKey) &&
                !string.Equals(parentKey, hostKey, StringComparison.OrdinalIgnoreCase) &&
                _singleRecordOnlyHosts.TryGetValue(parentKey, out expires))
            {
                if (now < expires) return true;
                long ignored;
                _singleRecordOnlyHosts.TryRemove(parentKey, out ignored);
            }
            return false;
        }

        internal void MarkHostSingleRecordOnly(string hostKey)
        {
            if (string.IsNullOrEmpty(hostKey)) return;
            long now = NowUtcTicks();
            if (_singleRecordOnlyHosts.Count >= 512)
            {
                EvictHalfEntries(_singleRecordOnlyHosts, exp => exp, now, 256);
            }
            long expires = now + SingleRecordOnlyHostTtlTicks;
            _singleRecordOnlyHosts[hostKey] = expires;
            string parentKey = GetParentCacheKey(hostKey);
            if (!string.IsNullOrEmpty(parentKey) &&
                !string.Equals(parentKey, hostKey, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(parentKey, "googlevideo.com", StringComparison.OrdinalIgnoreCase))
            {
                _singleRecordOnlyHosts[parentKey] = expires;
            }
        }

        internal static bool IsMultiRecordDesyncStrategy(UserspaceDesyncStrategy strategy)
        {
            return strategy != UserspaceDesyncStrategy.SldRecord3Tcp1BFlush;
        }

        internal void OnBridgeClientCertRejectAlert(string strategyKey, UserspaceDesyncStrategy failedStrategy)
        {
            if (string.IsNullOrEmpty(strategyKey)) return;
            if (!IsMultiRecordDesyncStrategy(failedStrategy)) return;
            Interlocked.Increment(ref _clientCertRejectSelfHeals);
            EvictTunStrategyCache(strategyKey);
            MarkHostSingleRecordOnly(strategyKey);
        }

        internal static bool ShouldProbePlainIntactFirst(bool isStrictTspuHost, bool hasCachedForeign, bool isSingleRecordOnly)
        {
            return !isStrictTspuHost && !hasCachedForeign && !isSingleRecordOnly;
        }

        internal void EvictTunStrategyCache(string strategyKey)
        {
            if (string.IsNullOrEmpty(strategyKey)) return;
            TunStrategyEntry removed;
            _wintunStrategyCache.TryRemove(strategyKey, out removed);
            string parentKey = GetParentCacheKey(strategyKey);
            if (!string.IsNullOrEmpty(parentKey) &&
                !string.Equals(parentKey, strategyKey, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(parentKey, "googlevideo.com", StringComparison.OrdinalIgnoreCase))
            {
                TunStrategyEntry parentRemoved;
                _wintunStrategyCache.TryRemove(parentKey, out parentRemoved);
            }
        }

        internal bool HasCachedTunStrategyForTest(string hostKey)
        {
            UserspaceDesyncStrategy ignoredStrat;
            bool ignoredPreOob;
            return TryGetCachedTunStrategy(hostKey, out ignoredStrat, out ignoredPreOob);
        }

        internal void SeedCachedTunStrategyForTest(string hostKey, UserspaceDesyncStrategy strategy, bool preferPreHeaderOob = true)
        {
            RecordTunStrategySuccess(hostKey, strategy, preferPreHeaderOob, 0, null, recordIspTelemetry: false);
        }

        internal void RecordTunStrategySuccessForTest(string hostKey, string dstIpStr, UserspaceDesyncStrategy strategy, bool preferPreHeaderOob = false)
        {
            RecordTunStrategySuccess(hostKey, strategy, preferPreHeaderOob, 120, dstIpStr, recordIspTelemetry: true);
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
            if (b0 == 172u && b1 == 253u) return true; // Google 172.253.0.0/16 (video-stats / GFE)
            if (b0 == 216u && b1 == 58u && b2 >= 192u) return true;
            if (b0 == 216u && b1 == 239u && b2 >= 32u && b2 <= 63u) return true;
            if (b0 == 209u && b1 == 85u && b2 >= 128u) return true;
            if (b0 == 64u && b1 == 233u && b2 >= 160u && b2 <= 191u) return true;
            if (b0 == 108u && b1 == 177u && b2 <= 127u) return true;
            if (b0 == 192u && (b1 == 178u || b1 == 179u)) return true; // Google 192.178.0.0/15 (ytimg / YouTube edge)
            return false;
        }

        internal static bool IsGlobalGoogleGgcIpv4(uint ipHostOrder)
        {
            return IsGoogleGlobalGgcIpv4(ipHostOrder);
        }

        internal static bool IsLocalIspOrNonGoogleGgc(uint ipHostOrder, string hostHint)
        {
            if (IsLocalIspGgcIpv4(ipHostOrder)) return true;
            return !string.IsNullOrEmpty(hostHint) &&
                   IsGoogleVideoHost(hostHint) &&
                   !IsGoogleGlobalGgcIpv4(ipHostOrder);
        }

        internal static bool IsPlainFirstBankOrWafHost(string hostHint)
        {
            if (string.IsNullOrWhiteSpace(hostHint)) return false;
            string h = hostHint.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0) return false;
            if (h.EndsWith(".bank", StringComparison.Ordinal) ||
                h.IndexOf("-bank.", StringComparison.Ordinal) >= 0 ||
                h.StartsWith("bank.", StringComparison.Ordinal) ||
                h.IndexOf("ddos-guard", StringComparison.Ordinal) >= 0 ||
                h.IndexOf("stormwall", StringComparison.Ordinal) >= 0 ||
                h.IndexOf("qrator", StringComparison.Ordinal) >= 0)
                return true;
            return h == "amd.online" || h.EndsWith(".amd.online", StringComparison.Ordinal) ||
                   h == "paypal.com" || h.EndsWith(".paypal.com", StringComparison.Ordinal) ||
                   h == "stripe.com" || h.EndsWith(".stripe.com", StringComparison.Ordinal) ||
                   h == "adyen.com" || h.EndsWith(".adyen.com", StringComparison.Ordinal) ||
                   h == "wise.com" || h.EndsWith(".wise.com", StringComparison.Ordinal) ||
                   h == "revolut.com" || h.EndsWith(".revolut.com", StringComparison.Ordinal) ||
                   h == "n26.com" || h.EndsWith(".n26.com", StringComparison.Ordinal) ||
                   h == "monzo.com" || h.EndsWith(".monzo.com", StringComparison.Ordinal) ||
                   h == "chase.com" || h.EndsWith(".chase.com", StringComparison.Ordinal) ||
                   h == "bankofamerica.com" || h.EndsWith(".bankofamerica.com", StringComparison.Ordinal) ||
                   h == "citibank.com" || h.EndsWith(".citibank.com", StringComparison.Ordinal) ||
                   h == "hsbc.com" || h.EndsWith(".hsbc.com", StringComparison.Ordinal) ||
                   h == "barclays.co.uk" || h.EndsWith(".barclays.co.uk", StringComparison.Ordinal) ||
                   h == "deutsche-bank.de" || h.EndsWith(".deutsche-bank.de", StringComparison.Ordinal) ||
                   h == "ing.com" || h.EndsWith(".ing.com", StringComparison.Ordinal);
        }

        internal static bool HasRealGgcRequestBytes(byte[] buf, int off, int len)
        {
            int ignoredRemaining = 0;
            return HasRealGgcRequestBytes(buf, off, len, ref ignoredRemaining);
        }

        internal static bool HasRealGgcRequestBytes(byte[] buf, int off, int len, ref int tlsRecordRemaining)
        {
            byte[] ignoredCarry = null;
            int ignoredCarryLen = 0;
            return HasRealGgcRequestBytes(buf, off, len, ref tlsRecordRemaining, ref ignoredCarry, ref ignoredCarryLen);
        }

        internal static bool HasRealGgcRequestBytes(
            byte[] buf, int off, int len, ref int tlsRecordRemaining, ref byte[] tlsHeaderCarry, ref int tlsHeaderCarryLen)
        {
            if (buf == null || len <= 0 || off < 0 || off + len > buf.Length)
                return false;
            // v2.4.0: Track split/multi-chunk TLS records (>16KB TLS 1.3 AppData up to 16645B or partial SendAsync chunks)
            // plus 0..4B split TLS record headers across C2R writes so continuation bytes NEVER fall through to "return len >= 80".
            if (tlsRecordRemaining > 0)
            {
                if (len < tlsRecordRemaining)
                {
                    tlsRecordRemaining -= len;
                    return false;
                }
                int skip = tlsRecordRemaining;
                tlsRecordRemaining = 0;
                off += skip;
                len -= skip;
                if (len <= 0)
                    return false;
            }
            int end = off + len;
            int pos = off;
            bool foundRealAppRecord = false;
            bool sawTlsBoundary = false;

            if (tlsHeaderCarryLen > 0)
            {
                if (tlsHeaderCarry == null || tlsHeaderCarry.Length < 5)
                {
                    tlsHeaderCarryLen = 0;
                }
                else
                {
                    int need = 5 - tlsHeaderCarryLen;
                    if (len < need)
                    {
                        Buffer.BlockCopy(buf, pos, tlsHeaderCarry, tlsHeaderCarryLen, len);
                        tlsHeaderCarryLen += len;
                        return false;
                    }
                    Buffer.BlockCopy(buf, pos, tlsHeaderCarry, tlsHeaderCarryLen, need);
                    pos += need;
                    tlsHeaderCarryLen = 0;
                    byte cType = tlsHeaderCarry[0];
                    int cBodyLen = (tlsHeaderCarry[3] << 8) | tlsHeaderCarry[4];
                    if ((cType != 0x14 && cType != 0x15 && cType != 0x16 && cType != 0x17) ||
                        tlsHeaderCarry[1] != 0x03 || tlsHeaderCarry[2] > 0x04 ||
                        cBodyLen > 16640)
                    {
                        tlsRecordRemaining = 0;
                        return false;
                    }
                    sawTlsBoundary = true;
                    if (pos + cBodyLen > end)
                    {
                        tlsRecordRemaining = (pos + cBodyLen) - end;
                        return false;
                    }
                    if (cType == 0x17 && (5 + cBodyLen) >= MinRealGgcTlsAppDataRecordBytes)
                        foundRealAppRecord = true;
                    pos += cBodyLen;
                    if (pos == end)
                        return foundRealAppRecord;
                }
            }

            if (!sawTlsBoundary)
            {
                if ((end - pos) < LocalIspGgcMinWriteBytesForStall)
                    return false;
                if (!((end - pos) >= 5 &&
                      (buf[pos] == 0x14 || buf[pos] == 0x15 || buf[pos] == 0x16 || buf[pos] == 0x17) &&
                      buf[pos + 1] == 0x03 && buf[pos + 2] <= 0x04))
                {
                    return (end - pos) >= LocalIspGgcMinRequestBytesForStall;
                }
            }

            // Continue scanning ALL TLS records (including 0x17 ApplicationData after 0x14/0x15/0x16 in the same buffer),
            // capping valid TLS record body length at 16640B (RFC 8446 max TLSCiphertext) and carrying partial 1..4B headers.
            while (pos + 5 <= end)
            {
                byte recType = buf[pos];
                int bodyLen = (buf[pos + 3] << 8) | buf[pos + 4];
                if ((recType != 0x14 && recType != 0x15 && recType != 0x16 && recType != 0x17) ||
                    buf[pos + 1] != 0x03 || buf[pos + 2] > 0x04 ||
                    bodyLen > 16640)
                {
                    tlsRecordRemaining = 0;
                    tlsHeaderCarryLen = 0;
                    return false;
                }
                int recTotal = 5 + bodyLen;
                if (pos + recTotal > end)
                {
                    tlsRecordRemaining = (pos + recTotal) - end;
                    return false;
                }
                if (recType == 0x17 && recTotal >= MinRealGgcTlsAppDataRecordBytes)
                    foundRealAppRecord = true;
                pos += recTotal;
            }
            if (pos < end)
            {
                int remHdr = end - pos;
                if (tlsHeaderCarry == null || tlsHeaderCarry.Length < 5)
                    tlsHeaderCarry = new byte[5];
                Buffer.BlockCopy(buf, pos, tlsHeaderCarry, 0, remHdr);
                tlsHeaderCarryLen = remHdr;
                return false;
            }
            return foundRealAppRecord;
        }

        internal static bool ShouldUpgradeLazyYoutubeClientHello(string hostHint, uint dstIpHostOrder)
        {
            if (!string.IsNullOrEmpty(hostHint))
            {
                return IsGoogleVideoHost(hostHint) || PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(hostHint);
            }
            return IsKnownGgcSubnetIpv4(dstIpHostOrder);
        }

        private void TouchYoutubeOrGgcActivity()
        {
            Interlocked.Exchange(ref _lastYoutubeOrGgcActivityTicks, NowUtcTicks());
        }

        internal static int ComputeGgcRaceBudgetMs(uint dstIpHostOrder, string hostHint, int synRttMs)
        {
            if (dstIpHostOrder != 0u && !IsLocalIspOrNonGoogleGgc(dstIpHostOrder, hostHint) &&
                IsGoogleGlobalGgcIpv4(dstIpHostOrder) && synRttMs > 0)
            {
                return Math.Min(GgcParallelRaceBudgetMs, Math.Max(750, synRttMs * 6));
            }
            return GgcParallelRaceBudgetMs;
        }

        internal static bool IsServerSpeaksFirstPort443Host(string hostHint)
        {
            if (string.IsNullOrWhiteSpace(hostHint)) return false;
            string h = hostHint.Trim().TrimEnd('.').ToLowerInvariant();
            return h == "ssh.github.com" ||
                   h == "altssh.gitlab.com" ||
                   h == "ssh.dev.azure.com" ||
                   h.StartsWith("ssh.", StringComparison.Ordinal) ||
                   h.StartsWith("altssh.", StringComparison.Ordinal);
        }

        private void BackfillHostHintByIp(uint ipHostOrder, string host)
        {
            if (ipHostOrder == 0u || string.IsNullOrWhiteSpace(host)) return;
            long now = NowUtcTicks();
            if (_hostHintByIp.Count >= 2048)
            {
                EvictHalfEntries(_hostHintByIp, e => e.UpdatedAtTicks, now - TimeSpan.FromMinutes(60).Ticks, 1024);
            }
            string normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
            HostHintEntry existing;
            if (!IsGoogleVideoHost(normalized) &&
                _hostHintByIp.TryGetValue(ipHostOrder, out existing) &&
                existing != null && IsGoogleVideoHost(existing.Host))
            {
                return;
            }
            _hostHintByIp[ipHostOrder] = new HostHintEntry { Host = normalized, UpdatedAtTicks = now };
        }

        internal void MarkDead443ClusterParent(string hostHint)
        {
            if (string.IsNullOrWhiteSpace(hostHint)) return;
            string parent = GetParentCacheKey(hostHint);
            if (string.IsNullOrEmpty(parent) || !parent.StartsWith("sn-", StringComparison.OrdinalIgnoreCase))
                return;
            long now = NowUtcTicks();
            if (_dead443ClusterParentKeys.Count >= 256)
            {
                EvictHalfEntries(_dead443ClusterParentKeys, exp => exp, now, 128);
            }
            _dead443ClusterParentKeys[parent] = now + Dead443ClusterParentTtlTicks;
            TunStrategyEntry ignored;
            _wintunStrategyCache.TryRemove(parent, out ignored);
        }

        internal bool IsDead443ClusterParentKey(string parentKey)
        {
            if (string.IsNullOrEmpty(parentKey) || _dead443ClusterParentKeys.IsEmpty)
                return false;
            long expires;
            if (!_dead443ClusterParentKeys.TryGetValue(parentKey, out expires))
                return false;
            if (NowUtcTicks() < expires)
                return true;
            long ignored;
            _dead443ClusterParentKeys.TryRemove(parentKey, out ignored);
            return false;
        }

        internal bool HasRecentLocalIspGgcStall(uint ipHostOrder, long nowTicks)
        {
            if (ipHostOrder == 0u) return false;
            LocalIspGgcStallEntry entry;
            if (_localIspGgcLastStallTicks.TryGetValue(ipHostOrder, out entry) && entry != null)
            {
                lock (entry)
                {
                    if (entry.LastStallTicks > 0 && nowTicks >= entry.LastStallTicks &&
                        (nowTicks - entry.LastStallTicks) <= LocalIspGgcRetryStallWindowTicks &&
                        entry.StallCount >= LocalIspGgcRetryStallCountThreshold)
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        internal void RecordLocalIspGgcStallTimestamp(uint ipHostOrder, long nowTicks)
        {
            if (ipHostOrder == 0u) return;
            if (_localIspGgcLastStallTicks.Count >= 128)
            {
                EvictHalfEntries(_localIspGgcLastStallTicks, e => e != null ? e.LastStallTicks : 0L, nowTicks - TimeSpan.FromSeconds(30).Ticks, 64);
            }
            LocalIspGgcStallEntry entry = _localIspGgcLastStallTicks.GetOrAdd(ipHostOrder, _ => new LocalIspGgcStallEntry());
            lock (entry)
            {
                if (entry.LastStallTicks > 0 && nowTicks >= entry.LastStallTicks &&
                    (nowTicks - entry.LastStallTicks) <= LocalIspGgcRetryStallWindowTicks)
                {
                    entry.StallCount++;
                }
                else
                {
                    entry.StallCount = 1;
                }
                entry.LastStallTicks = nowTicks;
            }
        }

        internal int LoadPersistedDead443GlobalGgcIps()
        {
            var persisted = IspStrategyCore.GetPersistedDead443GlobalGgcIps();
            if (persisted == null || persisted.Length == 0) return 0;
            long now = NowUtcTicks();
            long maxExp = now + TimeSpan.FromHours(IspStrategyCore.PersistedDead443GlobalGgcTtlHours).Ticks;
            int loaded = 0;
            for (int i = 0; i < persisted.Length; i++)
            {
                uint ip = persisted[i].Key;
                long exp = persisted[i].Value;
                if (!IsGlobalGoogleGgcIpv4(ip) || exp <= now) continue;
                _dead443GgcIps[ip] = new Dead443GgcEntry
                {
                    ExpiresAtTicks = exp > maxExp ? maxExp : exp,
                    NextProbeTicks = now + TimeSpan.FromSeconds(Math.Min(120, 5 + (loaded * 2))).Ticks,
                    ProbeIntervalTicks = Dead443GgcProbeIntervalTicks
                };
                loaded++;
            }
            return loaded;
        }

        internal void PromoteConfirmedDead443GlobalGgc(uint ipHostOrder, string hostHint, bool isPinnedGgc443)
        {
            if (ipHostOrder == 0u || !IsGlobalGoogleGgcIpv4(ipHostOrder)) return;
            RecordDead443GgcIp(ipHostOrder, persistConfirmedGlobalGgc: true);
            IspStrategyCore.RecordBlackholedTcp443Ip(ipHostOrder, hostHint, true);
            if (!string.IsNullOrEmpty(hostHint))
            {
                MarkDead443ClusterParent(hostHint);
                if (isPinnedGgc443 || DohResolver.IsClusterPinnedGgcHost(hostHint))
                {
                    DohResolver.RecordPopHealthFeedback(ipHostOrder, -1, true);
                }
            }
        }

        internal static bool IsGoogleVideoHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.');
            return h.Equals("googlevideo.com", StringComparison.OrdinalIgnoreCase) ||
                   h.EndsWith(".googlevideo.com", StringComparison.OrdinalIgnoreCase) ||
                   h.EndsWith(".c.youtube.com", StringComparison.OrdinalIgnoreCase);
        }

        private bool ShouldRouteDead443Immediately(uint ipv4HostOrder, string hostHint)
        {
            // Local ISP GGC (95.181.16.x, 79.133.*, 85.249.*, 188.234.*, etc.):
            // NEVER let 600s IspStrategyCore blackhole lock it out for 10 min; honor only short-TTL _dead443GgcIps
            // (and shared DohResolver dead-sibling state when not already probing locally)!
            if (IsLocalIspOrNonGoogleGgc(ipv4HostOrder, hostHint))
            {
                if (_dead443GgcIps.ContainsKey(ipv4HostOrder))
                    return ShouldFastFailDead443Ggc(ipv4HostOrder);
                return DohResolver.IsGgcSiblingKnownDead(ipv4HostOrder);
            }
            if ((string.IsNullOrEmpty(hostHint) || IsGoogleVideoHost(hostHint)))
            {
                if (_dead443GgcIps.ContainsKey(ipv4HostOrder))
                    return ShouldFastFailDead443Ggc(ipv4HostOrder);
                if (DohResolver.IsGgcSiblingKnownDead(ipv4HostOrder))
                    return true;
            }
            return IspStrategyCore.IsBlackholedTcp443Ip(ipv4HostOrder, hostHint, true);
        }

        private void OnBridgePostTlsSilentStall(uint dstIpHostOrder, string strategyKey, string dstIpStr, bool isMidVideoGlobalStall = false)
        {
            if (_running && (_vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive))
                return;
            Interlocked.Increment(ref _postTlsStallPromotions);
            if (isMidVideoGlobalStall)
            {
                Interlocked.Increment(ref _globalGgcMidVideoStallAborts);
            }
            bool isLocalIspGgc = IsLocalIspOrNonGoogleGgc(dstIpHostOrder, strategyKey);
            // Local ISP GGC cold SABR cache misses (e.g. 95.181.16.12 hanging on uncached Short):
            // abort ONLY the stalled request at 3500ms (4500ms on retry within 10s, 6000ms on heavily-reused streams)
            // and NEVER evict its healthy strategy cache or blacklist its IP (hot videos stream at 320-400 Mbps on the same cached strategy!).
            if (!isLocalIspGgc && !string.IsNullOrEmpty(strategyKey))
            {
                EvictTunStrategyCache(strategyKey);
            }
            // v2.4.0: Do NOT blacklist global GGCs (e.g. 209.85.226.148) into 30-min _dead443GgcIps from post-TLS slowness;
            // only confirmed SYN/TLS handshake failure strikes dead-443. Reconnect races cleanly on evicted cache.
        }

        internal bool RecordMidStreamThrottleStrikeAndCheckConfirmed(string strategyKey)
        {
            if (string.IsNullOrEmpty(strategyKey)) return false;
            long now = NowUtcTicks();
            if (_midStreamThrottleStrikes.Count >= 256)
            {
                EvictHalfEntries(_midStreamThrottleStrikes, e => e.WindowStartTicks, now - MidStreamThrottleConfirmWindowTicks, 128);
            }
            MidStreamThrottleStrikeState state = _midStreamThrottleStrikes.GetOrAdd(strategyKey, _ => new MidStreamThrottleStrikeState());
            lock (state)
            {
                if (state.WindowStartTicks <= 0 || (now - state.WindowStartTicks) > MidStreamThrottleConfirmWindowTicks)
                {
                    state.WindowStartTicks = now;
                    state.Strikes = 1;
                    return false;
                }
                state.Strikes++;
                if (state.Strikes >= MidStreamThrottleConfirmThreshold)
                {
                    state.Strikes = 0;
                    state.WindowStartTicks = now;
                    return true;
                }
                return false;
            }
        }

        internal static bool IsMidStreamThrottleSocketError(SocketError err)
        {
            return err == SocketError.ConnectionReset ||
                   err == SocketError.ConnectionAborted ||
                   err == SocketError.NetworkReset;
        }

        private void OnBridgeMidStreamThrottle(string strategyKey, string dstIpStr, UserspaceDesyncStrategy throttledStrategy, bool isYoutube)
        {
            if (string.IsNullOrEmpty(strategyKey)) return;
            if (_running && (_vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive))
                return;
            if (isYoutube)
            {
                // RC1a fix: NEVER overwrite YouTube/GGC cache with an untested non-OOB strategy for 30 min;
                // invalidate the entry (and matching parent cluster key) so the next connection runs the parallel race!
                TunStrategyEntry removed;
                _wintunStrategyCache.TryRemove(strategyKey, out removed);
                string parentKey = GetParentCacheKey(strategyKey);
                if (!string.IsNullOrEmpty(parentKey))
                {
                    TunStrategyEntry parentEntry;
                    if (_wintunStrategyCache.TryGetValue(parentKey, out parentEntry) &&
                        parentEntry != null && parentEntry.Strategy == throttledStrategy)
                    {
                        _wintunStrategyCache.TryRemove(parentKey, out parentEntry);
                    }
                }
            }
            else
            {
                // Evict stale strategy so the next connection re-races the pure-native legs cleanly
                EvictTunStrategyCache(strategyKey);
            }
            IspStrategyCore.RecordMidStreamThrottle(strategyKey, dstIpStr, MapUserspaceToKernelStrategy(throttledStrategy));
        }

        private long NowUtcTicks()
        {
            var ov = UtcNowTicksOverrideForTest;
            return ov != null ? ov() : DateTime.UtcNow.Ticks;
        }

        internal bool ShouldFastFailDead443Ggc(uint ipv4HostOrder)
        {
            Dead443GgcEntry entry;
            if (!_dead443GgcIps.TryGetValue(ipv4HostOrder, out entry)) return false;
            long now = NowUtcTicks();
            if (now >= entry.ExpiresAtTicks)
            {
                Dead443GgcEntry ignored;
                _dead443GgcIps.TryRemove(ipv4HostOrder, out ignored);
                return false;
            }
            long probeDue = Volatile.Read(ref entry.NextProbeTicks);
            if (now >= probeDue)
            {
                long probeInterval = entry.ProbeIntervalTicks > 0 ? entry.ProbeIntervalTicks : Dead443GgcProbeIntervalTicks;
                if (Interlocked.CompareExchange(ref entry.NextProbeTicks, now + probeInterval, probeDue) == probeDue)
                {
                    // Global Google GGC: probe asynchronously in the background every 600s instead of stalling
                    // a live foreground user Short for 750-2200ms!
                    if (IsGlobalGoogleGgcIpv4(ipv4HostOrder))
                    {
                        StartBackgroundDead443GgcRecoveryProbe(ipv4HostOrder);
                        return true;
                    }
                    // Local ISP GGC: allow one direct recovery attempt every 20s.
                    return false;
                }
            }
            return true;
        }

        private void StartBackgroundDead443GgcRecoveryProbe(uint ipv4HostOrder)
        {
            if (ipv4HostOrder == 0u) return;
            Func<uint, bool> testHook = BackgroundDeadGgcProbeOverrideForTest;
            if (testHook == null && !_running) return;
            if (!_backgroundDeadGgcProbesInFlight.TryAdd(ipv4HostOrder, 1)) return;
            Interlocked.Increment(ref _backgroundDeadGgcProbesTriggered);

            if (testHook != null)
            {
                try
                {
                    if (testHook(ipv4HostOrder))
                    {
                        ClearDead443GgcIp(ipv4HostOrder);
                        IspStrategyCore.ClearBlackholedTcp443Ip(ipv4HostOrder);
                    }
                }
                catch { }
                finally
                {
                    byte ignored;
                    _backgroundDeadGgcProbesInFlight.TryRemove(ipv4HostOrder, out ignored);
                }
                return;
            }

            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                Socket s = null;
                byte[] replyBuf = null;
                try
                {
                    SyncWorkerThreadAntiThrottle();
                    if (!_running || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive)
                        return;
                    HostHintEntry hint;
                    string probeSni = (_hostHintByIp.TryGetValue(ipv4HostOrder, out hint) && hint != null && IsGoogleVideoHost(hint.Host))
                        ? hint.Host
                        : "rr1---sn-4g5ednrs.googlevideo.com";
                    IPAddress dstIp = IPAddress.Parse(PacketDesyncCodec.FormatIPv4(ipv4HostOrder));
                    byte[] hello = BuildMinimalProbeClientHello(probeSni);
                    replyBuf = RentHelloBuffer();

                    // Global Google GGC OobPre passes ~35-50% per TCP flow on strict TSPUs (ECMP/core hash):
                    // probe 6 parallel OobPre legs simultaneously (>95% recovery) before falling back to Compact4Tcp16 / Sld3.
                    const int oobProbeLegs = 6;
                    Socket[] oobSocks = new Socket[oobProbeLegs];
                    int oobWon = 0;
                    int oobRemaining = 1; // spawn-phase sentinel
                    int oobEventRefs = 1; // caller ownership ref
                    object oobLock = new object();
                    var oobDone = new ManualResetEventSlim(false);
                    for (int k = 0; k < oobProbeLegs; k++)
                    {
                        int legK = k;
                        Interlocked.Increment(ref oobRemaining);
                        Interlocked.Increment(ref oobEventRefs);
                        bool queued = false;
                        try
                        {
                            queued = ThreadPool.QueueUserWorkItem(delegate(object _)
                            {
                                Socket ls = null;
                                byte[] lb = null;
                                try
                                {
                                    SyncWorkerThreadAntiThrottle();
                                    if (Volatile.Read(ref oobWon) != 0 || !_running || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive)
                                        return;
                                    int rtt;
                                    ls = DialPhysicalOutboundTcp(dstIp, 443, 850, out rtt);
                                    if (ls == null) return;
                                    Socket toAbortNow = null;
                                    lock (oobLock)
                                    {
                                        if (Volatile.Read(ref oobWon) != 0 || !_running) { toAbortNow = ls; ls = null; }
                                        else oobSocks[legK] = ls;
                                    }
                                    if (toAbortNow != null) { AbortCloseRaceSocket(toAbortNow); return; }
                                    BypassProxyEngine.SendUserspaceStrategyPacket(ls, hello, hello.Length, UserspaceDesyncStrategy.OobSniSplit, probeSni, 0, true);
                                    lb = RentHelloBuffer();
                                    int ln = TryReadFirstValidTlsReply(ls, lb, 850);
                                    if (ln >= 5 && lb[0] == 0x16 && lb[1] == 0x03)
                                    {
                                        if (Interlocked.CompareExchange(ref oobWon, 1, 0) == 0)
                                        {
                                            try { oobDone.Set(); } catch { }
                                        }
                                    }
                                }
                                catch { }
                                finally
                                {
                                    if (lb != null) ReturnHelloBuffer(lb);
                                    lock (oobLock) { if (oobSocks[legK] != null && ReferenceEquals(oobSocks[legK], ls)) oobSocks[legK] = null; }
                                    AbortCloseRaceSocket(ls);
                                    if (Interlocked.Decrement(ref oobRemaining) == 0)
                                    {
                                        try { oobDone.Set(); } catch { }
                                    }
                                    if (Interlocked.Decrement(ref oobEventRefs) == 0)
                                    {
                                        try { oobDone.Dispose(); } catch { }
                                    }
                                }
                            });
                        }
                        catch { queued = false; }
                        if (!queued)
                        {
                            Interlocked.Decrement(ref oobRemaining);
                            Interlocked.Decrement(ref oobEventRefs);
                        }
                    }
                    if (Interlocked.Decrement(ref oobRemaining) == 0)
                    {
                        try { oobDone.Set(); } catch { }
                    }
                    else
                    {
                        try { oobDone.Wait(1100); } catch { }
                    }
                    Socket[] leftOob = new Socket[oobProbeLegs];
                    lock (oobLock)
                    {
                        for (int k = 0; k < oobProbeLegs; k++) { leftOob[k] = oobSocks[k]; oobSocks[k] = null; }
                    }
                    for (int k = 0; k < oobProbeLegs; k++) AbortCloseRaceSocket(leftOob[k]);
                    if (Interlocked.Decrement(ref oobEventRefs) == 0)
                    {
                        try { oobDone.Dispose(); } catch { }
                    }
                    if (Volatile.Read(ref oobWon) != 0)
                    {
                        ClearDead443GgcIp(ipv4HostOrder);
                        IspStrategyCore.ClearBlackholedTcp443Ip(ipv4HostOrder);
                        return;
                    }

                    var probePlans = new[]
                    {
                        new { Strat = UserspaceDesyncStrategy.OobSniSplit, Attempt = 1, PreOob = false },
                        new { Strat = UserspaceDesyncStrategy.Compact4Tcp16, Attempt = 0, PreOob = false },
                        new { Strat = UserspaceDesyncStrategy.SldRecord3Tcp1BFlush, Attempt = 0, PreOob = false }
                    };
                    for (int pi = 0; pi < probePlans.Length; pi++)
                    {
                        if (!_running || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive)
                            return;
                        int rtt;
                        s = DialPhysicalOutboundTcp(dstIp, 443, 850, out rtt);
                        if (s == null) return;
                        var plan = probePlans[pi];
                        BypassProxyEngine.SendUserspaceStrategyPacket(s, hello, hello.Length, plan.Strat, probeSni, plan.Attempt, plan.PreOob);
                        int n = TryReadFirstValidTlsReply(s, replyBuf, 800);
                        AbortCloseRaceSocket(s);
                        s = null;
                        if (n >= 5 && replyBuf[0] == 0x16 && replyBuf[1] == 0x03)
                        {
                            ClearDead443GgcIp(ipv4HostOrder);
                            IspStrategyCore.ClearBlackholedTcp443Ip(ipv4HostOrder);
                            return;
                        }
                    }
                }
                catch { }
                finally
                {
                    if (replyBuf != null) ReturnHelloBuffer(replyBuf);
                    AbortCloseRaceSocket(s);
                    byte ignored;
                    _backgroundDeadGgcProbesInFlight.TryRemove(ipv4HostOrder, out ignored);
                }
            });
        }

        private static byte[] BuildMinimalProbeClientHello(string sni)
        {
            byte[] hostBytes = System.Text.Encoding.ASCII.GetBytes(string.IsNullOrWhiteSpace(sni) ? "www.googlevideo.com" : sni.Trim());
            int sniNameLen = hostBytes.Length;
            int sniListLen = 3 + sniNameLen;
            int sniExtLen = 2 + sniListLen;
            byte[] extraExts = new byte[]
            {
                0x00, 0x0A, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1D, 0x00, 0x17, // supported_groups: x25519, secp256r1
                0x00, 0x0B, 0x00, 0x02, 0x01, 0x00,                         // ec_point_formats: uncompressed
                0x00, 0x0D, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01 // signature_algorithms
            };
            int extTotalLen = (4 + sniExtLen) + extraExts.Length;
            // client_version(2) + random(32) + session_id(1) + ciphers(2+6) + comp(2) + extLen(2) + exts
            int bodyLen = 2 + 32 + 1 + 8 + 2 + 2 + extTotalLen;
            int hsLen = 4 + bodyLen;
            byte[] buf = new byte[5 + hsLen];
            int p = 0;
            buf[p++] = 0x16; buf[p++] = 0x03; buf[p++] = 0x01;
            buf[p++] = (byte)((hsLen >> 8) & 0xFF); buf[p++] = (byte)(hsLen & 0xFF);
            buf[p++] = 0x01; buf[p++] = 0x00;
            buf[p++] = (byte)((bodyLen >> 8) & 0xFF); buf[p++] = (byte)(bodyLen & 0xFF);
            buf[p++] = 0x03; buf[p++] = 0x03; // TLS 1.2
            for (int i = 0; i < 32; i++) buf[p++] = (byte)(0x42 + i);
            buf[p++] = 0x00; // session_id_len = 0
            buf[p++] = 0x00; buf[p++] = 0x06; // 3 cipher suites
            buf[p++] = 0xC0; buf[p++] = 0x2F; // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            buf[p++] = 0xC0; buf[p++] = 0x2B; // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            buf[p++] = 0xCC; buf[p++] = 0xA9; // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            buf[p++] = 0x01; buf[p++] = 0x00; // compression: null
            buf[p++] = (byte)((extTotalLen >> 8) & 0xFF); buf[p++] = (byte)(extTotalLen & 0xFF);
            // SNI extension (0x0000)
            buf[p++] = 0x00; buf[p++] = 0x00;
            buf[p++] = (byte)((sniExtLen >> 8) & 0xFF); buf[p++] = (byte)(sniExtLen & 0xFF);
            buf[p++] = (byte)((sniListLen >> 8) & 0xFF); buf[p++] = (byte)(sniListLen & 0xFF);
            buf[p++] = 0x00;
            buf[p++] = (byte)((sniNameLen >> 8) & 0xFF); buf[p++] = (byte)(sniNameLen & 0xFF);
            Buffer.BlockCopy(hostBytes, 0, buf, p, sniNameLen);
            p += sniNameLen;
            Buffer.BlockCopy(extraExts, 0, buf, p, extraExts.Length);
            return buf;
        }

        internal bool RecordGgcRaceFailure(uint ipv4HostOrder)
        {
            if (ipv4HostOrder == 0) return false;
            long now = NowUtcTicks();
            if (_ggcRaceFailureStreaks.Count >= 512)
            {
                EvictHalfEntries(_ggcRaceFailureStreaks, e => e.LastFailureTicks, now - GgcRaceFailureWindowTicks, 256);
            }
            GgcRaceFailureState state = _ggcRaceFailureStreaks.GetOrAdd(ipv4HostOrder, _ => new GgcRaceFailureState());
            int streak;
            lock (state)
            {
                if (state.LastFailureTicks > 0 && (now - state.LastFailureTicks) > GgcRaceFailureWindowTicks)
                {
                    state.ConsecutiveFailures = 0;
                }
                state.ConsecutiveFailures++;
                state.LastFailureTicks = now;
                streak = state.ConsecutiveFailures;
            }
            if (streak >= Dead443GgcFailureThreshold)
            {
                RecordDead443GgcIp(ipv4HostOrder);
                return true;
            }
            return false;
        }

        internal int GetGgcRaceFailureStreakForTest(uint ipv4HostOrder)
        {
            GgcRaceFailureState state;
            if (!_ggcRaceFailureStreaks.TryGetValue(ipv4HostOrder, out state)) return 0;
            lock (state)
            {
                if (state.LastFailureTicks > 0 && (NowUtcTicks() - state.LastFailureTicks) > GgcRaceFailureWindowTicks)
                    return 0;
                return state.ConsecutiveFailures;
            }
        }

        internal void RecordDead443GgcIp(uint ipv4HostOrder)
        {
            RecordDead443GgcIp(ipv4HostOrder, false);
        }

        internal void RecordDead443GgcIp(uint ipv4HostOrder, bool persistConfirmedGlobalGgc)
        {
            long now = NowUtcTicks();
            if (_dead443GgcIps.Count >= 512)
            {
                EvictHalfEntries(_dead443GgcIps, e => e.ExpiresAtTicks, now, 256);
            }
            // Local ISP GGC (95.181.16.x, 79.133.*, 85.249.*, 188.234.* — any non-global-Google GGC IP):
            // cap dead TTL to 45s & probe interval to 20s so transient spikes NEVER lock out local YouTube CDN!
            // Global Google GGCs promote natively on 2-strike failure (no external tunnel wait).
            bool isLocalIspGgc = !IsGoogleGlobalGgcIpv4(ipv4HostOrder);
            bool persistNow = persistConfirmedGlobalGgc && IspStrategyCore.IsGlobalGoogleGgcIpv4ForPersist(ipv4HostOrder);
            long ttlTicks = isLocalIspGgc
                ? LocalIspGgcDead443TtlTicks
                : (persistNow ? TimeSpan.FromHours(IspStrategyCore.PersistedDead443GlobalGgcTtlHours).Ticks : Dead443GgcTtlTicks);
            long probeTicks = isLocalIspGgc ? LocalIspGgcDead443ProbeIntervalTicks : Dead443GgcProbeIntervalTicks;
            _dead443GgcIps[ipv4HostOrder] = new Dead443GgcEntry
            {
                ExpiresAtTicks = now + ttlTicks,
                NextProbeTicks = now + probeTicks,
                ProbeIntervalTicks = probeTicks
            };
            if (ipv4HostOrder != 0u)
            {
                if (isLocalIspGgc)
                    DohResolver.MarkGgcSiblingDead(ipv4HostOrder, LocalIspGgcDead443TtlSeconds);
                else
                    DohResolver.MarkGgcSiblingDead(ipv4HostOrder);
            }
            if (persistNow)
            {
                IspStrategyCore.RecordPersistedDead443GlobalGgcIp(ipv4HostOrder);
            }
        }

        internal void ClearDead443GgcIp(uint ipv4HostOrder)
        {
            Dead443GgcEntry ignored;
            _dead443GgcIps.TryRemove(ipv4HostOrder, out ignored);
            GgcRaceFailureState ignoredStreak;
            _ggcRaceFailureStreaks.TryRemove(ipv4HostOrder, out ignoredStreak);
            if (ipv4HostOrder != 0u)
            {
                DohResolver.MarkGgcSiblingAlive(ipv4HostOrder);
            }
            if (IsGlobalGoogleGgcIpv4(ipv4HostOrder))
            {
                IspStrategyCore.ClearPersistedDead443GlobalGgcIp(ipv4HostOrder);
            }
        }

        internal static bool IsKnownGgcSubnetIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFF;
            uint b1 = (ipHostOrder >> 16) & 0xFF;
            uint b2 = (ipHostOrder >> 8) & 0xFF;
            if (b0 == 74 && b1 == 125) return true;
            if (b0 == 173 && b1 == 194) return true;
            if (b0 == 208 && b1 == 117 && b2 >= 224) return true;
            return false;
        }

        internal bool IsDead443GgcIpForTest(uint ipv4HostOrder)
        {
            Dead443GgcEntry entry;
            return _dead443GgcIps.TryGetValue(ipv4HostOrder, out entry) && NowUtcTicks() < entry.ExpiresAtTicks;
        }

        internal void RecordLiveLocalGgcClusterIp(uint ipHostOrder, string hostHint)
        {
            if (ipHostOrder == 0u || string.IsNullOrEmpty(hostHint) || !IsLocalIspOrNonGoogleGgc(ipHostOrder, hostHint))
                return;
            int nodeIdx;
            string clusterSuffix;
            if (!DohResolver.TryParseGgcSiblingCluster(hostHint, out nodeIdx, out clusterSuffix) || string.IsNullOrEmpty(clusterSuffix))
                return;
            if (_liveLocalGgcClusterIps.Count >= 64 && !_liveLocalGgcClusterIps.ContainsKey(clusterSuffix))
            {
                _liveLocalGgcClusterIps.Clear();
            }
            ConcurrentDictionary<uint, long> members = _liveLocalGgcClusterIps.GetOrAdd(
                clusterSuffix, _ => new ConcurrentDictionary<uint, long>());
            if (members.Count >= 16 && !members.ContainsKey(ipHostOrder))
            {
                EvictHalfEntries(members, ts => ts, NowUtcTicks() - LocalGgcClusterLiveTtlTicks, 8);
            }
            members[ipHostOrder] = NowUtcTicks();
        }

        internal bool TryPickLiveLocalGgcSiblingIp(uint deadIpHostOrder, string hostHint, out uint siblingIpHostOrder)
        {
            siblingIpHostOrder = 0u;
            if (string.IsNullOrEmpty(hostHint) || !IsLocalIspOrNonGoogleGgc(deadIpHostOrder, hostHint))
                return false;
            int nodeIdx;
            string clusterSuffix;
            if (!DohResolver.TryParseGgcSiblingCluster(hostHint, out nodeIdx, out clusterSuffix) || string.IsNullOrEmpty(clusterSuffix))
                return false;
            ConcurrentDictionary<uint, long> members;
            if (_liveLocalGgcClusterIps.TryGetValue(clusterSuffix, out members) && members != null && !members.IsEmpty)
            {
                long now = NowUtcTicks();
                long minLiveTicks = now - LocalGgcClusterLiveTtlTicks;
                List<uint> healthy = null;
                foreach (var kv in members)
                {
                    uint cand = kv.Key;
                    if (cand == 0u || cand == deadIpHostOrder) continue;
                    if (kv.Value < minLiveTicks) continue;
                    Dead443GgcEntry deadEntry;
                    if (_dead443GgcIps.TryGetValue(cand, out deadEntry) && deadEntry != null && now < deadEntry.ExpiresAtTicks)
                        continue;
                    if (DohResolver.IsGgcSiblingKnownDead(cand))
                        continue;
                    if (healthy == null) healthy = new List<uint>(4);
                    healthy.Add(cand);
                }
                if (healthy != null && healthy.Count > 0)
                {
                    int pick = (Interlocked.Increment(ref _localGgcSiblingRr) & int.MaxValue) % healthy.Count;
                    siblingIpHostOrder = healthy[pick];
                    return true;
                }
            }
            return DohResolver.TryPickHealthyGgcSiblingIp(hostHint, deadIpHostOrder, out siblingIpHostOrder);
        }

        private static IPAddress Ipv4FromHostOrder(uint ipHostOrder)
        {
            return new IPAddress(new byte[]
            {
                (byte)((ipHostOrder >> 24) & 0xFFu),
                (byte)((ipHostOrder >> 16) & 0xFFu),
                (byte)((ipHostOrder >> 8) & 0xFFu),
                (byte)(ipHostOrder & 0xFFu)
            });
        }

        private static UserspaceDesyncStrategy NextTunStrategy(UserspaceDesyncStrategy current, bool isYoutube)
        {
            UserspaceDesyncStrategy[] ladder = isYoutube ? TunYoutubeLadder : TunForeignLadder;
            int idx = Array.IndexOf(ladder, current);
            return ladder[(idx >= 0 ? idx + 1 : 1) % ladder.Length];
        }

        private static bool HasGlobalIpv6OrUnprobed()
        {
            // Trigger background IPv6 probe/refresh when unprobed or expired, but treat unprobed (-1) as "keep AAAA"
            // and strip AAAA ONLY when DohResolver.HasConfirmedNoGlobalIpv6() confirms state == 0!
            DohResolver.HasGlobalIpv6Connectivity();
            return !DohResolver.HasConfirmedNoGlobalIpv6();
        }

        internal static bool ShouldStripWintunDnsQuery(string qname, ushort qtype, bool hasGlobalIpv6, bool ispGameThrottling)
        {
            return ShouldStripWintunDnsQuery(qname, qtype, hasGlobalIpv6, ispGameThrottling, IsAnyInstanceRunning);
        }

        internal static bool ShouldStripWintunDnsQuery(string qname, ushort qtype, bool hasGlobalIpv6, bool ispGameThrottling, bool forceStripForeignAaaa)
        {
            WinDivertEngine.DnsQueryAction action = WinDivertEngine.ClassifyOutboundDnsQuery(
                qname, qtype, hasGlobalIpv6, ispGameThrottling, false);
            if (action == WinDivertEngine.DnsQueryAction.StripEmptyNoError)
                return true;

            if (string.IsNullOrWhiteSpace(qname))
                return false;
            if (PacketDesyncCodec.IsLocalOnlyHostname(qname) ||
                PacketDesyncCodec.IsNcsiOrConnectivityDomain(qname) ||
                IsNcsiOrConnectivityCheckDomain(qname) ||
                IsExcludedDoHHost(qname) ||
                PacketDesyncCodec.IsPureDomesticDomain(qname) ||
                BypassProxyEngine.IsPureDomesticOrLocalHost(qname) ||
                PacketDesyncCodec.IsAntiCheatDomain(qname))
            {
                return false;
            }

            // Wintun is IPv4-only: always return StripEmptyNoError for AAAA (28) on foreign bypass domains
            // while Wintun is active so traffic never leaks over native IPv6!
            if (qtype == 28 && (!hasGlobalIpv6 || forceStripForeignAaaa))
                return true;
            if ((qtype == 65 || qtype == 64) && DohResolver.ShouldStripSvcbHttpsRecord(qname))
                return true;
            return false;
        }

        private void EmitTunDnsServFailOnRxLoop(byte[] rxBuf, in ParsedPacket pkt, ushort txId)
        {
            byte[] sfWire = PacketDesyncCodec.BuildDnsServFailWire(rxBuf, pkt.PayloadOffset, pkt.PayloadLength);
            if (sfWire != null)
            {
                int rlen = PacketDesyncCodec.BuildInboundDnsReplyPacketInto(rxBuf, pkt, sfWire, txId, _dnsReplyScratch);
                if (rlen > 0)
                {
                    WriteHighPriorityPacketToTun(_dnsReplyScratch, rlen);
                }
            }
        }

        internal byte[] ProcessTunDnsQueryForTest(
            byte[] rxBuf, int len, Func<byte[], string, ushort, byte[]> dohResolverOverride = null)
        {
            ParsedPacket pkt;
            if (rxBuf == null || len < 28 || !ParsedPacket.TryParse(rxBuf, len, out pkt) ||
                pkt.IsIPv6 || pkt.Protocol != 17 || pkt.DstPort != 53 || pkt.IPv4DstAddr != TunnelDnsIpv4HostOrder)
                return null;

            ushort txId, qtype, qclass;
            string qname;
            if (!PacketDesyncCodec.TryParseDnsQuery(rxBuf, pkt.PayloadOffset, pkt.PayloadLength,
                out txId, out qname, out qtype, out qclass) || qclass != 1)
                return null;

            if (ShouldStripWintunDnsQuery(qname, qtype, HasGlobalIpv6OrUnprobed(), WinDivertEngine.IspGameThrottlingDetected))
            {
                byte[] emptyWire = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(rxBuf, pkt.PayloadOffset, pkt.PayloadLength);
                if (emptyWire != null)
                    return PacketDesyncCodec.BuildInboundDnsReplyPacket(rxBuf, pkt, emptyWire, txId);
            }

            byte[] querySlice = new byte[pkt.PayloadLength];
            Buffer.BlockCopy(rxBuf, pkt.PayloadOffset, querySlice, 0, pkt.PayloadLength);

            byte[] wireResp = null;
            if (dohResolverOverride != null)
            {
                wireResp = dohResolverOverride(querySlice, qname, qtype);
            }
            else if (PacketDesyncCodec.IsLocalOnlyHostname(qname) ||
                     PacketDesyncCodec.IsNcsiOrConnectivityDomain(qname) ||
                     IsNcsiOrConnectivityCheckDomain(qname))
            {
                try { wireResp = ForwardDnsUdpToPhysicalAsync(querySlice, 1200).GetAwaiter().GetResult(); }
                catch { wireResp = null; }
            }
            else if (DohResolver.TryGetCachedDnsWire(qname, qtype, out byte[] cached) && cached != null)
            {
                wireResp = cached;
                if (qtype == 1 && DohResolver.IsClusterPinnedGgcHost(qname))
                {
                    uint deadIp, healthyIp;
                    byte[] rewritten = DohResolver.TryRewriteDeadGgcWireResponse(qname, wireResp, out deadIp, out healthyIp);
                    if (rewritten != null) wireResp = rewritten;
                }
            }
            else
            {
                try { wireResp = DohResolver.ResolveDnsPacketWireAsync(querySlice, qname, qtype, 2000).GetAwaiter().GetResult(); }
                catch { wireResp = null; }
            }

            if (wireResp != null)
            {
                RegisterDynamicRoutesFromDnsWire(qname, wireResp, bypassRunningCheck: true);
                return PacketDesyncCodec.BuildInboundDnsReplyPacket(rxBuf, pkt, wireResp, txId);
            }
            return null;
        }

        private static bool IsDnsNxdomainReply(byte[] wireResp)
        {
            return wireResp != null && wireResp.Length >= 12 && (wireResp[3] & 0x0F) == 3;
        }

        private static bool IsAmbiguousOrCorpDnsName(string qname)
        {
            if (string.IsNullOrWhiteSpace(qname)) return false;
            string h = qname.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0 || !h.Contains(".")) return true;
            if (PacketDesyncCodec.IsLocalOnlyHostname(h)) return true;
            return h.EndsWith(".corp", StringComparison.Ordinal) ||
                   h.EndsWith(".intranet", StringComparison.Ordinal) ||
                   h.EndsWith(".internal", StringComparison.Ordinal) ||
                   h.EndsWith(".localdomain", StringComparison.Ordinal) ||
                   h.EndsWith(".mshome.net", StringComparison.Ordinal) ||
                   h.EndsWith(".ts.net", StringComparison.Ordinal) ||
                   h.EndsWith(".ad", StringComparison.Ordinal) ||
                   h.EndsWith(".office", StringComparison.Ordinal) ||
                   h.EndsWith(".priv", StringComparison.Ordinal) ||
                   h.EndsWith(".private", StringComparison.Ordinal) ||
                   h.EndsWith(".loc", StringComparison.Ordinal) ||
                   h.EndsWith(".workgroup", StringComparison.Ordinal) ||
                   h.EndsWith(".home", StringComparison.Ordinal) ||
                   h.EndsWith(".lan", StringComparison.Ordinal) ||
                   h.EndsWith(".local", StringComparison.Ordinal);
        }

        private void HandleTunDnsUdpPacket(byte[] rxBuf, int len, in ParsedPacket pkt)
        {
            ushort txId, qtype, qclass;
            string qname;
            if (!PacketDesyncCodec.TryParseDnsQuery(rxBuf, pkt.PayloadOffset, pkt.PayloadLength,
                out txId, out qname, out qtype, out qclass) || qclass != 1)
                return;

            // Fast-path 1 (<0.1ms): Strip HTTPS (65) / SVCB (64) on scoped targets and ALWAYS strip AAAA (28)
            // on foreign bypass domains while Wintun is active (prevents IPv6 bypass leaks).
            if (ShouldStripWintunDnsQuery(qname, qtype, HasGlobalIpv6OrUnprobed(), WinDivertEngine.IspGameThrottlingDetected, true))
            {
                byte[] emptyWire = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(rxBuf, pkt.PayloadOffset, pkt.PayloadLength);
                if (emptyWire != null)
                {
                    int rlen = PacketDesyncCodec.BuildInboundDnsReplyPacketInto(rxBuf, pkt, emptyWire, txId, _dnsReplyScratch);
                    if (rlen > 0)
                    {
                        WriteHighPriorityPacketToTun(_dnsReplyScratch, rlen);
                        Interlocked.Increment(ref _tunDnsHandledCount);
                        return;
                    }
                }
            }

            bool isLocalOrNcsi = PacketDesyncCodec.IsLocalOnlyHostname(qname) ||
                                 PacketDesyncCodec.IsNcsiOrConnectivityDomain(qname) ||
                                 IsNcsiOrConnectivityCheckDomain(qname);
            bool preferPhysicalLanDns = isLocalOrNcsi ||
                                        PacketDesyncCodec.IsPureDomesticDomain(qname) ||
                                        PacketDesyncCodec.IsAntiCheatDomain(qname);

            // Fast-path 2 (0ms RAM cache hit): answer immediately from DohResolver wire cache.
            // If any answer IP is TRULY UNSEEN in OS routes, offload route install + DNS reply write to a worker
            // so /32 route is installed BEFORE Windows sees the DNS reply (0ms route race, non-blocking RxLoop!).
            if (!preferPhysicalLanDns)
            {
                byte[] fastWire;
                if (DohResolver.TryGetCachedDnsWire(qname, qtype, out fastWire) && fastWire != null)
                {
                    if (qtype == 1 && DohResolver.IsClusterPinnedGgcHost(qname))
                    {
                        uint deadIp, healthyIp;
                        byte[] rewritten = DohResolver.TryRewriteDeadGgcWireResponse(qname, fastWire, out deadIp, out healthyIp);
                        if (rewritten != null) fastWire = rewritten;
                    }
                    IPAddress[] unseenIps;
                    bool unseenIsDiscord;
                    RegisterDynamicRoutesFromDnsWire(qname, fastWire, bypassRunningCheck: false, offloadUnseenAsync: true,
                        out unseenIps, out unseenIsDiscord);
                    if (unseenIps != null && unseenIps.Length > 0)
                    {
                        byte[] replyPkt = PacketDesyncCodec.BuildInboundDnsReplyPacket(rxBuf, pkt, fastWire, txId);
                        if (replyPkt != null)
                        {
                            string reqHost = qname;
                            IPAddress[] reqUnseen = unseenIps;
                            bool reqDiscord = unseenIsDiscord;
                            if (Interlocked.Increment(ref _pendingTunDnsDohQueries) > 128)
                            {
                                Interlocked.Decrement(ref _pendingTunDnsDohQueries);
                                EmitTunDnsServFailOnRxLoop(rxBuf, pkt, txId);
                                return;
                            }
                            Task.Run(() =>
                            {
                                try
                                {
                                    SyncWorkerThreadAntiThrottle();
                                    if (!_running) return;
                                    AddDynamicForeignRoutes(reqHost, reqUnseen, isDiscordMedia: reqDiscord, bypassRunningCheck: false);
                                    if (_running)
                                    {
                                        WriteHighPriorityPacketToTun(replyPkt, replyPkt.Length);
                                        Interlocked.Increment(ref _tunDnsHandledCount);
                                    }
                                }
                                catch { }
                                finally
                                {
                                    Interlocked.Decrement(ref _pendingTunDnsDohQueries);
                                }
                            });
                            return;
                        }
                    }
                    int rlen = PacketDesyncCodec.BuildInboundDnsReplyPacketInto(rxBuf, pkt, fastWire, txId, _dnsReplyScratch);
                    if (rlen > 0)
                    {
                        WriteHighPriorityPacketToTun(_dnsReplyScratch, rlen);
                        Interlocked.Increment(ref _tunDnsHandledCount);
                        return;
                    }
                }
            }

            // Separate concurrency budgets so unanswered .local/LAN queries NEVER starve foreign DoH DNS!
            if (preferPhysicalLanDns)
            {
                if (Interlocked.Increment(ref _pendingTunDnsPhysicalQueries) > 64)
                {
                    Interlocked.Decrement(ref _pendingTunDnsPhysicalQueries);
                    EmitTunDnsServFailOnRxLoop(rxBuf, pkt, txId);
                    return;
                }
            }
            else
            {
                if (Interlocked.Increment(ref _pendingTunDnsDohQueries) > 128)
                {
                    Interlocked.Decrement(ref _pendingTunDnsDohQueries);
                    EmitTunDnsServFailOnRxLoop(rxBuf, pkt, txId);
                    return;
                }
            }

            byte[] pktCopy = new byte[len];
            Buffer.BlockCopy(rxBuf, 0, pktCopy, 0, len);
            ParsedPacket pktCopyMeta = pkt;
            string reqQname = qname;
            ushort reqQtype = qtype;
            ushort reqTxId = txId;
            bool isPhysBudget = preferPhysicalLanDns;

            Task.Run(async () =>
            {
                try
                {
                    SyncWorkerThreadAntiThrottle();
                    if (!_running) return;
                    byte[] querySlice = new byte[pktCopyMeta.PayloadLength];
                    Buffer.BlockCopy(pktCopy, pktCopyMeta.PayloadOffset, querySlice, 0, pktCopyMeta.PayloadLength);

                    byte[] wireResp = null;
                    if (isPhysBudget)
                    {
                        wireResp = await ForwardDnsUdpToPhysicalAsync(querySlice, 1200, reqQname).ConfigureAwait(false);
                        if (wireResp == null && !PacketDesyncCodec.IsLocalOnlyHostname(reqQname))
                        {
                            wireResp = await DohResolver.ResolveDnsPacketWireAsync(querySlice, reqQname, reqQtype, 1800).ConfigureAwait(false);
                        }
                    }
                    else
                    {
                        wireResp = await DohResolver.ResolveDnsPacketWireAsync(querySlice, reqQname, reqQtype, 2000).ConfigureAwait(false);
                        if (wireResp == null)
                        {
                            byte[] physFallback = await ForwardDnsUdpToPhysicalAsync(querySlice, 1200, reqQname).ConfigureAwait(false);
                            if (physFallback != null &&
                                (IsAmbiguousOrCorpDnsName(reqQname) || !PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(physFallback, 0, physFallback.Length, reqQname)))
                            {
                                wireResp = physFallback;
                            }
                        }
                        else if (IsDnsNxdomainReply(wireResp) && IsAmbiguousOrCorpDnsName(reqQname))
                        {
                            byte[] physResp = await ForwardDnsUdpToPhysicalAsync(querySlice, 800, reqQname).ConfigureAwait(false);
                            if (physResp != null && physResp.Length >= 12 && (physResp[3] & 0x0F) == 0)
                            {
                                wireResp = physResp;
                            }
                        }
                    }

                    if (wireResp != null && _running)
                    {
                        if (!isPhysBudget && !PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(wireResp, 0, wireResp.Length, reqQname))
                        {
                            RegisterDynamicRoutesFromDnsWire(reqQname, wireResp, bypassRunningCheck: false);
                        }
                        byte[] replyPkt = PacketDesyncCodec.BuildInboundDnsReplyPacket(pktCopy, pktCopyMeta, wireResp, reqTxId);
                        if (replyPkt != null)
                        {
                            WriteHighPriorityPacketToTun(replyPkt, replyPkt.Length);
                            Interlocked.Increment(ref _tunDnsHandledCount);
                        }
                    }
                    else if (_running)
                    {
                        byte[] sfWire = PacketDesyncCodec.BuildDnsServFailWire(querySlice, 0, querySlice.Length);
                        if (sfWire != null)
                        {
                            byte[] sfPkt = PacketDesyncCodec.BuildInboundDnsReplyPacket(pktCopy, pktCopyMeta, sfWire, reqTxId);
                            if (sfPkt != null)
                            {
                                WriteHighPriorityPacketToTun(sfPkt, sfPkt.Length);
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    if (isPhysBudget)
                        Interlocked.Decrement(ref _pendingTunDnsPhysicalQueries);
                    else
                        Interlocked.Decrement(ref _pendingTunDnsDohQueries);
                }
            });
        }

        private async Task<byte[]> ForwardDnsUdpToPhysicalAsync(byte[] queryWire, int timeoutMs, string qnameForValidation = null)
        {
            if (queryWire == null || queryWire.Length < 12) return null;
            IPAddress upstream = _cachedPhysicalDnsServer ?? PhysicalInterfaceRouter.FindPhysicalIpv4DnsServer();
            if (upstream == null) upstream = IPAddress.Parse("1.1.1.1");

            Socket s = null;
            try
            {
                s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try { s.IOControl((IOControlCode)SioUdpConnReset, new byte[] { 0, 0, 0, 0 }, null); } catch { }
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, upstream);
                s.Connect(new IPEndPoint(upstream, 53));

                await Task.Factory.FromAsync(
                    s.BeginSend(queryWire, 0, queryWire.Length, SocketFlags.None, null, null),
                    s.EndSend).ConfigureAwait(false);

                byte[] rbuf = new byte[2048];
                Task<int> recvTask = Task.Factory.FromAsync(
                    s.BeginReceive(rbuf, 0, rbuf.Length, SocketFlags.None, null, null),
                    s.EndReceive);
                using (var delayCts = new CancellationTokenSource())
                {
                    Task delayTask = Task.Delay(timeoutMs, delayCts.Token);
                    Task finished = await Task.WhenAny(recvTask, delayTask).ConfigureAwait(false);
                    if (finished != recvTask)
                    {
                        Task ignoredFault = recvTask.ContinueWith(delegate(Task<int> t) { var _ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                        return null;
                    }
                    delayCts.Cancel();
                }

                int n = await recvTask.ConfigureAwait(false);
                if (n >= 12 && rbuf[0] == queryWire[0] && rbuf[1] == queryWire[1] && (rbuf[2] & 0x80) != 0)
                {
                    byte[] exact = new byte[n];
                    Buffer.BlockCopy(rbuf, 0, exact, 0, n);
                    if (!string.IsNullOrEmpty(qnameForValidation) &&
                        !IsAmbiguousOrCorpDnsName(qnameForValidation) &&
                        !PacketDesyncCodec.IsLocalOnlyHostname(qnameForValidation) &&
                        !PacketDesyncCodec.IsNcsiOrConnectivityDomain(qnameForValidation) &&
                        !IsNcsiOrConnectivityCheckDomain(qnameForValidation) &&
                        PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(exact, 0, exact.Length, qnameForValidation))
                    {
                        return null;
                    }
                    return exact;
                }
            }
            catch { }
            finally
            {
                try { if (s != null) s.Close(); } catch { }
            }
            return null;
        }

        internal bool CheckUnseenDynamicRoutesFromDnsWireForTest(string qname, byte[] dnsWire, out IPAddress[] unseenIps)
        {
            bool ignoredDiscord;
            RegisterDynamicRoutesFromDnsWire(qname, dnsWire, bypassRunningCheck: false, offloadUnseenAsync: true,
                out unseenIps, out ignoredDiscord);
            return unseenIps != null && unseenIps.Length > 0;
        }

        private void RegisterDynamicRoutesFromDnsWire(string qname, byte[] dnsWire, bool bypassRunningCheck, bool offloadUnseenAsync = false)
        {
            IPAddress[] ignoredUnseen;
            bool ignoredDiscord;
            RegisterDynamicRoutesFromDnsWire(qname, dnsWire, bypassRunningCheck, offloadUnseenAsync, out ignoredUnseen, out ignoredDiscord);
        }

        private void RegisterDynamicRoutesFromDnsWire(
            string qname, byte[] dnsWire, bool bypassRunningCheck, bool offloadUnseenAsync,
            out IPAddress[] trulyUnseenIps, out bool isDiscordMediaOut)
        {
            trulyUnseenIps = null;
            isDiscordMediaOut = false;
            if (string.IsNullOrWhiteSpace(qname) || dnsWire == null || dnsWire.Length < 12) return;
            if (!bypassRunningCheck && (_vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive))
                return;
            if (PacketDesyncCodec.IsLocalOnlyHostname(qname) ||
                PacketDesyncCodec.IsNcsiOrConnectivityDomain(qname) ||
                PacketDesyncCodec.IsPureDomesticDomain(qname) ||
                BypassProxyEngine.IsPureDomesticOrLocalHost(qname) ||
                IsNcsiOrConnectivityCheckDomain(qname) ||
                IsExcludedDoHHost(qname))
                return;
            try
            {
                uint[] v4 = new uint[16];
                ulong[] v6Hi = new ulong[16];
                ulong[] v6Lo = new ulong[16];
                int c4, c6;
                PacketDesyncCodec.ExtractDnsAnswerIps(dnsWire, 0, dnsWire.Length, v4, out c4, v6Hi, v6Lo, out c6);
                if (c4 <= 0) return;

                bool isDiscordMedia = IsDiscordMediaHost(qname);
                isDiscordMediaOut = isDiscordMedia;
                if (offloadUnseenAsync && !bypassRunningCheck)
                {
                    // Lock-free RxLoop fast-path:
                    // - Already in OS & fresh: skip (0ms).
                    // - Already in OS & nearing expiry (renewal): offload async to background queue (race-free!).
                    // - Truly unseen (NOT in OS yet): return in trulyUnseenIps so caller installs /32 synchronously
                    //   on a worker BEFORE writing the DNS reply packet into Wintun (0ms route race!).
                    long now = NowUtcTicks();
                    long renewThreshold = now + TimeSpan.FromMinutes(2).Ticks;
                    List<IPAddress> renewals = null;
                    List<IPAddress> unseen = null;
                    for (int i = 0; i < c4; i++)
                    {
                        uint ip = v4[i];
                        if (!IsSafeForTunRoute(ip)) continue;
                        if (_hostHintByIp.Count >= 2048)
                        {
                            EvictHalfEntries(_hostHintByIp, e => e.UpdatedAtTicks, now - TimeSpan.FromMinutes(60).Ticks, 1024);
                        }
                        _hostHintByIp[ip] = new HostHintEntry { Host = qname, UpdatedAtTicks = now };
                        if (isDiscordMedia)
                        {
                            _dynamicDiscordVoiceIps[ip] = now + DynamicDiscordRouteTtlTicks;
                        }
                        if (!isDiscordMedia && !IsDynamicTunRouteEligibleHost(qname)) continue;
                        if (IsCoveredByActiveStaticSplitRoute(ip)) continue;

                        long knownExp;
                        if (_knownDynamicRouteExpiry.TryGetValue(ip, out knownExp))
                        {
                            if (knownExp > renewThreshold)
                                continue;
                            if (renewals == null) renewals = new List<IPAddress>(c4);
                            renewals.Add(new IPAddress(new byte[]
                            {
                                (byte)((ip >> 24) & 0xFF),
                                (byte)((ip >> 16) & 0xFF),
                                (byte)((ip >> 8) & 0xFF),
                                (byte)(ip & 0xFF)
                            }));
                            continue;
                        }

                        if (unseen == null) unseen = new List<IPAddress>(c4);
                        unseen.Add(new IPAddress(new byte[]
                        {
                            (byte)((ip >> 24) & 0xFF),
                            (byte)((ip >> 16) & 0xFF),
                            (byte)((ip >> 8) & 0xFF),
                            (byte)(ip & 0xFF)
                        }));
                    }
                    if (renewals != null && renewals.Count > 0)
                    {
                        EnqueueDynamicRouteWork(qname, renewals.ToArray(), isDiscordMedia);
                    }
                    if (unseen != null && unseen.Count > 0)
                    {
                        trulyUnseenIps = unseen.ToArray();
                    }
                    return;
                }

                var ips = new IPAddress[c4];
                for (int i = 0; i < c4; i++)
                {
                    uint ip = v4[i];
                    ips[i] = new IPAddress(new byte[]
                    {
                        (byte)((ip >> 24) & 0xFF),
                        (byte)((ip >> 16) & 0xFF),
                        (byte)((ip >> 8) & 0xFF),
                        (byte)(ip & 0xFF)
                    });
                }
                // Inject /32 dynamic TUN routes synchronously BEFORE returning the DNS reply to Windows
                // so the very next TCP SYN immediately hits Wintun with zero race condition!
                AddDynamicForeignRoutes(qname, ips, isDiscordMedia: isDiscordMedia, bypassRunningCheck: bypassRunningCheck);
            }
            catch { }
        }

        private void EnqueueDynamicRouteWork(string host, IPAddress[] ips, bool isDiscordMedia)
        {
            if (!_running || ips == null || ips.Length == 0) return;
            if (_pendingDynamicRouteQueue.Count >= 256) return;
            _pendingDynamicRouteQueue.Enqueue(new PendingDynamicRouteWork(host, ips, isDiscordMedia));
            if (Interlocked.CompareExchange(ref _dynamicRouteWorkerRunning, 1, 0) == 0)
            {
                ThreadPool.UnsafeQueueUserWorkItem(DrainDynamicRouteQueueWorker, null);
            }
        }

        private void DrainDynamicRouteQueueWorker(object state)
        {
            SyncWorkerThreadAntiThrottle();
            try
            {
                while (_running)
                {
                    PendingDynamicRouteWork item;
                    while (_running && _pendingDynamicRouteQueue.TryDequeue(out item))
                    {
                        try
                        {
                            AddDynamicForeignRoutes(item.Host, item.Ips, item.IsDiscordMedia, bypassRunningCheck: false);
                        }
                        catch { }
                    }
                    Interlocked.Exchange(ref _dynamicRouteWorkerRunning, 0);
                    if (!_running || _pendingDynamicRouteQueue.IsEmpty)
                        return;
                    if (Interlocked.CompareExchange(ref _dynamicRouteWorkerRunning, 1, 0) != 0)
                        return;
                }
            }
            finally
            {
                Interlocked.Exchange(ref _dynamicRouteWorkerRunning, 0);
            }
        }

        private void HandleTunDnsTcpStream(TunTcpStream tunStream)
        {
            try
            {
                byte[] lenHdr = new byte[2];
                // RFC 7766 persistent TCP:53 connection reuse (handle sequential queries on one connection)
                for (int queryIdx = 0; queryIdx < 64 && _running; queryIdx++)
                {
                    tunStream.ReadTimeout = (queryIdx == 0) ? 2500 : 10000;
                    int got = 0;
                    while (got < 2)
                    {
                        int r = tunStream.Read(lenHdr, got, 2 - got);
                        if (r <= 0) return;
                        got += r;
                    }
                    int msgLen = ((lenHdr[0] & 0xFF) << 8) | (lenHdr[1] & 0xFF);
                    if (msgLen < 12 || msgLen > 4096) return;

                    tunStream.ReadTimeout = 2500;
                    byte[] query = new byte[msgLen];
                    got = 0;
                    while (got < msgLen)
                    {
                        int r = tunStream.Read(query, got, msgLen - got);
                        if (r <= 0) return;
                        got += r;
                    }

                    ushort txId, qtype, qclass;
                    string qname;
                    if (!PacketDesyncCodec.TryParseDnsQuery(query, 0, msgLen, out txId, out qname, out qtype, out qclass) || qclass != 1)
                        return;

                    if (ShouldStripWintunDnsQuery(qname, qtype, HasGlobalIpv6OrUnprobed(), WinDivertEngine.IspGameThrottlingDetected, true))
                    {
                        byte[] emptyTcpWire = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(query, 0, msgLen);
                        if (emptyTcpWire != null && emptyTcpWire.Length >= 12)
                        {
                            byte[] emptyFramed = new byte[2 + emptyTcpWire.Length];
                            emptyFramed[0] = (byte)((emptyTcpWire.Length >> 8) & 0xFF);
                            emptyFramed[1] = (byte)(emptyTcpWire.Length & 0xFF);
                            Buffer.BlockCopy(emptyTcpWire, 0, emptyFramed, 2, emptyTcpWire.Length);
                            emptyFramed[2] = (byte)((txId >> 8) & 0xFF);
                            emptyFramed[3] = (byte)(txId & 0xFF);
                            tunStream.Write(emptyFramed, 0, emptyFramed.Length);
                            Interlocked.Increment(ref _tunDnsHandledCount);
                            continue;
                        }
                    }

                    bool preferPhysicalLanDns = PacketDesyncCodec.IsLocalOnlyHostname(qname) ||
                                                PacketDesyncCodec.IsNcsiOrConnectivityDomain(qname) ||
                                                IsNcsiOrConnectivityCheckDomain(qname) ||
                                                PacketDesyncCodec.IsPureDomesticDomain(qname) ||
                                                PacketDesyncCodec.IsAntiCheatDomain(qname);

                    byte[] wireResp = null;
                    if (preferPhysicalLanDns)
                    {
                        try { wireResp = ForwardDnsUdpToPhysicalAsync(query, 1200, qname).GetAwaiter().GetResult(); }
                        catch { wireResp = null; }
                        if (wireResp == null && !PacketDesyncCodec.IsLocalOnlyHostname(qname))
                        {
                            try { wireResp = DohResolver.ResolveDnsPacketWireAsync(query, qname, qtype, 1800).GetAwaiter().GetResult(); }
                            catch { wireResp = null; }
                        }
                    }
                    else
                    {
                        try { wireResp = DohResolver.ResolveDnsPacketWireAsync(query, qname, qtype, 2200).GetAwaiter().GetResult(); }
                        catch { wireResp = null; }
                        if (wireResp == null)
                        {
                            try
                            {
                                byte[] physFallback = ForwardDnsUdpToPhysicalAsync(query, 1200, qname).GetAwaiter().GetResult();
                                if (physFallback != null &&
                                    (IsAmbiguousOrCorpDnsName(qname) || !PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(physFallback, 0, physFallback.Length, qname)))
                                {
                                    wireResp = physFallback;
                                }
                            }
                            catch { wireResp = null; }
                        }
                        else if (IsDnsNxdomainReply(wireResp) && IsAmbiguousOrCorpDnsName(qname))
                        {
                            try
                            {
                                byte[] physResp = ForwardDnsUdpToPhysicalAsync(query, 800, qname).GetAwaiter().GetResult();
                                if (physResp != null && physResp.Length >= 12 && (physResp[3] & 0x0F) == 0)
                                    wireResp = physResp;
                            }
                            catch { }
                        }
                    }
                    if (wireResp == null || wireResp.Length < 12) return;

                    if (!preferPhysicalLanDns && !PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(wireResp, 0, wireResp.Length, qname))
                    {
                        RegisterDynamicRoutesFromDnsWire(qname, wireResp, bypassRunningCheck: false);
                    }
                    byte[] framed = new byte[2 + wireResp.Length];
                    framed[0] = (byte)((wireResp.Length >> 8) & 0xFF);
                    framed[1] = (byte)(wireResp.Length & 0xFF);
                    Buffer.BlockCopy(wireResp, 0, framed, 2, wireResp.Length);
                    framed[2] = (byte)((txId >> 8) & 0xFF);
                    framed[3] = (byte)(txId & 0xFF);
                    tunStream.Write(framed, 0, framed.Length);
                    Interlocked.Increment(ref _tunDnsHandledCount);
                }
            }
            catch { }
            finally
            {
                try { tunStream.Dispose(); } catch { }
            }
        }

        internal const int AsyncBridgeBufferSize = 81920; // 80 KB zero-LOH (< 85 KB LOH threshold) pooled for 250+ Mbps download batching
        internal const int MaxPooledAsyncBridgeBuffers = 32;
        internal const int HelloBufferSize = 16389;       // Exact max TLS 1.3 ClientHello/ServerHello record size (zero-LOH)
        internal const int MaxPooledHelloBuffers = 32;
        private static readonly ConcurrentStack<byte[]> AsyncBridgeBufferPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> HelloBufferPool = new ConcurrentStack<byte[]>();

        internal static int PooledAsyncBridgeBufferCount => AsyncBridgeBufferPool.Count;
        internal static int PooledHelloBufferCount => HelloBufferPool.Count;

        private static byte[] RentAsyncBridgeBuffer()
        {
            byte[] buf;
            return AsyncBridgeBufferPool.TryPop(out buf) ? buf : new byte[AsyncBridgeBufferSize];
        }

        private static void ReturnAsyncBridgeBuffer(byte[] buf)
        {
            if (buf != null && buf.Length == AsyncBridgeBufferSize && AsyncBridgeBufferPool.Count < MaxPooledAsyncBridgeBuffers)
            {
                AsyncBridgeBufferPool.Push(buf);
            }
        }

        internal static byte[] RentHelloBuffer()
        {
            byte[] buf;
            return HelloBufferPool.TryPop(out buf) ? buf : new byte[HelloBufferSize];
        }

        internal static void ReturnHelloBuffer(byte[] buf)
        {
            if (buf != null && buf.Length == HelloBufferSize && HelloBufferPool.Count < MaxPooledHelloBuffers)
            {
                HelloBufferPool.Push(buf);
            }
        }

        internal static void TrimIdleBufferPools(int maxBridgeBuffers, int maxHelloBuffers)
        {
            byte[] dropped;
            while (AsyncBridgeBufferPool.Count > maxBridgeBuffers && AsyncBridgeBufferPool.TryPop(out dropped)) { }
            while (HelloBufferPool.Count > maxHelloBuffers && HelloBufferPool.TryPop(out dropped)) { }
        }

        private sealed class TunAsyncTcpBridge : IDisposable
        {
            private readonly WintunHybridEngine _owner;
            private readonly int _id;
            private readonly TunTcpStream _tunStream;
            private Socket _remoteSock;
            private volatile string _strategyKey;
            private readonly string _dstIpStr;
            private readonly uint _dstIpHostOrder;
            private readonly ushort _dstPort;
            private UserspaceDesyncStrategy _strategy;
            private int _isTlsBypassed;
            private int _isYoutube;
            private int _isYoutubeOrGgcBridge;
            private int _isLocalIspGgcBridge;
            private readonly bool _ignoreOwnerRunning;
            private int _lazyClientHelloPending;
            private int _lazyHelloAccumLen;

            private readonly SocketAsyncEventArgs _r2cSaea;
            private readonly SocketAsyncEventArgs _c2rSaea;
            private byte[] _r2cBuf;
            private byte[] _c2rBuf;
            private int _r2cPendingOff;
            private int _r2cPendingLen;
            private int _c2rPendingOff;
            private int _c2rPendingLen;
            private int _c2rTlsRecordRemaining;
            private byte[] _c2rTlsHeaderCarry;
            private int _c2rTlsHeaderCarryLen;

            private int _r2cPumpState; // 0=idle, 1=running, 2=rerun requested
            private int _c2rPumpState; // 0=idle, 1=running, 2=rerun requested
            private int _r2cIoPending;
            private int _r2cIoCompleted;
            private int _r2cIoBytes;
            private SocketError _r2cIoError;
            private int _r2cRemoteEof;
            private long _r2cBackpressureSinceTicks;
            private Timer _r2cRetryTimer;
            private int _r2cRetryArmed;
            private int _r2cRetryBackoffMs = 10;
            private readonly object _r2cTimerLock = new object();
            private int _c2rIoPending;
            private int _c2rIoCompleted;
            private int _c2rIoBytes;
            private SocketError _c2rIoError;

            private int _r2cFinished;
            private int _c2rFinished;
            private int _r2cSaeaDisposed;
            private int _c2rSaeaDisposed;
            private int _started;
            private int _bulkBuffersUpsized;
            private int _remainingDirs = 2;
            private int _aborted;
            private int _midStreamReported;
            private int _certRejectReported;
            private int _postTlsStallReported;
            private int _postTlsRemoteResponsesReceived;
            private int _countedOut;
            private int _countedAwaitingRemote;
            private long _remoteBytesForwarded;
            private long _clientBytesSent;
            private long _awaitingRequestBytes;
            private long _lastClientSendTicks;
            private long _lastRemoteRecvTicks;
            private long _awaitingRemoteSinceTicks;
            private long _remoteRecvSeq;
            private long _c2rSendRecvSeq;
            public long LastActivityTicks;

            private readonly Action _onTunTxReadyDelegate;
            private readonly Action _onTunRxReadyDelegate;

            public uint DstIpHostOrder { get { return _dstIpHostOrder; } }
            public bool IsYoutubeOrGgcBridge { get { return Volatile.Read(ref _isYoutubeOrGgcBridge) != 0; } }
            private bool IsOwnerRunning { get { return _ignoreOwnerRunning || _owner._running; } }
            public bool IsHalfClosed { get { return (Volatile.Read(ref _r2cFinished) ^ Volatile.Read(ref _c2rFinished)) != 0; } }
            public bool IsLongLivedBridge
            {
                get
                {
                    if (_dstPort == 5228 || PacketDesyncCodec.IsTelegramDcIPv4(_dstIpHostOrder))
                        return true;
                    string k = _strategyKey;
                    if (string.IsNullOrEmpty(k)) return false;
                    return IsDiscordTcpRaceHost(k) ||
                           k.IndexOf("telegram", StringComparison.OrdinalIgnoreCase) >= 0 ||
                           k.IndexOf("discord", StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }

            public TunAsyncTcpBridge(
                WintunHybridEngine owner,
                int id,
                TunTcpStream tunStream,
                Socket remoteSock,
                string strategyKey,
                string dstIpStr,
                uint dstIpHostOrder,
                ushort dstPort,
                UserspaceDesyncStrategy strategy,
                bool isTlsBypassed,
                bool isYoutube,
                long initialRemoteBytes,
                bool ignoreOwnerRunning = false,
                bool lazyClientHelloBypass = false,
                int initialPostTlsResponses = 0)
            {
                _owner = owner;
                _id = id;
                _tunStream = tunStream;
                _remoteSock = remoteSock;
                _strategyKey = strategyKey;
                _dstIpStr = dstIpStr;
                _dstIpHostOrder = dstIpHostOrder;
                _dstPort = dstPort;
                _strategy = strategy;
                _isTlsBypassed = isTlsBypassed ? 1 : 0;
                _isYoutube = isYoutube ? 1 : 0;
                // Restrict post-TLS stall watchdog STRICTLY to googlevideo.com (NEVER arbitrary Google 74.125/173.194/208.117 API/Docs/Gmail/FCM/SSE!)
                bool isYtOrGgc = isYoutube && IsGoogleVideoHost(strategyKey);
                _isYoutubeOrGgcBridge = isYtOrGgc ? 1 : 0;
                _isLocalIspGgcBridge = (isYtOrGgc && IsLocalIspOrNonGoogleGgc(dstIpHostOrder, strategyKey)) ? 1 : 0;
                _ignoreOwnerRunning = ignoreOwnerRunning;
                _lazyClientHelloPending = (lazyClientHelloBypass && !isTlsBypassed) ? 1 : 0;
                _remoteBytesForwarded = initialRemoteBytes;
                _postTlsRemoteResponsesReceived = initialPostTlsResponses > 0 ? initialPostTlsResponses : 0;
                long startTicks = owner.NowUtcTicks();
                LastActivityTicks = startTicks;
                _lastRemoteRecvTicks = startTicks;

                _r2cBuf = RentAsyncBridgeBuffer();
                _c2rBuf = RentHelloBuffer();

                // Pin SAEA buffers ONCE in ctor so hot-path ReceiveAsync/SendAsync never re-pins GCHandles per IO!
                _r2cSaea = new SocketAsyncEventArgs();
                _r2cSaea.SetBuffer(_r2cBuf, 0, _r2cBuf.Length);
                _r2cSaea.Completed += OnR2cSocketCompleted;

                _c2rSaea = new SocketAsyncEventArgs();
                _c2rSaea.SetBuffer(_c2rBuf, 0, _c2rBuf.Length);
                _c2rSaea.Completed += OnC2rSocketCompleted;

                _onTunTxReadyDelegate = TriggerR2C;
                _onTunRxReadyDelegate = TriggerC2R;
            }

            private void MarkAwaitingGgcRemote(bool awaiting)
            {
                if (Volatile.Read(ref _isYoutubeOrGgcBridge) == 0 || Volatile.Read(ref _isTlsBypassed) == 0 || _dstPort != 443) return;
                bool needArm = false;
                lock (_r2cTimerLock)
                {
                    if (awaiting)
                    {
                        if (Volatile.Read(ref _aborted) != 0 ||
                            Volatile.Read(ref _r2cFinished) != 0 ||
                            Volatile.Read(ref _c2rFinished) != 0 ||
                            Interlocked.Read(ref _awaitingRemoteSinceTicks) == 0)
                        {
                            return;
                        }
                        if (_countedAwaitingRemote == 0)
                        {
                            _countedAwaitingRemote = 1;
                            Interlocked.Increment(ref _owner._ggcBridgesAwaitingRemoteCount);
                            needArm = true;
                        }
                    }
                    else
                    {
                        if (_countedAwaitingRemote != 0)
                        {
                            _countedAwaitingRemote = 0;
                            int v = Interlocked.Decrement(ref _owner._ggcBridgesAwaitingRemoteCount);
                            if (v < 0) Interlocked.CompareExchange(ref _owner._ggcBridgesAwaitingRemoteCount, 0, v);
                        }
                    }
                }
                if (needArm)
                {
                    _owner.EnsureCleanupTimerArmed();
                }
            }

            public bool CheckAndAbortIfPostTlsStalled(long nowTicks)
            {
                if (Volatile.Read(ref _isYoutubeOrGgcBridge) == 0 || Volatile.Read(ref _isTlsBypassed) == 0 || _dstPort != 443)
                    return false;
                if (Volatile.Read(ref _aborted) != 0 ||
                    Volatile.Read(ref _r2cFinished) != 0 ||
                    Volatile.Read(ref _c2rFinished) != 0 ||
                    Volatile.Read(ref _r2cRemoteEof) != 0 ||
                    Volatile.Read(ref _r2cPendingLen) > 0 ||
                    Volatile.Read(ref _c2rIoPending) != 0 ||
                    Volatile.Read(ref _c2rPendingLen) > 0)
                    return false;

                long awaitSince;
                long lastSend;
                long lastRecv;
                long reqBytes;
                lock (_r2cTimerLock)
                {
                    awaitSince = _awaitingRemoteSinceTicks;
                    lastSend = _lastClientSendTicks;
                    lastRecv = _lastRemoteRecvTicks;
                    reqBytes = _awaitingRequestBytes;
                }
                if (awaitSince <= 0)
                    return false;
                if (lastSend <= 0 || lastSend < lastRecv)
                    return false;

                // Require minimum real request bytes (>=80B) on BOTH local ISP and global Google GGCs
                // so H2 control frames (SETTINGS ACK, WINDOW_UPDATE, RST_STREAM bursts, PING) NEVER arm a false stall abort.
                if (reqBytes < LocalIspGgcMinRequestBytesForStall)
                    return false;

                bool isLocalIspGgc = Volatile.Read(ref _isLocalIspGgcBridge) != 0;
                bool isMidVideoGlobalStall = false;
                long totalRx = Interlocked.Read(ref _remoteBytesForwarded);
                int totalResp = Volatile.Read(ref _postTlsRemoteResponsesReceived);
                // Protect active streaming/SABR POST /videoplayback uploads and live playback:
                // - Never abort while client is actively sending body/H2 frames within the last 1500ms.
                // - Once sustained RX/responses exist, switch to a 15s ZERO-progress idle timeout instead of 3.5-6s wall-clock!
                if (lastSend > awaitSince && (nowTicks - lastSend) < ActiveUploadGraceTicks)
                    return false;

                long lastProgressTicks = Math.Max(awaitSince, Math.Max(lastRecv, lastSend));
                long thresholdTicks;
                bool isActiveStream = totalRx >= PostTlsStallMaxRxBytes || totalResp > LocalIspGgcReusedMinResponses;
                if (isActiveStream)
                {
                    if (!isLocalIspGgc) isMidVideoGlobalStall = true;
                    thresholdTicks = ActiveStreamIdleStallThresholdTicks;
                }
                else if (isLocalIspGgc)
                {
                    thresholdTicks = _owner.HasRecentLocalIspGgcStall(_dstIpHostOrder, nowTicks)
                        ? LocalIspGgcRetryStallThresholdTicks
                        : LocalIspGgcPostTlsStallThresholdTicks;
                }
                else
                {
                    thresholdTicks = PostTlsStallThresholdTicks;
                }

                if ((nowTicks - lastProgressTicks) < thresholdTicks)
                    return false;
                if (Interlocked.CompareExchange(ref _postTlsStallReported, 1, 0) != 0)
                    return false;

                if (isLocalIspGgc)
                {
                    _owner.RecordLocalIspGgcStallTimestamp(_dstIpHostOrder, nowTicks);
                }
                AbortBridge();
                _owner.OnBridgePostTlsSilentStall(_dstIpHostOrder, _strategyKey, _dstIpStr, isMidVideoGlobalStall);
                return true;
            }

            public void Start()
            {
                Volatile.Write(ref _started, 1);
                _owner._activeBridges[_id] = this;
                Interlocked.Increment(ref _owner._activeAsyncTcpBridges);
                _owner.EnsureCleanupTimerArmed();
                if (Volatile.Read(ref _remoteSock) != null)
                {
                    TriggerR2C();
                }
                TriggerC2R();
            }

            public void Dispose()
            {
                if (Volatile.Read(ref _started) == 0)
                {
                    Interlocked.CompareExchange(ref _aborted, 1, 0);
                    DisarmR2cRetryTimer(true);
                    FinishR2C(isError: true);
                    FinishC2R(isError: true);
                    return;
                }
                AbortBridge();
            }

            public void NudgePendingR2CIfNeeded()
            {
                if (Volatile.Read(ref _r2cFinished) == 0 &&
                    Volatile.Read(ref _aborted) == 0 &&
                    Volatile.Read(ref _r2cPendingLen) > 0)
                {
                    ThreadPool.UnsafeQueueUserWorkItem(_ => TriggerR2C(), null);
                }
            }

            private void ArmR2cRetryTimer()
            {
                if (Volatile.Read(ref _r2cFinished) != 0 || Volatile.Read(ref _aborted) != 0)
                    return;
                if (Interlocked.CompareExchange(ref _r2cRetryArmed, 1, 0) != 0)
                    return;
                lock (_r2cTimerLock)
                {
                    if (Volatile.Read(ref _r2cFinished) != 0 || Volatile.Read(ref _aborted) != 0)
                    {
                        Interlocked.Exchange(ref _r2cRetryArmed, 0);
                        return;
                    }
                    try
                    {
                        int delayMs = _r2cRetryBackoffMs;
                        // Exponential backoff under sustained Win=0 (10ms -> 50ms -> 250ms) to avoid 100Hz timer storms
                        _r2cRetryBackoffMs = (delayMs < 50) ? 50 : 250;
                        if (_r2cRetryTimer == null)
                        {
                            _r2cRetryTimer = new Timer(OnR2cRetryTimer, null, delayMs, Timeout.Infinite);
                        }
                        else
                        {
                            _r2cRetryTimer.Change(delayMs, Timeout.Infinite);
                        }
                    }
                    catch
                    {
                        Interlocked.Exchange(ref _r2cRetryArmed, 0);
                    }
                }
            }

            private void OnR2cRetryTimer(object state)
            {
                Interlocked.Exchange(ref _r2cRetryArmed, 0);
                if (Volatile.Read(ref _r2cFinished) == 0)
                {
                    TriggerR2C();
                }
            }

            private void DisarmR2cRetryTimer(bool dispose)
            {
                if (!dispose && Volatile.Read(ref _r2cRetryArmed) == 0)
                    return;
                Interlocked.Exchange(ref _r2cRetryArmed, 0);
                lock (_r2cTimerLock)
                {
                    if (_r2cRetryTimer != null)
                    {
                        try { _r2cRetryTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                        if (dispose)
                        {
                            try { _r2cRetryTimer.Dispose(); } catch { }
                            _r2cRetryTimer = null;
                        }
                    }
                }
            }

            public void AbortBridge()
            {
                // Atomic tri-state _aborted: 0=open, 1=aborted, 2=handedOff (caller owns _tunStream; never abort _tunStream!)
                if (Interlocked.CompareExchange(ref _aborted, 1, 0) != 0) return;
                MarkAwaitingGgcRemote(false);
                DisarmR2cRetryTimer(false);
                AbortCloseRaceSocket(Volatile.Read(ref _remoteSock));
                try { _tunStream.Abort(); } catch { }
                if (Volatile.Read(ref _r2cFinished) == 0)
                {
                    try { ThreadPool.UnsafeQueueUserWorkItem(_ => TriggerR2C(), null); }
                    catch { if (Volatile.Read(ref _r2cIoPending) == 0) FinishR2C(isError: true); }
                }
                if (Volatile.Read(ref _c2rFinished) == 0)
                {
                    try { ThreadPool.UnsafeQueueUserWorkItem(_ => TriggerC2R(), null); }
                    catch { if (Volatile.Read(ref _c2rIoPending) == 0) FinishC2R(isError: true); }
                }
            }

            private void OnR2cSocketCompleted(object sender, SocketAsyncEventArgs e)
            {
                _r2cIoBytes = e.BytesTransferred;
                _r2cIoError = e.SocketError;
                Volatile.Write(ref _r2cIoCompleted, 1);
                TriggerR2C();
            }

            private void OnC2rSocketCompleted(object sender, SocketAsyncEventArgs e)
            {
                _c2rIoBytes = e.BytesTransferred;
                _c2rIoError = e.SocketError;
                Volatile.Write(ref _c2rIoCompleted, 1);
                TriggerC2R();
            }

            private void TriggerR2C()
            {
                while (true)
                {
                    int prev = Volatile.Read(ref _r2cPumpState);
                    if (prev == 0)
                    {
                        if (Interlocked.CompareExchange(ref _r2cPumpState, 1, 0) == 0)
                        {
                            PumpR2CLoop();
                            return;
                        }
                    }
                    else if (prev == 1)
                    {
                        if (Interlocked.CompareExchange(ref _r2cPumpState, 2, 1) == 1)
                            return;
                    }
                    else
                    {
                        return;
                    }
                }
            }

            private void TriggerC2R()
            {
                while (true)
                {
                    int prev = Volatile.Read(ref _c2rPumpState);
                    if (prev == 0)
                    {
                        if (Interlocked.CompareExchange(ref _c2rPumpState, 1, 0) == 0)
                        {
                            PumpC2RLoop();
                            return;
                        }
                    }
                    else if (prev == 1)
                    {
                        if (Interlocked.CompareExchange(ref _c2rPumpState, 2, 1) == 1)
                            return;
                    }
                    else
                    {
                        return;
                    }
                }
            }

            private void CheckMidStreamThrottleOnRemoteError(SocketError err)
            {
                if (Volatile.Read(ref _isTlsBypassed) == 0 || string.IsNullOrEmpty(_strategyKey)) return;
                if (!IsMidStreamThrottleSocketError(err))
                    return;

                long total = Interlocked.Read(ref _remoteBytesForwarded);
                if (total < 10240 || total > 73728) return;
                if (Interlocked.CompareExchange(ref _midStreamReported, 1, 0) != 0) return;

                // Require 2 mid-stream RSTs/stalls in the 60s window before escalating to IspStrategyCore
                if (!_owner.RecordMidStreamThrottleStrikeAndCheckConfirmed(_strategyKey))
                    return;

                _owner.OnBridgeMidStreamThrottle(_strategyKey, _dstIpStr, _strategy, Volatile.Read(ref _isYoutube) != 0);
            }

            private void PumpR2CLoop()
            {
                SyncWorkerThreadAntiThrottle();
                int syncTurns = 0;
                while (true)
                {
                    if (Volatile.Read(ref _r2cFinished) != 0) return;

                    if (Volatile.Read(ref _aborted) != 0 || !IsOwnerRunning)
                    {
                        if (Volatile.Read(ref _r2cIoPending) == 0 || Interlocked.Exchange(ref _r2cIoCompleted, 0) != 0)
                        {
                            Volatile.Write(ref _r2cIoPending, 0);
                            FinishR2C(isError: true);
                            return;
                        }
                        if (Interlocked.CompareExchange(ref _r2cPumpState, 0, 1) == 1) return;
                        Volatile.Write(ref _r2cPumpState, 1);
                        continue;
                    }

                    if (Interlocked.Exchange(ref _r2cIoCompleted, 0) != 0)
                    {
                        Volatile.Write(ref _r2cIoPending, 0);
                        if (_r2cIoError != SocketError.Success)
                        {
                            // Remote upstream RST / socket error: abort/RST TunTcpStream immediately (zero 12-15s hang!)
                            CheckMidStreamThrottleOnRemoteError(_r2cIoError);
                            AbortBridge();
                            FinishR2C(isError: true);
                            return;
                        }
                        if (_r2cIoBytes <= 0)
                        {
                            // Clean remote EOF: mark EOF and NEVER drop _r2cPendingLen; drain tail to 0 before CloseWriteHalf()!
                            Volatile.Write(ref _r2cRemoteEof, 1);
                        }
                        else
                        {
                            _r2cPendingOff = 0;
                            Volatile.Write(ref _r2cPendingLen, _r2cIoBytes);
                            Interlocked.Increment(ref _postTlsRemoteResponsesReceived);
                            long totalRxNow = Interlocked.Add(ref _remoteBytesForwarded, _r2cIoBytes);
                            if (totalRxNow > 262144L && Interlocked.CompareExchange(ref _bulkBuffersUpsized, 1, 0) == 0)
                            {
                                BypassProxyEngine.UpsizeSocketBuffersForBulk(Volatile.Read(ref _remoteSock));
                            }
                            long r2cNowTicks = _owner.NowUtcTicks();
                            Interlocked.Exchange(ref LastActivityTicks, r2cNowTicks);
                            lock (_r2cTimerLock)
                            {
                                _remoteRecvSeq++;
                                _lastRemoteRecvTicks = r2cNowTicks;
                                _awaitingRemoteSinceTicks = 0;
                                _awaitingRequestBytes = 0;
                                if (_countedAwaitingRemote != 0)
                                {
                                    _countedAwaitingRemote = 0;
                                    int v = Interlocked.Decrement(ref _owner._ggcBridgesAwaitingRemoteCount);
                                    if (v < 0) Interlocked.CompareExchange(ref _owner._ggcBridgesAwaitingRemoteCount, 0, v);
                                }
                            }
                        }
                    }

                    int pendingLen = Volatile.Read(ref _r2cPendingLen);
                    if (pendingLen > 0)
                    {
                        bool closed;
                        int w = _tunStream.TryWriteNonBlocking(_r2cBuf, _r2cPendingOff, pendingLen, _onTunTxReadyDelegate, out closed);
                        if (closed)
                        {
                            AbortBridge();
                            FinishR2C(isError: true);
                            return;
                        }
                        if (w > 0)
                        {
                            _r2cPendingOff += w;
                            int rem = pendingLen - w;
                            Volatile.Write(ref _r2cPendingLen, rem);
                            Interlocked.Exchange(ref _r2cBackpressureSinceTicks, 0);
                            Volatile.Write(ref _r2cRetryBackoffMs, 10);
                            DisarmR2cRetryTimer(false);
                            Interlocked.Exchange(ref LastActivityTicks, _owner.NowUtcTicks());
                            if (rem == 0 && Volatile.Read(ref _r2cRemoteEof) != 0)
                            {
                                FinishR2C(isError: false);
                                return;
                            }
                            if (++syncTurns >= 32)
                            {
                                Volatile.Write(ref _r2cPumpState, 0);
                                ThreadPool.UnsafeQueueUserWorkItem(_ => TriggerR2C(), null);
                                return;
                            }
                            continue;
                        }

                        // Backpressured while tail bytes remain: hook TxReady AND arm bounded 10ms safety nudge timer!
                        long nowTicks = _owner.NowUtcTicks();
                        long bpStart = Interlocked.CompareExchange(ref _r2cBackpressureSinceTicks, nowTicks, 0);
                        if (bpStart != 0 && Volatile.Read(ref _r2cRemoteEof) != 0 &&
                            (nowTicks - bpStart) >= TimeSpan.FromSeconds(120).Ticks)
                        {
                            AbortBridge();
                            FinishR2C(isError: true);
                            return;
                        }
                        ArmR2cRetryTimer();
                        if (Interlocked.CompareExchange(ref _r2cPumpState, 0, 1) == 1) return;
                        Volatile.Write(ref _r2cPumpState, 1);
                        continue;
                    }

                    if (Volatile.Read(ref _r2cRemoteEof) != 0)
                    {
                        FinishR2C(isError: false);
                        return;
                    }

                    if (Volatile.Read(ref _r2cIoPending) != 0)
                    {
                        if (Interlocked.CompareExchange(ref _r2cPumpState, 0, 1) == 1) return;
                        Volatile.Write(ref _r2cPumpState, 1);
                        continue;
                    }

                    Socket r2cSock = Volatile.Read(ref _remoteSock);
                    if (r2cSock == null)
                    {
                        if (Interlocked.CompareExchange(ref _r2cPumpState, 0, 1) == 1) return;
                        Volatile.Write(ref _r2cPumpState, 1);
                        continue;
                    }

                    bool pending;
                    try
                    {
                        if (_r2cSaea.Offset != 0 || _r2cSaea.Count != _r2cBuf.Length)
                        {
                            _r2cSaea.SetBuffer(0, _r2cBuf.Length);
                        }
                        Volatile.Write(ref _r2cIoPending, 1);
                        pending = r2cSock.ReceiveAsync(_r2cSaea);
                    }
                    catch (SocketException se)
                    {
                        Volatile.Write(ref _r2cIoPending, 0);
                        CheckMidStreamThrottleOnRemoteError(se.SocketErrorCode);
                        AbortBridge();
                        FinishR2C(isError: true);
                        return;
                    }
                    catch
                    {
                        Volatile.Write(ref _r2cIoPending, 0);
                        AbortBridge();
                        FinishR2C(isError: true);
                        return;
                    }

                    if (!pending)
                    {
                        _r2cIoBytes = _r2cSaea.BytesTransferred;
                        _r2cIoError = _r2cSaea.SocketError;
                        Volatile.Write(ref _r2cIoCompleted, 1);
                        if (++syncTurns >= 32)
                        {
                            Volatile.Write(ref _r2cPumpState, 0);
                            ThreadPool.UnsafeQueueUserWorkItem(_ => TriggerR2C(), null);
                            return;
                        }
                        continue;
                    }

                    if (Interlocked.CompareExchange(ref _r2cPumpState, 0, 1) == 1) return;
                    Volatile.Write(ref _r2cPumpState, 1);
                }
            }

            private void PumpC2RLoop()
            {
                SyncWorkerThreadAntiThrottle();
                int syncTurns = 0;
                while (true)
                {
                    if (Volatile.Read(ref _c2rFinished) != 0) return;

                    if (Volatile.Read(ref _aborted) != 0 || !IsOwnerRunning)
                    {
                        if (Volatile.Read(ref _c2rIoPending) == 0 || Interlocked.Exchange(ref _c2rIoCompleted, 0) != 0)
                        {
                            Volatile.Write(ref _c2rIoPending, 0);
                            FinishC2R(isError: true);
                            return;
                        }
                        if (Interlocked.CompareExchange(ref _c2rPumpState, 0, 1) == 1) return;
                        Volatile.Write(ref _c2rPumpState, 1);
                        continue;
                    }

                    if (Interlocked.Exchange(ref _c2rIoCompleted, 0) != 0)
                    {
                        Volatile.Write(ref _c2rIoPending, 0);
                        if (_c2rIoError != SocketError.Success || _c2rIoBytes <= 0)
                        {
                            AbortBridge();
                            FinishC2R(isError: true);
                            return;
                        }
                        int sentOff = _c2rPendingOff;
                        _c2rPendingOff += _c2rIoBytes;
                        _c2rPendingLen -= _c2rIoBytes;
                        long c2rNowTicks = _owner.NowUtcTicks();
                        Interlocked.Exchange(ref LastActivityTicks, c2rNowTicks);
                        bool needArmAwaiting = false;
                        lock (_r2cTimerLock)
                        {
                            bool isGgcTls443 = Volatile.Read(ref _isYoutubeOrGgcBridge) != 0 &&
                                Volatile.Read(ref _isTlsBypassed) != 0 &&
                                _dstPort == 443;
                            bool isRealGgcReq = false;
                            bool isMidTlsContinuation = false;
                            if (isGgcTls443)
                            {
                                int prevTlsRecRem = _c2rTlsRecordRemaining;
                                int prevHdrCarryLen = _c2rTlsHeaderCarryLen;
                                isRealGgcReq = HasRealGgcRequestBytes(
                                    _c2rBuf, sentOff, _c2rIoBytes,
                                    ref _c2rTlsRecordRemaining, ref _c2rTlsHeaderCarry, ref _c2rTlsHeaderCarryLen);
                                isMidTlsContinuation = prevTlsRecRem > 0 || prevHdrCarryLen > 0 ||
                                    _c2rTlsRecordRemaining > 0 || _c2rTlsHeaderCarryLen > 0;
                            }
                            // Ignore completions for requests already answered by PumpR2CLoop so stale timestamps never trigger instant aborts.
                            if (_remoteRecvSeq == _c2rSendRecvSeq)
                            {
                                _lastClientSendTicks = c2rNowTicks;
                                if (isGgcTls443 &&
                                    Volatile.Read(ref _aborted) == 0 &&
                                    Volatile.Read(ref _r2cFinished) == 0 &&
                                    Volatile.Read(ref _c2rFinished) == 0)
                                {
                                    if (isMidTlsContinuation || _c2rPendingLen > 0)
                                    {
                                        // v2.4.0: Suspend stall timer while C2R is actively uploading a >16KB record, split TLS header, or queued H2 POST body.
                                        _awaitingRemoteSinceTicks = 0;
                                        if (_countedAwaitingRemote != 0)
                                        {
                                            _countedAwaitingRemote = 0;
                                            int v = Interlocked.Decrement(ref _owner._ggcBridgesAwaitingRemoteCount);
                                            if (v < 0) Interlocked.CompareExchange(ref _owner._ggcBridgesAwaitingRemoteCount, 0, v);
                                        }
                                    }
                                    else if (isRealGgcReq)
                                    {
                                        _awaitingRequestBytes += _c2rIoBytes;
                                        if (_awaitingRequestBytes >= LocalIspGgcMinRequestBytesForStall)
                                        {
                                            // v2.4.0: Refresh timer on each new H2 multiplexed request so Stream 3 isn't killed by Stream 1's stale timer.
                                            _awaitingRemoteSinceTicks = c2rNowTicks;
                                            if (_countedAwaitingRemote == 0)
                                            {
                                                _countedAwaitingRemote = 1;
                                                Interlocked.Increment(ref _owner._ggcBridgesAwaitingRemoteCount);
                                                needArmAwaiting = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if (needArmAwaiting)
                        {
                            _owner.EnsureCleanupTimerArmed();
                        }
                    }

                    if (_c2rPendingLen > 0)
                    {
                        if (Volatile.Read(ref _c2rIoPending) != 0)
                        {
                            if (Interlocked.CompareExchange(ref _c2rPumpState, 0, 1) == 1) return;
                            Volatile.Write(ref _c2rPumpState, 1);
                            continue;
                        }

                        Socket c2rSock = Volatile.Read(ref _remoteSock);
                        if (c2rSock == null)
                        {
                            AbortBridge();
                            FinishC2R(isError: true);
                            return;
                        }

                        bool pending;
                        try
                        {
                            _c2rSaea.SetBuffer(_c2rPendingOff, _c2rPendingLen);
                            lock (_r2cTimerLock) { _c2rSendRecvSeq = _remoteRecvSeq; }
                            Volatile.Write(ref _c2rIoPending, 1);
                            pending = c2rSock.SendAsync(_c2rSaea);
                        }
                        catch
                        {
                            Volatile.Write(ref _c2rIoPending, 0);
                            AbortBridge();
                            FinishC2R(isError: true);
                            return;
                        }

                        if (!pending)
                        {
                            _c2rIoBytes = _c2rSaea.BytesTransferred;
                            _c2rIoError = _c2rSaea.SocketError;
                            Volatile.Write(ref _c2rIoCompleted, 1);
                            if (++syncTurns >= 32)
                            {
                                Volatile.Write(ref _c2rPumpState, 0);
                                ThreadPool.UnsafeQueueUserWorkItem(_ => TriggerC2R(), null);
                                return;
                            }
                            continue;
                        }

                        if (Interlocked.CompareExchange(ref _c2rPumpState, 0, 1) == 1) return;
                        Volatile.Write(ref _c2rPumpState, 1);
                        continue;
                    }

                    if (Volatile.Read(ref _lazyClientHelloPending) != 0)
                    {
                        bool lazyEof = false, lazyAborted = false;
                        int availCap = _c2rBuf.Length - _lazyHelloAccumLen;
                        int lazyRead = availCap > 0
                            ? _tunStream.TryReadNonBlocking(_c2rBuf, _lazyHelloAccumLen, availCap, _onTunRxReadyDelegate, out lazyEof, out lazyAborted)
                            : 0;
                        if (lazyRead > 0)
                        {
                            _lazyHelloAccumLen += lazyRead;
                            Interlocked.Exchange(ref LastActivityTicks, _owner.NowUtcTicks());

                            if (_lazyHelloAccumLen < 11 &&
                                _c2rBuf[0] == 0x16 &&
                                (_lazyHelloAccumLen < 2 || _c2rBuf[1] == 0x03) &&
                                (_lazyHelloAccumLen < 6 || _c2rBuf[5] == 0x01))
                            {
                                continue;
                            }

                            if (_lazyHelloAccumLen >= 11 && TlsDpiSplitter.LooksLikeClientHello(_c2rBuf, _lazyHelloAccumLen))
                            {
                                int expectedHelloLen = TlsDpiSplitter.ExpectedClientHelloLength(_c2rBuf, _lazyHelloAccumLen);
                                if (expectedHelloLen > _lazyHelloAccumLen && expectedHelloLen <= _c2rBuf.Length)
                                {
                                    continue;
                                }

                                Volatile.Write(ref _lazyClientHelloPending, 0);
                                int totalAccum = _lazyHelloAccumLen;
                                _lazyHelloAccumLen = 0;
                                int helloLen = (expectedHelloLen >= 5 && expectedHelloLen <= totalAccum) ? expectedHelloLen : totalAccum;
                                int trailingLen = totalAccum - helloLen;

                                int lazySendResult = TrySendLazyClientHello(_c2rBuf, helloLen, totalAccum);
                                if (lazySendResult == 2)
                                {
                                    // Ownership of _tunStream transferred cleanly to the full native YouTube/GGC race pipeline.
                                    FinishC2R(isError: true);
                                    return;
                                }
                                if (lazySendResult < 0)
                                {
                                    AbortBridge();
                                    FinishC2R(isError: true);
                                    return;
                                }
                                if (lazySendResult > 0)
                                {
                                    Interlocked.Add(ref _clientBytesSent, helloLen);
                                    long sentNow = _owner.NowUtcTicks();
                                    Interlocked.Exchange(ref LastActivityTicks, sentNow);
                                    lock (_r2cTimerLock) { _lastClientSendTicks = sentNow; }
                                    if (trailingLen > 0)
                                    {
                                        Interlocked.Add(ref _clientBytesSent, trailingLen);
                                        _c2rPendingOff = helloLen;
                                        _c2rPendingLen = trailingLen;
                                    }
                                    continue;
                                }
                                Interlocked.Add(ref _clientBytesSent, totalAccum);
                                _c2rPendingOff = 0;
                                _c2rPendingLen = totalAccum;
                                continue;
                            }

                            Volatile.Write(ref _lazyClientHelloPending, 0);
                            int plainLen = _lazyHelloAccumLen;
                            _lazyHelloAccumLen = 0;
                            if (!EnsureDeferredRemoteSockConnected())
                            {
                                AbortBridge();
                                FinishC2R(isError: true);
                                return;
                            }
                            Interlocked.Add(ref _clientBytesSent, plainLen);
                            _c2rPendingOff = 0;
                            _c2rPendingLen = plainLen;
                            continue;
                        }
                        if (lazyEof)
                        {
                            Volatile.Write(ref _lazyClientHelloPending, 0);
                            if (_lazyHelloAccumLen > 0)
                            {
                                int flushLen = _lazyHelloAccumLen;
                                _lazyHelloAccumLen = 0;
                                if (!EnsureDeferredRemoteSockConnected())
                                {
                                    AbortBridge();
                                    FinishC2R(isError: true);
                                    return;
                                }
                                Interlocked.Add(ref _clientBytesSent, flushLen);
                                _c2rPendingOff = 0;
                                _c2rPendingLen = flushLen;
                                continue;
                            }
                            FinishC2R(isError: false);
                            return;
                        }
                        if (lazyAborted)
                        {
                            Volatile.Write(ref _lazyClientHelloPending, 0);
                            _lazyHelloAccumLen = 0;
                            AbortBridge();
                            FinishC2R(isError: true);
                            return;
                        }

                        if (Interlocked.CompareExchange(ref _c2rPumpState, 0, 1) == 1) return;
                        Volatile.Write(ref _c2rPumpState, 1);
                        continue;
                    }

                    bool eof, aborted;
                    int read = _tunStream.TryReadNonBlocking(_c2rBuf, 0, _c2rBuf.Length, _onTunRxReadyDelegate, out eof, out aborted);
                    if (read > 0)
                    {
                        long prevClientSent = Interlocked.Add(ref _clientBytesSent, read) - read;
                        if (Volatile.Read(ref _isTlsBypassed) != 0 &&
                            Volatile.Read(ref _isYoutube) == 0 &&
                            prevClientSent < 16384 &&
                            !string.IsNullOrEmpty(_strategyKey) &&
                            IsMultiRecordDesyncStrategy(_strategy) &&
                            Volatile.Read(ref _certRejectReported) == 0 &&
                            TlsDpiSplitter.LooksLikeClientCertRejectTlsAlert(_c2rBuf, 0, read) &&
                            Interlocked.CompareExchange(ref _certRejectReported, 1, 0) == 0)
                        {
                            _owner.OnBridgeClientCertRejectAlert(_strategyKey, _strategy);
                        }
                        _c2rPendingOff = 0;
                        _c2rPendingLen = read;
                        Interlocked.Exchange(ref LastActivityTicks, _owner.NowUtcTicks());
                        continue;
                    }
                    if (eof)
                    {
                        FinishC2R(isError: false);
                        return;
                    }
                    if (aborted)
                    {
                        AbortBridge();
                        FinishC2R(isError: true);
                        return;
                    }

                    if (Interlocked.CompareExchange(ref _c2rPumpState, 0, 1) == 1) return;
                    Volatile.Write(ref _c2rPumpState, 1);
                }
            }

            private bool EnsureDeferredRemoteSockConnected()
            {
                if (Volatile.Read(ref _remoteSock) != null) return true;
                if (Volatile.Read(ref _aborted) != 0 || !IsOwnerRunning) return false;
                IPAddress dstIp;
                if (!IPAddress.TryParse(_dstIpStr, out dstIp)) return false;
                bool isLocalGgcIp = IsLocalIspGgcIpv4(_dstIpHostOrder);
                int synTimeoutMs = isLocalGgcIp ? LocalIspGgcSynTimeoutMs : (_dstPort == 443 ? ForeignHttpsSynTimeoutMs : 3500);
                int ignoredRtt;
                Socket dialed = _owner.DialPhysicalOutboundTcp(dstIp, _dstPort, synTimeoutMs, out ignoredRtt);
                if (dialed == null) return false;
                if (Volatile.Read(ref _aborted) != 0 || !IsOwnerRunning)
                {
                    AbortCloseRaceSocket(dialed);
                    return false;
                }
                if (Interlocked.CompareExchange(ref _remoteSock, dialed, null) != null)
                {
                    AbortCloseRaceSocket(dialed);
                    return true;
                }
                if (Volatile.Read(ref _aborted) != 0 || !IsOwnerRunning)
                {
                    AbortCloseRaceSocket(dialed);
                    return false;
                }
                ThreadPool.UnsafeQueueUserWorkItem(_ => TriggerR2C(), null);
                return true;
            }

            // Returns: 2 = handed off to full native YouTube/GGC race pipeline, 1 = bypassed & sent synchronously, 0 = send intact via async path, -1 = abort/error
            private int TrySendLazyClientHello(byte[] buf, int len, int totalAccum)
            {
                bool fullVpn = _owner._vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                if (fullVpn)
                {
                    return EnsureDeferredRemoteSockConnected() ? 0 : -1;
                }

                string sni = TlsDpiSplitter.ExtractSniHostname(buf, len);
                bool isSharedCdnIp = IspStrategyCore.IsSharedAnycastCdnIpv4(_dstIpHostOrder);
                if (!string.IsNullOrEmpty(sni) && !isSharedCdnIp)
                {
                    _owner.BackfillHostHintByIp(_dstIpHostOrder, sni);
                }
                string hostHint = !string.IsNullOrEmpty(sni) ? sni : _strategyKey;
                string strategyKey = !string.IsNullOrEmpty(hostHint) ? hostHint.ToLowerInvariant() : _dstIpStr;
                TunTcpHandlingMode mode = ClassifyTunTcpMode(hostHint, false);

                if (mode == TunTcpHandlingMode.DirectPassthrough || mode == TunTcpHandlingMode.RfcSafeAntiCheatSplit)
                {
                    return EnsureDeferredRemoteSockConnected() ? 0 : -1;
                }

                bool lazyIsYoutube = (mode == TunTcpHandlingMode.YoutubeShortsOobSplit);
                bool lazyIsGgcWatchdog = lazyIsYoutube && IsGoogleVideoHost(strategyKey);
                bool lazyIsLocalIspGgc = lazyIsGgcWatchdog && IsLocalIspOrNonGoogleGgc(_dstIpHostOrder, strategyKey);

                // P2-7 fix: NEVER send a blind unverified single-shot ClientHello for a preconnected YouTube/GGC socket!
                // Atomically transfer _tunStream to the full native fast-probe / parallel race pipeline
                // (or abort cleanly if remote already closed or engine is not running). Non-YouTube preconnects (github/discord/etc.)
                // keep the zero-RST lazy bypass intact below.
                if (ShouldUpgradeLazyYoutubeClientHello(hostHint, _dstIpHostOrder))
                {
                    _strategyKey = strategyKey;
                    Volatile.Write(ref _isYoutube, 1);
                    Volatile.Write(ref _isYoutubeOrGgcBridge, lazyIsGgcWatchdog ? 1 : 0);
                    Volatile.Write(ref _isLocalIspGgcBridge, lazyIsLocalIspGgc ? 1 : 0);

                    if (Volatile.Read(ref _r2cFinished) != 0 ||
                        Volatile.Read(ref _r2cRemoteEof) != 0 ||
                        Interlocked.Read(ref _remoteBytesForwarded) != 0)
                    {
                        return -1;
                    }

                    Action<TunTcpStream, uint, ushort, string, byte[]> testHook = _owner.LazyYoutubeUpgradeHandlerOverrideForTest;
                    if (testHook == null && !_owner._running)
                    {
                        return -1;
                    }

                    int copyLen = (totalAccum >= len && totalAccum <= buf.Length) ? totalAccum : len;
                    byte[] rawCopy = new byte[copyLen];
                    Buffer.BlockCopy(buf, 0, rawCopy, 0, copyLen);

                    if (Interlocked.CompareExchange(ref _aborted, 2, 0) != 0)
                    {
                        return -1;
                    }

                    MarkAwaitingGgcRemote(false);
                    DisarmR2cRetryTimer(false);
                    AbortCloseRaceSocket(Volatile.Read(ref _remoteSock));
                    if (Volatile.Read(ref _r2cFinished) == 0)
                    {
                        ThreadPool.UnsafeQueueUserWorkItem(_ => TriggerR2C(), null);
                    }
                    Interlocked.Increment(ref _owner._lazyYoutubeClientHelloUpgrades);

                    try
                    {
                        if (testHook != null)
                        {
                            testHook(_tunStream, _dstIpHostOrder, _dstPort, hostHint, rawCopy);
                        }
                        else
                        {
                            ThreadPool.UnsafeQueueUserWorkItem(
                                _ => _owner.HandleUpgradedLazyYoutubeClientHello(_tunStream, _dstIpHostOrder, _dstPort, rawCopy),
                                null);
                        }
                    }
                    catch
                    {
                        try { _tunStream.Abort(); } catch { }
                        try { _tunStream.Dispose(); } catch { }
                    }
                    return 2;
                }

                UserspaceDesyncStrategy chosenStrat;
                bool usePreOob = false;
                int attempt = 0;
                bool useOobHostileSend = false;
                bool useSingleRecordGameSend = false;

                UserspaceDesyncStrategy cachedStrat;
                bool cachedPreOob;
                int ignoredLastMs;
                bool hasCached = _owner.TryGetCachedTunStrategy(strategyKey, out cachedStrat, out cachedPreOob, out ignoredLastMs);
                bool isSingleRecordOnly = _owner.IsSingleRecordOnlyHost(strategyKey);

                if (mode == TunTcpHandlingMode.RfcSafeGameSplit)
                {
                    if (hasCached && cachedStrat != UserspaceDesyncStrategy.OobSniSplit &&
                        (!isSingleRecordOnly || !IsMultiRecordDesyncStrategy(cachedStrat)))
                    {
                        chosenStrat = cachedStrat;
                    }
                    else
                    {
                        chosenStrat = UserspaceDesyncStrategy.SldRecord3Tcp1BFlush;
                    }
                    useSingleRecordGameSend = (chosenStrat == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush);
                }
                else if (!string.IsNullOrEmpty(hostHint) && PacketDesyncCodec.IsOobHostileOrCloudFrontHost(hostHint))
                {
                    chosenStrat = (hasCached && cachedStrat != UserspaceDesyncStrategy.OobSniSplit)
                        ? cachedStrat
                        : UserspaceDesyncStrategy.Compact4Tcp16;
                    useOobHostileSend = true;
                }
                else if (IsDiscordTcpRaceHost(hostHint))
                {
                    if (hasCached)
                    {
                        chosenStrat = cachedStrat;
                        usePreOob = (chosenStrat == UserspaceDesyncStrategy.OobSniSplit && cachedPreOob);
                        attempt = (chosenStrat == UserspaceDesyncStrategy.OobSniSplit && !cachedPreOob) ? 1 : 0;
                    }
                    else
                    {
                        chosenStrat = UserspaceDesyncStrategy.Compact4Tcp16;
                        usePreOob = false;
                    }
                }
                else
                {
                    if (hasCached && (!isSingleRecordOnly || !IsMultiRecordDesyncStrategy(cachedStrat)))
                    {
                        chosenStrat = cachedStrat;
                        usePreOob = (chosenStrat == UserspaceDesyncStrategy.OobSniSplit && cachedPreOob);
                        attempt = (chosenStrat == UserspaceDesyncStrategy.OobSniSplit && !cachedPreOob) ? 1 : 0;
                        useSingleRecordGameSend = (chosenStrat == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush);
                    }
                    else if (isSingleRecordOnly)
                    {
                        chosenStrat = UserspaceDesyncStrategy.SldRecord3Tcp1BFlush;
                        useSingleRecordGameSend = true;
                    }
                    else if (!string.IsNullOrEmpty(hostHint) && PacketDesyncCodec.IsStrictTspuTargetHost(hostHint))
                    {
                        chosenStrat = ColdStartForeignDefaultStrategy;
                    }
                    else
                    {
                        // Cold unlisted non-strict preconnect: cert-safe single-record split preserves origin certs AND defeats DPI
                        chosenStrat = UserspaceDesyncStrategy.SldRecord3Tcp1BFlush;
                        useSingleRecordGameSend = true;
                    }
                }

                if (!EnsureDeferredRemoteSockConnected())
                {
                    return -1;
                }
                Socket lazySock = Volatile.Read(ref _remoteSock);
                if (lazySock == null) return -1;

                try
                {
                    try { lazySock.SendTimeout = 5000; } catch { }
                    if (useOobHostileSend)
                    {
                        SendOobHostileStrategyPacket(lazySock, buf, len, chosenStrat, strategyKey);
                    }
                    else if (useSingleRecordGameSend)
                    {
                        BypassProxyEngine.SendRfcSafeGameClientHelloSplit(lazySock, buf, len, preserveSingleTlsRecord: true);
                    }
                    else
                    {
                        BypassProxyEngine.SendUserspaceStrategyPacket(lazySock, buf, len, chosenStrat, strategyKey, attempt, usePreOob);
                    }
                }
                catch
                {
                    return -1;
                }
                finally
                {
                    try { lazySock.SendTimeout = 0; } catch { }
                }

                _strategyKey = strategyKey;
                _strategy = chosenStrat;
                Volatile.Write(ref _isYoutube, lazyIsYoutube ? 1 : 0);
                Volatile.Write(ref _isYoutubeOrGgcBridge, lazyIsGgcWatchdog ? 1 : 0);
                Volatile.Write(ref _isLocalIspGgcBridge, lazyIsLocalIspGgc ? 1 : 0);
                Volatile.Write(ref _isTlsBypassed, 1);
                Interlocked.Increment(ref _owner._lazyClientHelloBypasses);
                return 1;
            }

            private void DisposeR2cSaea()
            {
                if (Interlocked.Exchange(ref _r2cSaeaDisposed, 1) != 0) return;
                try { _r2cSaea.Completed -= OnR2cSocketCompleted; } catch { }
                try { _r2cSaea.Dispose(); } catch { }
            }

            private void DisposeC2rSaea()
            {
                if (Interlocked.Exchange(ref _c2rSaeaDisposed, 1) != 0) return;
                try { _c2rSaea.Completed -= OnC2rSocketCompleted; } catch { }
                try { _c2rSaea.Dispose(); } catch { }
            }

            private void FinishR2C(bool isError)
            {
                if (Interlocked.Exchange(ref _r2cFinished, 1) != 0) return;
                MarkAwaitingGgcRemote(false);
                DisarmR2cRetryTimer(true);
                if (!isError && Volatile.Read(ref _aborted) == 0)
                {
                    // Defensive final flush: drain any remaining buffered tail bytes before emitting FIN via CloseWriteHalf()!
                    byte[] curBuf = _r2cBuf;
                    int rem = Volatile.Read(ref _r2cPendingLen);
                    while (rem > 0 && curBuf != null)
                    {
                        bool closed;
                        int w = _tunStream.TryWriteNonBlocking(curBuf, _r2cPendingOff, rem, null, out closed);
                        if (closed || w <= 0) break;
                        _r2cPendingOff += w;
                        rem -= w;
                        Volatile.Write(ref _r2cPendingLen, rem);
                    }
                    try { _tunStream.CloseWriteHalf(); } catch { }
                }
                DisposeR2cSaea();
                byte[] b = Interlocked.Exchange(ref _r2cBuf, null);
                if (b != null) ReturnAsyncBridgeBuffer(b);
                if (Interlocked.Decrement(ref _remainingDirs) == 0)
                {
                    FinalDispose();
                }
            }

            private void FinishC2R(bool isError)
            {
                if (Interlocked.Exchange(ref _c2rFinished, 1) != 0) return;
                lock (_r2cTimerLock)
                {
                    _awaitingRemoteSinceTicks = 0;
                    _awaitingRequestBytes = 0;
                }
                MarkAwaitingGgcRemote(false);
                Socket rs = Volatile.Read(ref _remoteSock);
                if (!isError && rs != null)
                {
                    try { rs.Shutdown(SocketShutdown.Send); } catch { }
                }
                DisposeC2rSaea();
                byte[] b = Interlocked.Exchange(ref _c2rBuf, null);
                if (b != null) ReturnHelloBuffer(b);
                if (Interlocked.Decrement(ref _remainingDirs) == 0)
                {
                    FinalDispose();
                }
                else if (rs == null && Volatile.Read(ref _r2cFinished) == 0 && Volatile.Read(ref _aborted) == 0)
                {
                    // Deferred preconnect closed by client before any data/dial: finish R2C cleanly so the bridge doesn't linger!
                    FinishR2C(isError: isError);
                }
            }

            private void FinalDispose()
            {
                MarkAwaitingGgcRemote(false);
                DisarmR2cRetryTimer(true);
                DisposeR2cSaea();
                DisposeC2rSaea();
                TunAsyncTcpBridge ignored;
                _owner._activeBridges.TryRemove(_id, out ignored);
                if (Interlocked.Exchange(ref _countedOut, 1) == 0)
                {
                    Interlocked.Decrement(ref _owner._activeAsyncTcpBridges);
                }
                Socket rs = Volatile.Read(ref _remoteSock);
                int abortState = Volatile.Read(ref _aborted);
                if (abortState == 2)
                {
                    // Ownership of _tunStream was transferred to the upgraded YouTube/GGC race pipeline.
                    AbortCloseRaceSocket(rs);
                }
                else if (abortState != 0)
                {
                    AbortCloseRaceSocket(rs);
                    try { _tunStream.Abort(); } catch { }
                }
                else
                {
                    if (rs != null) { try { rs.Close(); } catch { } }
                    try { _tunStream.Dispose(); } catch { }
                }
            }
        }

        internal void StartAsyncTcpBridgeForTest(TunTcpStream tunStream, Socket remoteSock)
        {
            if (tunStream == null || remoteSock == null) return;
            int bridgeId = Interlocked.Increment(ref _nextBridgeId);
            var bridge = new TunAsyncTcpBridge(
                this, bridgeId, tunStream, remoteSock,
                null, "127.0.0.1", 0u, 443, UserspaceDesyncStrategy.Compact4Record,
                false, false, 0, true);
            bridge.Start();
        }

        internal void StartForeignBypassAsyncTcpBridgeForTest(
            TunTcpStream tunStream, Socket remoteSock, string strategyKey, UserspaceDesyncStrategy strategy, long initialRemoteBytes = 2048)
        {
            if (tunStream == null || remoteSock == null) return;
            int bridgeId = Interlocked.Increment(ref _nextBridgeId);
            var bridge = new TunAsyncTcpBridge(
                this, bridgeId, tunStream, remoteSock,
                strategyKey, "127.0.0.1", 0u, 443, strategy,
                true, false, initialRemoteBytes, true);
            bridge.Start();
        }

        internal void StartYoutubeGgcAsyncTcpBridgeForTest(
            TunTcpStream tunStream, Socket remoteSock, uint dstIpHostOrder, string strategyKey,
            long initialRemoteBytes = 2048, int initialPostTlsResponses = 0)
        {
            if (tunStream == null || remoteSock == null) return;
            int bridgeId = Interlocked.Increment(ref _nextBridgeId);
            var bridge = new TunAsyncTcpBridge(
                this, bridgeId, tunStream, remoteSock,
                strategyKey, PacketDesyncCodec.FormatIPv4(dstIpHostOrder), dstIpHostOrder, 443,
                UserspaceDesyncStrategy.OobSniSplit,
                true, true, initialRemoteBytes, true, false, initialPostTlsResponses);
            bridge.Start();
        }

        internal void StartLazyPreconnectAsyncTcpBridgeForTest(
            TunTcpStream tunStream, Socket remoteSock, string hostHint = null, uint dstIpHostOrder = 0u)
        {
            if (tunStream == null || remoteSock == null) return;
            int bridgeId = Interlocked.Increment(ref _nextBridgeId);
            var bridge = new TunAsyncTcpBridge(
                this, bridgeId, tunStream, remoteSock,
                hostHint, dstIpHostOrder != 0u ? PacketDesyncCodec.FormatIPv4(dstIpHostOrder) : "127.0.0.1",
                dstIpHostOrder, 443, ColdStartForeignDefaultStrategy,
                false, false, 0, true, true, 0);
            bridge.Start();
        }

        internal void SweepActiveBridgesForTest()
        {
            long now = NowUtcTicks();
            long halfClosedCutoff = now - TimeSpan.FromSeconds(ActiveBridgeHalfClosedTimeoutSeconds).Ticks;
            long idleBridgeCutoff = now - TimeSpan.FromMinutes(ActiveBridgeIdleTimeoutMinutes).Ticks;
            long longLivedIdleCutoff = now - TimeSpan.FromMinutes(ActiveBridgeLongLivedIdleTimeoutMinutes).Ticks;
            foreach (var kv in _activeBridges)
            {
                TunAsyncTcpBridge br = kv.Value;
                if (br.CheckAndAbortIfPostTlsStalled(now))
                    continue;
                long lastAct = Interlocked.Read(ref br.LastActivityTicks);
                long effectiveIdleCutoff = br.IsLongLivedBridge ? longLivedIdleCutoff : idleBridgeCutoff;
                if ((br.IsHalfClosed && lastAct < halfClosedCutoff) || lastAct < effectiveIdleCutoff)
                {
                    try { br.AbortBridge(); } catch { }
                }
                else
                {
                    try { br.NudgePendingR2CIfNeeded(); } catch { }
                }
            }
        }

        private static bool IsReadTimeoutException(Exception ex)
        {
            for (Exception cur = ex; cur != null; cur = cur.InnerException)
            {
                SocketException se = cur as SocketException;
                if (se != null && se.SocketErrorCode == SocketError.TimedOut)
                    return true;
            }
            return false;
        }

        internal static int ReadInitialClientHelloFromTun(TunTcpStream tunStream, byte[] firstBuf, int initialTimeoutMs, out bool timedOut)
        {
            timedOut = false;
            try { tunStream.ReadTimeout = initialTimeoutMs > 0 ? initialTimeoutMs : 2000; } catch { }
            int firstLen = 0;
            try
            {
                firstLen = tunStream.Read(firstBuf, 0, firstBuf.Length);
            }
            catch (Exception ex)
            {
                if (IsReadTimeoutException(ex))
                {
                    timedOut = true;
                }
                firstLen = 0;
            }

            if (firstLen > 0 && firstLen < 11 && firstBuf[0] == 0x16)
            {
                try
                {
                    long hdrDeadline = Stopwatch.GetTimestamp() + ((800L * Stopwatch.Frequency) / 1000L);
                    while (firstLen < 11 &&
                           (firstLen < 2 || firstBuf[1] == 0x03) &&
                           (firstLen < 6 || firstBuf[5] == 0x01))
                    {
                        long remTicks = hdrDeadline - Stopwatch.GetTimestamp();
                        int remMs = (int)((remTicks * 1000L) / Stopwatch.Frequency);
                        if (remMs <= 0) break;
                        tunStream.ReadTimeout = remMs;
                        int more = tunStream.Read(firstBuf, firstLen, 11 - firstLen);
                        if (more <= 0) break;
                        firstLen += more;
                    }
                }
                catch { }
            }
            if (firstLen >= 11 && TlsDpiSplitter.LooksLikeClientHello(firstBuf, firstLen))
            {
                int expectedHelloLen = TlsDpiSplitter.ExpectedClientHelloLength(firstBuf, firstLen);
                if (expectedHelloLen > firstLen && expectedHelloLen <= firstBuf.Length)
                {
                    try
                    {
                        long helloDeadline = Stopwatch.GetTimestamp() + ((1200L * Stopwatch.Frequency) / 1000L);
                        while (firstLen < expectedHelloLen)
                        {
                            long remTicks = helloDeadline - Stopwatch.GetTimestamp();
                            int remMs = (int)((remTicks * 1000L) / Stopwatch.Frequency);
                            if (remMs <= 0) break;
                            tunStream.ReadTimeout = remMs;
                            int more = tunStream.Read(firstBuf, firstLen, expectedHelloLen - firstLen);
                            if (more <= 0) break;
                            firstLen += more;
                        }
                    }
                    catch { }
                }
            }
            try { tunStream.ReadTimeout = Timeout.Infinite; } catch { }
            return firstLen;
        }

        private static int ReadInitialClientHelloFromTun(TunTcpStream tunStream, byte[] firstBuf, out bool timedOut)
        {
            return ReadInitialClientHelloFromTun(tunStream, firstBuf, 2000, out timedOut);
        }

        private static int ReadInitialClientHelloFromTun(TunTcpStream tunStream, byte[] firstBuf)
        {
            bool ignoredTimedOut;
            return ReadInitialClientHelloFromTun(tunStream, firstBuf, 2000, out ignoredTimedOut);
        }

        internal static bool IsGlobalGoogleGgcVideoTarget(uint dstIpHostOrder, string strategyKey)
        {
            if (dstIpHostOrder == 0u || IsLocalIspGgcIpv4(dstIpHostOrder)) return false;
            if (!IsGoogleGlobalGgcIpv4(dstIpHostOrder)) return false;
            return IsKnownGgcSubnetIpv4(dstIpHostOrder) ||
                (!string.IsNullOrEmpty(strategyKey) && IsGoogleVideoHost(strategyKey));
        }

        internal static void BuildGgcParallelRacePlan(
            uint dstIpHostOrder,
            string strategyKey,
            out UserspaceDesyncStrategy[] legStrategies,
            out int[] legAttempts,
            out bool[] legForcePreOob,
            out int[] legDelayMs,
            bool isDiscordRace = false)
        {
            if (isDiscordRace || IsDiscordTcpRaceHost(strategyKey))
            {
                // v2.3.3: Discord/Cloudflare edge can glitch/stall WS on OOB URG bytes —
                // lead Leg 0 with 0-OOB Compact4Tcp16 and keep OobSniSplit(pre=true) as secondary leg!
                legStrategies = new UserspaceDesyncStrategy[]
                {
                    UserspaceDesyncStrategy.Compact4Tcp16,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Micro4FullFlush,
                    UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
                    UserspaceDesyncStrategy.Compact4Record,
                    UserspaceDesyncStrategy.OobSniSplit
                };
                legAttempts = new int[] { 0, 0, 0, 0, 0, 1 };
                legForcePreOob = new bool[] { false, true, false, false, false, false };
                legDelayMs = new int[] { 0, 0, 0, 0, 0, 0 };
                return;
            }

            bool isGoogleApisHost = !string.IsNullOrEmpty(strategyKey) &&
                strategyKey.EndsWith(".googleapis.com", StringComparison.OrdinalIgnoreCase);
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
                    UserspaceDesyncStrategy.SldRecord3Tcp1BFlush
                };
                legAttempts = new int[] { 0, 0, 0, 0, 1, 0 };
                legForcePreOob = new bool[] { true, true, false, false, false, false };
                legDelayMs = new int[] { 0, 0, 0, 0, 0, 0 };
                return;
            }

            if (IsGlobalGoogleGgcVideoTarget(dstIpHostOrder, strategyKey) ||
                (!IsLocalIspGgcIpv4(dstIpHostOrder) && !string.IsNullOrEmpty(strategyKey) && IsGoogleVideoHost(strategyKey)))
            {
                // v2.4.0 Lean 6-Leg Adaptive Race (eliminates 22-leg ThreadPool starvation below MinThreads=64):
                // Wave 1 (t=0ms):   3x OobSniSplit(pre=true) + 1x Compact4Tcp16 (4 legs; 0-OOB fallback runs immediately!)
                // Wave 2 (t=180ms): 1x OobSniSplit(pre=true) + 1x Micro4FullFlush (2 legs; Timer ONLY if Wave 1 hasn't won).
                legStrategies = new UserspaceDesyncStrategy[]
                {
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Compact4Tcp16,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Micro4FullFlush
                };
                legAttempts = new int[] { 0, 0, 0, 0, 0, 0 };
                legForcePreOob = new bool[] { true, true, false, true, true, false };
                legDelayMs = new int[] { 0, 0, 0, 0, 180, 180 };
                return;
            }

            if (IsLocalIspGgcIpv4(dstIpHostOrder))
            {
                // Ultra-local ISP GGC (95.181.16.0/24, 5ms RTT, 100% OobPre): keep 6 legs led by 2x OobPre for instant drop resilience.
                legStrategies = new UserspaceDesyncStrategy[]
                {
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Compact4Tcp16,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Micro4FullFlush,
                    UserspaceDesyncStrategy.SldRecord3Tcp1BFlush
                };
                legAttempts = new int[] { 0, 0, 0, 1, 0, 0 };
                legForcePreOob = new bool[] { true, true, false, false, false, false };
                legDelayMs = new int[] { 0, 0, 0, 0, 0, 0 };
                return;
            }

            legStrategies = GgcParallelRaceLegStrategies;
            legAttempts = new int[] { 0, 0, 1, 0, 0, 0 };
            legForcePreOob = new bool[] { true, false, false, false, false, false };
            legDelayMs = new int[] { 0, 0, 0, 0, 0, 0 };
        }

        private Socket TryRaceWintunGgcTlsHandshake(
            Socket primarySock,
            IPAddress dstIp,
            uint dstIpHostOrder,
            ushort dstPort,
            string strategyKey,
            byte[] firstBuf,
            int firstLen,
            int timeoutMs,
            bool isPriorityGgc,
            bool isDiscordRace,
            out UserspaceDesyncStrategy winningStrategy,
            out bool winningPreferPreHeaderOob,
            out byte[] initialReplyBuf,
            out int initialReplyLen,
            out int winningElapsedMs,
            out int winningSynRttMs,
            TunTcpStream cancelStream = null)
        {
            winningStrategy = isDiscordRace ? UserspaceDesyncStrategy.Compact4Tcp16 : UserspaceDesyncStrategy.OobSniSplit;
            winningPreferPreHeaderOob = !isDiscordRace;
            initialReplyBuf = null;
            initialReplyLen = 0;
            winningElapsedMs = 0;
            winningSynRttMs = 0;

            if (firstBuf == null || firstLen <= 0 || dstIp == null)
            {
                if (primarySock != null) AbortCloseRaceSocket(primarySock);
                return null;
            }

            byte[] helloCopy = new byte[firstLen];
            Buffer.BlockCopy(firstBuf, 0, helloCopy, 0, firstLen);

            UserspaceDesyncStrategy[] legStrategies;
            int[] legAttempts;
            bool[] legForcePreOob;
            int[] legDelayMs;
            BuildGgcParallelRacePlan(dstIpHostOrder, strategyKey, out legStrategies, out legAttempts, out legForcePreOob, out legDelayMs, isDiscordRace);

            int legCount = legStrategies.Length;
            object raceLock = new object();
            Socket[] legSockets = new Socket[legCount];
            bool raceEnded = false;
            int winnerIdx = -1;
            int winnerSynRtt = 0;
            byte[] winnerBuf = null;
            int winnerLen = 0;
            int remainingLegs = 1; // spawn-phase sentinel
            int eventRefs = 1;     // caller ownership ref
            int budgetMs = Math.Max(600, timeoutMs);
            var raceSw = Stopwatch.StartNew();
            var doneEvent = new ManualResetEventSlim(false);
            long deadlineTicks = DateTime.UtcNow.AddMilliseconds(budgetMs).Ticks;

            Action<int, bool, int> executeGgcLeg = delegate(int legIdx, bool isBackground, int residualDelayMs)
            {
                if (isBackground) SyncWorkerThreadAntiThrottle();
                Socket sock = null;
                byte[] recvBuf = null;
                bool wonThisLeg = false;
                int legSynRtt = 0;
                try
                {
                    if (isBackground && residualDelayMs > 0)
                    {
                        try { doneEvent.Wait(residualDelayMs); } catch { }
                        lock (raceLock) { if (raceEnded || !_running || (cancelStream != null && cancelStream.IsClosedOrAborted)) return; }
                    }
                    if (legIdx == 0 && primarySock != null)
                    {
                        sock = primarySock;
                        lock (raceLock)
                        {
                            if (raceEnded || !_running || (cancelStream != null && cancelStream.IsClosedOrAborted))
                            {
                                AbortCloseRaceSocket(sock);
                                sock = null;
                                return;
                            }
                            legSockets[legIdx] = sock;
                        }
                    }
                    else
                    {
                        int remConnMs = (int)((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                        if (remConnMs > 180 && _running && (cancelStream == null || !cancelStream.IsClosedOrAborted))
                        {
                            sock = DialPhysicalOutboundTcp(
                                dstIp, dstPort, Math.Min(remConnMs, 900), out legSynRtt,
                                delegate(Socket s)
                                {
                                    bool abortNow = false;
                                    lock (raceLock)
                                    {
                                        if (raceEnded || !_running || (cancelStream != null && cancelStream.IsClosedOrAborted)) abortNow = true;
                                        else legSockets[legIdx] = s;
                                    }
                                    if (abortNow) AbortCloseRaceSocket(s);
                                },
                                delegate() { lock (raceLock) { return raceEnded || !_running || (cancelStream != null && cancelStream.IsClosedOrAborted); } },
                                socketBufferSize: RaceLegSocketBufferSize);
                        }
                    }

                    if (sock == null) return;

                    lock (raceLock)
                    {
                        if (raceEnded || !_running || (cancelStream != null && cancelStream.IsClosedOrAborted))
                        {
                            if (ReferenceEquals(legSockets[legIdx], sock)) legSockets[legIdx] = null;
                            AbortCloseRaceSocket(sock);
                            sock = null;
                            return;
                        }
                        legSockets[legIdx] = sock;
                    }

                    BypassProxyEngine.SendUserspaceStrategyPacket(
                        sock, helloCopy, helloCopy.Length, legStrategies[legIdx], strategyKey, legAttempts[legIdx], legForcePreOob[legIdx]);

                    recvBuf = RentHelloBuffer();
                    int totalRead = 0;
                    while (totalRead < 5)
                    {
                        int remMs = (int)((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                        if (remMs <= 25) break;
                        bool shouldAbort;
                        lock (raceLock) { shouldAbort = raceEnded || !_running; }
                        if (shouldAbort) break;

                        sock.ReceiveTimeout = remMs;
                        int n = sock.Receive(recvBuf, totalRead, recvBuf.Length - totalRead, SocketFlags.None);
                        if (n <= 0) break;
                        totalRead += n;
                    }

                    bool validServerHello = totalRead >= 5 &&
                        recvBuf[0] == 0x16 && recvBuf[1] == 0x03 &&
                        !TlsDpiSplitter.LooksLikeFatalTlsAlert(recvBuf, totalRead) &&
                        !TlsDpiSplitter.LooksLikeIspBlockRedirect(recvBuf, totalRead);

                    if (validServerHello)
                    {
                        Socket[] losersToClose = null;
                        lock (raceLock)
                        {
                            if (!raceEnded && winnerIdx < 0)
                            {
                                winnerIdx = legIdx;
                                winnerSynRtt = legSynRtt;
                                winnerBuf = recvBuf;
                                winnerLen = totalRead;
                                wonThisLeg = true;
                                raceEnded = true;
                                losersToClose = new Socket[legCount];
                                for (int j = 0; j < legCount; j++)
                                {
                                    if (j != legIdx && legSockets[j] != null)
                                    {
                                        losersToClose[j] = legSockets[j];
                                        legSockets[j] = null;
                                    }
                                }
                            }
                        }
                        if (wonThisLeg)
                        {
                            recvBuf = null;
                            try { doneEvent.Set(); } catch { }
                            if (losersToClose != null)
                            {
                                for (int j = 0; j < legCount; j++)
                                {
                                    if (losersToClose[j] != null)
                                    {
                                        AbortCloseRaceSocket(losersToClose[j]);
                                    }
                                }
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    if (recvBuf != null)
                    {
                        ReturnHelloBuffer(recvBuf);
                    }
                    if (!wonThisLeg)
                    {
                        Socket toClose = null;
                        lock (raceLock)
                        {
                            if (winnerIdx != legIdx)
                            {
                                toClose = legSockets[legIdx] ?? sock;
                                legSockets[legIdx] = null;
                            }
                        }
                        if (toClose != null) AbortCloseRaceSocket(toClose);
                        if (sock != null && !ReferenceEquals(sock, toClose)) AbortCloseRaceSocket(sock);
                    }
                }
            };

            bool runLeg0Inline = false;
            int spawnedLegs = 0;
            List<int> wave2LegIndices = null;
            int wave2DelayMs = 0;

            for (int i = 0; i < legCount; i++)
            {
                int legIdx = i;
                int legDel = (legDelayMs != null && i < legDelayMs.Length) ? legDelayMs[i] : 0;
                if (legDel > 0)
                {
                    if (wave2LegIndices == null) wave2LegIndices = new List<int>(legCount - i);
                    wave2LegIndices.Add(legIdx);
                    wave2DelayMs = (wave2DelayMs == 0) ? legDel : Math.Min(wave2DelayMs, legDel);
                    continue;
                }
                if (!TryAcquireTlsRaceLegSlot(isPriorityGgc))
                {
                    if (legIdx == 0)
                    {
                        runLeg0Inline = true;
                        break;
                    }
                    continue;
                }
                Interlocked.Increment(ref remainingLegs);
                Interlocked.Increment(ref eventRefs);
                spawnedLegs++;
                try
                {
                    ThreadPool.QueueUserWorkItem(delegate(object state)
                    {
                        try
                        {
                            executeGgcLeg(legIdx, true, 0);
                        }
                        finally
                        {
                            ReleaseTlsRaceLegSlot();
                            if (Interlocked.Decrement(ref remainingLegs) == 0)
                            {
                                try { doneEvent.Set(); } catch { }
                            }
                            if (Interlocked.Decrement(ref eventRefs) == 0)
                            {
                                try { doneEvent.Dispose(); } catch { }
                            }
                        }
                    });
                }
                catch
                {
                    ReleaseTlsRaceLegSlot();
                    Interlocked.Decrement(ref remainingLegs);
                    Interlocked.Decrement(ref eventRefs);
                    spawnedLegs--;
                    if (legIdx == 0)
                    {
                        runLeg0Inline = true;
                        break;
                    }
                }
            }

            // Schedule ONE Timer per distinct delayed wave (160ms, 360ms...) instead of parking blocked ThreadPool workers!
            List<Timer> waveTimers = null;
            int[] waveStates = null;
            if (!runLeg0Inline && wave2LegIndices != null && wave2LegIndices.Count > 0)
            {
                var waveGroups = new SortedDictionary<int, List<int>>();
                for (int wi = 0; wi < wave2LegIndices.Count; wi++)
                {
                    int idx = wave2LegIndices[wi];
                    int d = (legDelayMs != null && idx < legDelayMs.Length) ? legDelayMs[idx] : 0;
                    if (d <= 0) continue;
                    List<int> bucket;
                    if (!waveGroups.TryGetValue(d, out bucket))
                    {
                        bucket = new List<int>(8);
                        waveGroups[d] = bucket;
                    }
                    bucket.Add(idx);
                }
                if (waveGroups.Count > 0)
                {
                    waveTimers = new List<Timer>(waveGroups.Count);
                    waveStates = new int[waveGroups.Count]; // 0=pending, 1=fired, 2=cancelled
                    int gIdx = 0;
                    foreach (var wg in waveGroups)
                    {
                        bool shouldScheduleWave;
                        lock (raceLock) { shouldScheduleWave = !raceEnded && _running && (cancelStream == null || !cancelStream.IsClosedOrAborted); }
                        if (!shouldScheduleWave) break;
                        int myGroupIdx = gIdx++;
                        int myDelayMs = wg.Key;
                        List<int> myLegs = wg.Value;
                        Interlocked.Increment(ref remainingLegs);
                        Interlocked.Increment(ref eventRefs);
                        try
                        {
                            Timer t = new Timer(delegate(object timerState)
                            {
                                if (Interlocked.CompareExchange(ref waveStates[myGroupIdx], 1, 0) != 0)
                                    return;
                                try
                                {
                                    bool shouldSpawnWave;
                                    lock (raceLock) { shouldSpawnWave = !raceEnded && _running && (cancelStream == null || !cancelStream.IsClosedOrAborted); }
                                    if (shouldSpawnWave)
                                    {
                                        for (int li = 0; li < myLegs.Count; li++)
                                        {
                                            int wLegIdx = myLegs[li];
                                            bool stillOpen;
                                            lock (raceLock) { stillOpen = !raceEnded && _running && (cancelStream == null || !cancelStream.IsClosedOrAborted); }
                                            if (!stillOpen) break;
                                            if (!TryAcquireTlsRaceLegSlot(isPriorityGgc))
                                                continue;
                                            Interlocked.Increment(ref remainingLegs);
                                            Interlocked.Increment(ref eventRefs);
                                            try
                                            {
                                                ThreadPool.QueueUserWorkItem(delegate(object s2)
                                                {
                                                    try
                                                    {
                                                        executeGgcLeg(wLegIdx, true, 0);
                                                    }
                                                    finally
                                                    {
                                                        ReleaseTlsRaceLegSlot();
                                                        if (Interlocked.Decrement(ref remainingLegs) == 0)
                                                        {
                                                            try { doneEvent.Set(); } catch { }
                                                        }
                                                        if (Interlocked.Decrement(ref eventRefs) == 0)
                                                        {
                                                            try { doneEvent.Dispose(); } catch { }
                                                        }
                                                    }
                                                });
                                            }
                                            catch
                                            {
                                                ReleaseTlsRaceLegSlot();
                                                Interlocked.Decrement(ref remainingLegs);
                                                Interlocked.Decrement(ref eventRefs);
                                            }
                                        }
                                    }
                                }
                                catch { }
                                finally
                                {
                                    if (Interlocked.Decrement(ref remainingLegs) == 0)
                                    {
                                        try { doneEvent.Set(); } catch { }
                                    }
                                    if (Interlocked.Decrement(ref eventRefs) == 0)
                                    {
                                        try { doneEvent.Dispose(); } catch { }
                                    }
                                }
                            }, null, myDelayMs, Timeout.Infinite);
                            waveTimers.Add(t);
                        }
                        catch
                        {
                            if (Interlocked.CompareExchange(ref waveStates[myGroupIdx], 2, 0) == 0)
                            {
                                Interlocked.Decrement(ref remainingLegs);
                                Interlocked.Decrement(ref eventRefs);
                            }
                        }
                    }
                }
            }

            if (runLeg0Inline)
            {
                Interlocked.Increment(ref _tlsRaceInlineFallbacks);
                executeGgcLeg(0, false, 0);
                bool tryInlineLeg1 = false;
                lock (raceLock) { tryInlineLeg1 = !raceEnded && winnerIdx < 0 && _running && legCount > 1; }
                if (tryInlineLeg1 && ((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond) > 250)
                {
                    executeGgcLeg(1, false, 0);
                }
                Interlocked.Decrement(ref remainingLegs);
            }
            else
            {
                if (Interlocked.Decrement(ref remainingLegs) == 0)
                {
                    try { doneEvent.Set(); } catch { }
                }

                if (spawnedLegs > 0 || (waveTimers != null && waveTimers.Count > 0))
                {
                    if (cancelStream == null)
                    {
                        try { doneEvent.Wait(budgetMs); } catch { }
                    }
                    else
                    {
                        long waitDeadline = DateTime.UtcNow.AddMilliseconds(budgetMs).Ticks;
                        while (true)
                        {
                            int remWaitMs = (int)((waitDeadline - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                            if (remWaitMs <= 0 || cancelStream.IsClosedOrAborted) break;
                            try
                            {
                                if (doneEvent.Wait(Math.Min(50, remWaitMs))) break;
                            }
                            catch { break; }
                        }
                    }
                }
            }

            raceSw.Stop();
            Socket winnerSocket = null;
            Socket[] leftoverClosers = null;
            lock (raceLock)
            {
                raceEnded = true;
                if (winnerIdx >= 0)
                {
                    winnerSocket = legSockets[winnerIdx];
                    legSockets[winnerIdx] = null;
                    winningStrategy = legStrategies[winnerIdx];
                    winningPreferPreHeaderOob = legForcePreOob[winnerIdx];
                    initialReplyBuf = winnerBuf;
                    initialReplyLen = winnerLen;
                    winningElapsedMs = (int)Math.Min(int.MaxValue, raceSw.ElapsedMilliseconds);
                    winningSynRttMs = winnerSynRtt;
                    winnerBuf = null;
                }
                for (int i = 0; i < legCount; i++)
                {
                    if (legSockets[i] != null)
                    {
                        if (leftoverClosers == null) leftoverClosers = new Socket[legCount];
                        leftoverClosers[i] = legSockets[i];
                        legSockets[i] = null;
                    }
                }
            }
            if (waveTimers != null)
            {
                for (int wi = 0; wi < waveTimers.Count; wi++)
                {
                    Timer wt = waveTimers[wi];
                    try { wt.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                    try { wt.Dispose(); } catch { }
                    if (Interlocked.CompareExchange(ref waveStates[wi], 2, 0) == 0)
                    {
                        if (Interlocked.Decrement(ref remainingLegs) == 0)
                        {
                            try { doneEvent.Set(); } catch { }
                        }
                        if (Interlocked.Decrement(ref eventRefs) == 0)
                        {
                            try { doneEvent.Dispose(); } catch { }
                        }
                    }
                }
            }
            try { doneEvent.Set(); } catch { }
            if (leftoverClosers != null)
            {
                for (int i = 0; i < legCount; i++)
                {
                    if (leftoverClosers[i] != null) AbortCloseRaceSocket(leftoverClosers[i]);
                }
            }

            if (Interlocked.Decrement(ref eventRefs) == 0)
            {
                try { doneEvent.Dispose(); } catch { }
            }

            if (winnerSocket != null)
            {
                try { winnerSocket.ReceiveTimeout = 0; } catch { }
                BypassProxyEngine.UpsizeSocketBuffersForBulk(winnerSocket);
            }

            return winnerSocket;
        }

        internal static void SendOobHostileStrategyPacket(
            Socket sock, byte[] buf, int len, UserspaceDesyncStrategy strategy, string strategyKey)
        {
            if (strategy == UserspaceDesyncStrategy.OobSniSplit)
            {
                strategy = UserspaceDesyncStrategy.Compact4Tcp16;
            }
            if (strategy == UserspaceDesyncStrategy.Compact4Tcp16)
            {
                TlsDpiSplitter.SendCompact4Tcp16(sock, buf, len);
            }
            else if (strategy == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush)
            {
                BypassProxyEngine.SendRfcSafeGameClientHelloSplit(sock, buf, len, preserveSingleTlsRecord: true);
            }
            else
            {
                BypassProxyEngine.SendUserspaceStrategyPacket(sock, buf, len, strategy, strategyKey, 0, false);
            }
        }

        /// <summary>
        /// Parallel zero-OOB, zero-fake TLS race for SoundCloud &amp; CloudFront origins:
        /// Leg 0 (reuses primarySock): Compact4Tcp16 (4 compact &lt;=512B records in 16B TCP chunks — live-proven 4/4 SoundCloud win!)
        /// Leg 1: SldRecord3Tcp1BFlush (intact single-record TCP split)
        /// Leg 2: Micro4FullFlush (0-OOB micro-records)
        /// Leg 3: PlainIntact (unmodified ClientHello fallback, never cached as a DPI bypass strategy)
        /// Strictly 0 OOB, 0 fake packets, bounded ~1200ms budget.
        /// </summary>
        private Socket TryRaceWintunOobHostileTlsHandshake(
            Socket primarySock,
            IPAddress dstIp,
            ushort dstPort,
            string strategyKey,
            byte[] firstBuf,
            int firstLen,
            int timeoutMs,
            out UserspaceDesyncStrategy winningStrategy,
            out bool winningWasPlain,
            out byte[] initialReplyBuf,
            out int initialReplyLen,
            out int winningElapsedMs)
        {
            winningStrategy = UserspaceDesyncStrategy.Compact4Tcp16;
            winningWasPlain = false;
            initialReplyBuf = null;
            initialReplyLen = 0;
            winningElapsedMs = 0;

            if (firstBuf == null || firstLen <= 0 || dstIp == null)
            {
                if (primarySock != null) AbortCloseRaceSocket(primarySock);
                return null;
            }

            byte[] helloCopy = new byte[firstLen];
            Buffer.BlockCopy(firstBuf, 0, helloCopy, 0, firstLen);

            UserspaceDesyncStrategy[] legStrategies = new UserspaceDesyncStrategy[]
            {
                OobHostileParallelRaceLegs[0], // Compact4Tcp16
                OobHostileParallelRaceLegs[1], // SldRecord3Tcp1BFlush (single-rec tcp_split)
                OobHostileParallelRaceLegs[2], // Micro4FullFlush
                UserspaceDesyncStrategy.Compact4Tcp16 // PlainIntact sentinel (legIsPlain[3] == true)
            };
            bool[] legIsPlain = new bool[] { false, false, false, true };

            int legCount = legStrategies.Length;
            object raceLock = new object();
            Socket[] legSockets = new Socket[legCount];
            bool raceEnded = false;
            int winnerIdx = -1;
            byte[] winnerBuf = null;
            int winnerLen = 0;
            int remainingLegs = 1; // spawn-phase sentinel
            int eventRefs = 1;     // caller ownership ref
            int budgetMs = Math.Max(600, timeoutMs);
            var raceSw = Stopwatch.StartNew();
            var doneEvent = new ManualResetEventSlim(false);
            long deadlineTicks = DateTime.UtcNow.AddMilliseconds(budgetMs).Ticks;

            Action<int, bool> executeOobHostileLeg = delegate(int legIdx, bool isBackground)
            {
                if (isBackground) SyncWorkerThreadAntiThrottle();
                Socket sock = null;
                byte[] recvBuf = null;
                bool wonThisLeg = false;
                try
                {
                    if (isBackground && legIdx >= 2)
                    {
                        try { doneEvent.Wait(80); } catch { }
                        lock (raceLock) { if (raceEnded || !_running) return; }
                    }

                    if (legIdx == 0 && primarySock != null)
                    {
                        sock = primarySock;
                        lock (raceLock)
                        {
                            if (raceEnded || !_running)
                            {
                                AbortCloseRaceSocket(sock);
                                sock = null;
                                return;
                            }
                            legSockets[legIdx] = sock;
                        }
                    }
                    else
                    {
                        int remConnMs = (int)((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                        if (remConnMs > 180 && _running)
                        {
                            int ignoredLegRtt;
                            sock = DialPhysicalOutboundTcp(
                                dstIp, dstPort, Math.Min(remConnMs, 650), out ignoredLegRtt,
                                delegate(Socket s)
                                {
                                    bool abortNow = false;
                                    lock (raceLock)
                                    {
                                        if (raceEnded || !_running) abortNow = true;
                                        else legSockets[legIdx] = s;
                                    }
                                    if (abortNow) AbortCloseRaceSocket(s);
                                },
                                delegate() { lock (raceLock) { return raceEnded || !_running; } },
                                socketBufferSize: RaceLegSocketBufferSize);
                        }
                    }

                    if (sock == null) return;

                    lock (raceLock)
                    {
                        if (raceEnded || !_running)
                        {
                            if (ReferenceEquals(legSockets[legIdx], sock)) legSockets[legIdx] = null;
                            AbortCloseRaceSocket(sock);
                            sock = null;
                            return;
                        }
                        legSockets[legIdx] = sock;
                    }

                    if (legIsPlain[legIdx])
                    {
                        TlsDpiSplitter.SendAllSocket(sock, helloCopy, 0, helloCopy.Length);
                    }
                    else
                    {
                        SendOobHostileStrategyPacket(sock, helloCopy, helloCopy.Length, legStrategies[legIdx], strategyKey);
                    }

                    recvBuf = RentHelloBuffer();
                    int totalRead = 0;
                    while (totalRead < 5)
                    {
                        int remMs = (int)((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                        if (remMs <= 25) break;
                        bool shouldAbort;
                        lock (raceLock) { shouldAbort = raceEnded || !_running; }
                        if (shouldAbort) break;

                        sock.ReceiveTimeout = remMs;
                        int n = sock.Receive(recvBuf, totalRead, recvBuf.Length - totalRead, SocketFlags.None);
                        if (n <= 0) break;
                        totalRead += n;
                    }

                    bool validServerHello = totalRead >= 5 &&
                        recvBuf[0] == 0x16 && recvBuf[1] == 0x03 &&
                        !TlsDpiSplitter.LooksLikeFatalTlsAlert(recvBuf, totalRead) &&
                        !TlsDpiSplitter.LooksLikeIspBlockRedirect(recvBuf, totalRead);

                    if (validServerHello)
                    {
                        Socket[] losersToClose = null;
                        lock (raceLock)
                        {
                            if (!raceEnded && winnerIdx < 0)
                            {
                                winnerIdx = legIdx;
                                winnerBuf = recvBuf;
                                winnerLen = totalRead;
                                wonThisLeg = true;
                                raceEnded = true;
                                losersToClose = new Socket[legCount];
                                for (int j = 0; j < legCount; j++)
                                {
                                    if (j != legIdx && legSockets[j] != null)
                                    {
                                        losersToClose[j] = legSockets[j];
                                        legSockets[j] = null;
                                    }
                                }
                            }
                        }
                        if (wonThisLeg)
                        {
                            recvBuf = null;
                            try { doneEvent.Set(); } catch { }
                            if (losersToClose != null)
                            {
                                for (int j = 0; j < legCount; j++)
                                {
                                    if (losersToClose[j] != null)
                                    {
                                        AbortCloseRaceSocket(losersToClose[j]);
                                    }
                                }
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    if (recvBuf != null) ReturnHelloBuffer(recvBuf);
                    if (!wonThisLeg)
                    {
                        Socket toClose = null;
                        lock (raceLock)
                        {
                            if (winnerIdx != legIdx)
                            {
                                toClose = legSockets[legIdx] ?? sock;
                                legSockets[legIdx] = null;
                            }
                        }
                        if (toClose != null) AbortCloseRaceSocket(toClose);
                        if (sock != null && !ReferenceEquals(sock, toClose)) AbortCloseRaceSocket(sock);
                    }
                }
            };

            bool runLeg0Inline = false;
            int spawnedLegs = 0;
            for (int i = 0; i < legCount; i++)
            {
                int legIdx = i;
                if (!TryAcquireTlsRaceLegSlot())
                {
                    if (legIdx == 0)
                    {
                        runLeg0Inline = true;
                        break;
                    }
                    continue;
                }
                Interlocked.Increment(ref remainingLegs);
                Interlocked.Increment(ref eventRefs);
                spawnedLegs++;
                try
                {
                    ThreadPool.QueueUserWorkItem(delegate(object state)
                    {
                        try
                        {
                            executeOobHostileLeg(legIdx, true);
                        }
                        finally
                        {
                            ReleaseTlsRaceLegSlot();
                            if (Interlocked.Decrement(ref remainingLegs) == 0)
                            {
                                try { doneEvent.Set(); } catch { }
                            }
                            if (Interlocked.Decrement(ref eventRefs) == 0)
                            {
                                try { doneEvent.Dispose(); } catch { }
                            }
                        }
                    });
                }
                catch
                {
                    ReleaseTlsRaceLegSlot();
                    Interlocked.Decrement(ref remainingLegs);
                    Interlocked.Decrement(ref eventRefs);
                    spawnedLegs--;
                    if (legIdx == 0)
                    {
                        runLeg0Inline = true;
                        break;
                    }
                }
            }

            if (runLeg0Inline)
            {
                Interlocked.Increment(ref _tlsRaceInlineFallbacks);
                executeOobHostileLeg(0, false);
                bool tryInlineLeg1 = false;
                lock (raceLock) { tryInlineLeg1 = !raceEnded && winnerIdx < 0 && _running && legCount > 1; }
                if (tryInlineLeg1 && ((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond) > 250)
                {
                    executeOobHostileLeg(1, false);
                }
                Interlocked.Decrement(ref remainingLegs);
            }
            else
            {
                if (Interlocked.Decrement(ref remainingLegs) == 0)
                {
                    try { doneEvent.Set(); } catch { }
                }
                // Pure-native zero-OOB race wait.
                if (spawnedLegs > 0)
                {
                    try { doneEvent.Wait(budgetMs); } catch { }
                }
            }

            raceSw.Stop();
            Socket winnerSocket = null;
            Socket[] leftoverClosers = null;
            lock (raceLock)
            {
                raceEnded = true;
                if (winnerIdx >= 0)
                {
                    winnerSocket = legSockets[winnerIdx];
                    legSockets[winnerIdx] = null;
                    winningStrategy = legStrategies[winnerIdx];
                    winningWasPlain = legIsPlain[winnerIdx];
                    initialReplyBuf = winnerBuf;
                    initialReplyLen = winnerLen;
                    winningElapsedMs = (int)Math.Min(int.MaxValue, raceSw.ElapsedMilliseconds);
                    winnerBuf = null;
                }
                for (int i = 0; i < legCount; i++)
                {
                    if (legSockets[i] != null)
                    {
                        if (leftoverClosers == null) leftoverClosers = new Socket[legCount];
                        leftoverClosers[i] = legSockets[i];
                        legSockets[i] = null;
                    }
                }
            }
            try { doneEvent.Set(); } catch { }
            if (leftoverClosers != null)
            {
                for (int i = 0; i < legCount; i++)
                {
                    if (leftoverClosers[i] != null) AbortCloseRaceSocket(leftoverClosers[i]);
                }
            }

            if (Interlocked.Decrement(ref eventRefs) == 0)
            {
                try { doneEvent.Dispose(); } catch { }
            }

            if (winnerSocket != null)
            {
                try { winnerSocket.ReceiveTimeout = 0; } catch { }
                BypassProxyEngine.UpsizeSocketBuffersForBulk(winnerSocket);
            }

            return winnerSocket;
        }

        internal static void BuildForeignParallelRaceLegs(
            UserspaceDesyncStrategy leg0Strategy,
            bool leg0PreOob,
            bool allowOobLeg,
            bool includePlainLeg,
            out UserspaceDesyncStrategy[] legStrategies,
            out bool[] legForcePreOob,
            out int[] legAttempts,
            out bool[] legIsPlain,
            bool singleRecordOnly = false)
        {
            if (singleRecordOnly)
            {
                // Host previously caused a browser TLS cert-reject alert under multi-record splitting
                // (e.g. DDoS-Guard / WAF / corporate TLS fallback cert): restrict strictly to intact single-record paths!
                var srStrats = new List<UserspaceDesyncStrategy>(2);
                var srPre = new List<bool>(2);
                var srAtt = new List<int>(2);
                var srPlain = new List<bool>(2);

                // Leg 0: Intact single-record TCP split (SldRecord3Tcp1BFlush — preserves real origin cert!)
                srStrats.Add(UserspaceDesyncStrategy.SldRecord3Tcp1BFlush);
                srPre.Add(false);
                srAtt.Add(0);
                srPlain.Add(false);

                // Leg 1: PlainIntact fallback (never cached as a DPI bypass strategy)
                if (includePlainLeg)
                {
                    srStrats.Add(UserspaceDesyncStrategy.SldRecord3Tcp1BFlush);
                    srPre.Add(false);
                    srAtt.Add(0);
                    srPlain.Add(true);
                }

                legStrategies = srStrats.ToArray();
                legForcePreOob = srPre.ToArray();
                legAttempts = srAtt.ToArray();
                legIsPlain = srPlain.ToArray();
                return;
            }

            if (!allowOobLeg && leg0Strategy == UserspaceDesyncStrategy.OobSniSplit)
            {
                leg0Strategy = ColdStartForeignDefaultStrategy;
                leg0PreOob = false;
            }

            var strats = new List<UserspaceDesyncStrategy>(5);
            var preOob = new List<bool>(5);
            var attempts = new List<int>(5);
            var isPlain = new List<bool>(5);

            Action<UserspaceDesyncStrategy, bool, int, bool> addUnique = delegate(UserspaceDesyncStrategy st, bool pre, int att, bool plain)
            {
                for (int i = 0; i < strats.Count; i++)
                {
                    if (isPlain[i] == plain &&
                        (plain || (strats[i] == st && preOob[i] == pre && attempts[i] == att)))
                    {
                        return;
                    }
                }
                strats.Add(st);
                preOob.Add(pre);
                attempts.Add(att);
                isPlain.Add(plain);
            };

            // Leg 0 (reuses primarySock): Compact4Tcp16 on cold start (0 OOB, 0 fake — live-proven 21/24 pass!)
            bool leg0IsPre = (leg0Strategy == UserspaceDesyncStrategy.OobSniSplit && leg0PreOob);
            int leg0Att = (leg0Strategy == UserspaceDesyncStrategy.OobSniSplit && !leg0PreOob) ? 1 : 0;
            addUnique(leg0Strategy, leg0IsPre, leg0Att, false);

            // Ensure Compact4Tcp16 is always present
            addUnique(UserspaceDesyncStrategy.Compact4Tcp16, false, 0, false);

            // Leg 1: Pre-Header OOB (wins hetzner.com & strict DPI nodes; skipped ONLY for OOB-hostile/domestic/AC/games)
            if (allowOobLeg)
            {
                addUnique(UserspaceDesyncStrategy.OobSniSplit, true, 0, false);
            }

            // Leg 2: Micro4FullFlush (0-OOB fallback for origins where Compact4Tcp16 fails)
            addUnique(UserspaceDesyncStrategy.Micro4FullFlush, false, 0, false);

            // Leg 3: SldRecord3Tcp1BFlush (intact single-record TCP split fallback)
            addUnique(UserspaceDesyncStrategy.SldRecord3Tcp1BFlush, false, 0, false);

            // Leg 4 (cold non-strict hosts): PlainIntact in parallel — eliminates 1500ms serial DirectIntact waterfall!
            if (includePlainLeg)
            {
                addUnique(UserspaceDesyncStrategy.Compact4Tcp16, false, 0, true);
            }

            legStrategies = strats.ToArray();
            legForcePreOob = preOob.ToArray();
            legAttempts = attempts.ToArray();
            legIsPlain = isPlain.ToArray();
        }

        internal static void BuildStaggeredPlainFirstRaceLegs(
            bool allowOobLeg,
            out UserspaceDesyncStrategy[] legStrategies,
            out bool[] legForcePreOob,
            out int[] legAttempts,
            out bool[] legIsPlain,
            out int[] legDelayMs)
        {
            var strats = new List<UserspaceDesyncStrategy>(5);
            var preOob = new List<bool>(5);
            var attempts = new List<int>(5);
            var isPlain = new List<bool>(5);
            var delays = new List<int>(5);

            // Leg 0 @ 0ms (primarySock): PlainIntact (priority window <=120ms ONLY for bank/WAF allowlist!)
            strats.Add(ColdStartForeignDefaultStrategy); preOob.Add(false); attempts.Add(0); isPlain.Add(true); delays.Add(0);
            // Leg 1 @ 0ms: cert-safe intact single-record TCP split (SldRecord3Tcp1BFlush)
            strats.Add(UserspaceDesyncStrategy.SldRecord3Tcp1BFlush); preOob.Add(false); attempts.Add(0); isPlain.Add(false); delays.Add(PlainFirstCertSafeStaggerMs);
            // Leg 2 @ 0ms: Compact4Tcp16 (0 OOB, 0 fake)
            strats.Add(UserspaceDesyncStrategy.Compact4Tcp16); preOob.Add(false); attempts.Add(0); isPlain.Add(false); delays.Add(PlainFirstMultiRecordStaggerMs);
            // Leg 3 @ 0ms: Pre-Header OOB (when allowed)
            if (allowOobLeg)
            {
                strats.Add(UserspaceDesyncStrategy.OobSniSplit); preOob.Add(true); attempts.Add(0); isPlain.Add(false); delays.Add(PlainFirstMultiRecordStaggerMs);
            }
            // Leg 4 @ 0ms: Micro4FullFlush (0 OOB)
            strats.Add(UserspaceDesyncStrategy.Micro4FullFlush); preOob.Add(false); attempts.Add(0); isPlain.Add(false); delays.Add(PlainFirstMultiRecordStaggerMs);

            legStrategies = strats.ToArray();
            legForcePreOob = preOob.ToArray();
            legAttempts = attempts.ToArray();
            legIsPlain = isPlain.ToArray();
            legDelayMs = delays.ToArray();
        }

        internal static void BuildStaggeredGameRaceLegs(
            bool singleRecordOnly,
            out UserspaceDesyncStrategy[] legStrategies,
            out bool[] legForcePreOob,
            out int[] legAttempts,
            out bool[] legIsPlain,
            out int[] legDelayMs)
        {
            var strats = new List<UserspaceDesyncStrategy>(4);
            var preOob = new List<bool>(4);
            var attempts = new List<int>(4);
            var isPlain = new List<bool>(4);
            var delays = new List<int>(4);

            // Leg 0 @ 0ms (primarySock): RFC-safe intact single-record TCP split (0 OOB, 0 fake)
            strats.Add(UserspaceDesyncStrategy.SldRecord3Tcp1BFlush); preOob.Add(false); attempts.Add(0); isPlain.Add(false); delays.Add(0);
            if (!singleRecordOnly)
            {
                strats.Add(UserspaceDesyncStrategy.Compact4Tcp16); preOob.Add(false); attempts.Add(0); isPlain.Add(false); delays.Add(GameSingleRecordStaggerMs);
                strats.Add(UserspaceDesyncStrategy.Micro4FullFlush); preOob.Add(false); attempts.Add(0); isPlain.Add(false); delays.Add(GameSingleRecordStaggerMs);
            }
            strats.Add(UserspaceDesyncStrategy.SldRecord3Tcp1BFlush); preOob.Add(false); attempts.Add(0); isPlain.Add(true); delays.Add(GameSingleRecordStaggerMs);

            legStrategies = strats.ToArray();
            legForcePreOob = preOob.ToArray();
            legAttempts = attempts.ToArray();
            legIsPlain = isPlain.ToArray();
            legDelayMs = delays.ToArray();
        }

        /// <summary>
        /// Pure-native parallel foreign TLS race (zero external tunnel, zero 1500ms serial DirectIntact stall):
        /// Leg 0 (reuses primarySock): Compact4Tcp16 (0 OOB, 0 fake)
        /// Leg 1: OobSniSplit with Pre-Header OOB (skipped ONLY for OOB-hostile/CloudFront, domestic, anti-cheat, games)
        /// Leg 2: Micro4FullFlush (0-OOB fallback)
        /// Leg 3: SldRecord3Tcp1BFlush (intact single-record TCP split fallback)
        /// Leg 4 (cold non-strict hosts): PlainIntact (never cached as a DPI bypass strategy)
        /// </summary>
        private Socket TryRaceWintunForeignTlsHandshake(
            Socket primarySock,
            IPAddress dstIp,
            ushort dstPort,
            string strategyKey,
            byte[] firstBuf,
            int firstLen,
            UserspaceDesyncStrategy leg0Strategy,
            bool leg0PreOob,
            int timeoutMs,
            bool allowOobLeg,
            bool includePlainLeg,
            out UserspaceDesyncStrategy winningStrategy,
            out bool winningPreferPreHeaderOob,
            out bool winningWasPlain,
            out byte[] initialReplyBuf,
            out int initialReplyLen,
            out int winningElapsedMs,
            bool singleRecordOnly = false)
        {
            UserspaceDesyncStrategy[] legStrategies;
            bool[] legForcePreOob;
            int[] legAttempts;
            bool[] legIsPlain;
            BuildForeignParallelRaceLegs(
                leg0Strategy, leg0PreOob, allowOobLeg, includePlainLeg,
                out legStrategies, out legForcePreOob, out legAttempts, out legIsPlain,
                singleRecordOnly);
            return TryRaceWintunForeignTlsHandshakeCore(
                primarySock, dstIp, dstPort, strategyKey, firstBuf, firstLen,
                legStrategies, legForcePreOob, legAttempts, legIsPlain, null,
                timeoutMs, priorityPlainWindowMs: 0,
                out winningStrategy, out winningPreferPreHeaderOob, out winningWasPlain,
                out initialReplyBuf, out initialReplyLen, out winningElapsedMs);
        }

        private Socket TryRaceWintunForeignTlsHandshakeCore(
            Socket primarySock,
            IPAddress dstIp,
            ushort dstPort,
            string strategyKey,
            byte[] firstBuf,
            int firstLen,
            UserspaceDesyncStrategy[] legStrategies,
            bool[] legForcePreOob,
            int[] legAttempts,
            bool[] legIsPlain,
            int[] legDelayMs,
            int timeoutMs,
            int priorityPlainWindowMs,
            out UserspaceDesyncStrategy winningStrategy,
            out bool winningPreferPreHeaderOob,
            out bool winningWasPlain,
            out byte[] initialReplyBuf,
            out int initialReplyLen,
            out int winningElapsedMs)
        {
            winningStrategy = (legStrategies != null && legStrategies.Length > 0) ? legStrategies[0] : ColdStartForeignDefaultStrategy;
            winningPreferPreHeaderOob = (legForcePreOob != null && legForcePreOob.Length > 0) && legForcePreOob[0];
            winningWasPlain = false;
            initialReplyBuf = null;
            initialReplyLen = 0;
            winningElapsedMs = 0;

            if (firstBuf == null || firstLen <= 0 || dstIp == null || legStrategies == null || legStrategies.Length == 0)
            {
                if (primarySock != null) AbortCloseRaceSocket(primarySock);
                return null;
            }

            byte[] helloCopy = new byte[firstLen];
            Buffer.BlockCopy(firstBuf, 0, helloCopy, 0, firstLen);

            int legCount = legStrategies.Length;
            object raceLock = new object();
            Socket[] legSockets = new Socket[legCount];
            bool raceEnded = false;
            bool plainLegAlive = priorityPlainWindowMs > 0 && legCount > 0 && legIsPlain[0];
            int winnerIdx = -1;
            byte[] winnerBuf = null;
            int winnerLen = 0;
            int pendingWinnerIdx = -1;
            byte[] pendingWinnerBuf = null;
            int pendingWinnerLen = 0;
            int remainingLegs = 1; // spawn-phase sentinel
            int eventRefs = 1;     // caller ownership ref
            int budgetMs = Math.Max(450, timeoutMs);
            var raceSw = Stopwatch.StartNew();
            var doneEvent = new ManualResetEventSlim(false);
            var leg0FailedEvent = new ManualResetEventSlim(false);
            var raceCancelCts = new CancellationTokenSource();
            CancellationToken raceCt = raceCancelCts.Token;
            long deadlineTicks = DateTime.UtcNow.AddMilliseconds(budgetMs).Ticks;

            Action<int, bool> executeForeignLeg = delegate(int legIdx, bool isBackground)
            {
                if (isBackground) SyncWorkerThreadAntiThrottle();
                int delayMs = (isBackground && legDelayMs != null && legIdx < legDelayMs.Length) ? legDelayMs[legIdx] : 0;
                Socket sock = null;
                byte[] recvBuf = null;
                bool wonOrPendingThisLeg = false;
                try
                {
                    if (delayMs > 0)
                    {
                        try { leg0FailedEvent.Wait(delayMs, raceCt); } catch { }
                        lock (raceLock) { if (raceEnded || !_running) return; }
                    }

                    if (legIdx == 0 && primarySock != null)
                    {
                        sock = primarySock;
                        lock (raceLock)
                        {
                            if (raceEnded || !_running)
                            {
                                AbortCloseRaceSocket(sock);
                                sock = null;
                                return;
                            }
                            legSockets[legIdx] = sock;
                        }
                    }
                    else
                    {
                        int remConnMs = (int)((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                        if (remConnMs > 150 && _running)
                        {
                            int ignoredLegRtt;
                            sock = DialPhysicalOutboundTcp(
                                dstIp, dstPort, Math.Min(remConnMs, 750), out ignoredLegRtt,
                                delegate(Socket s)
                                {
                                    bool abortNow = false;
                                    lock (raceLock)
                                    {
                                        if (raceEnded || !_running) abortNow = true;
                                        else legSockets[legIdx] = s;
                                    }
                                    if (abortNow) AbortCloseRaceSocket(s);
                                },
                                delegate() { lock (raceLock) { return raceEnded || !_running; } },
                                socketBufferSize: RaceLegSocketBufferSize);
                        }
                    }

                    if (sock == null) return;

                    lock (raceLock)
                    {
                        if (raceEnded || !_running)
                        {
                            if (ReferenceEquals(legSockets[legIdx], sock)) legSockets[legIdx] = null;
                            AbortCloseRaceSocket(sock);
                            sock = null;
                            return;
                        }
                        legSockets[legIdx] = sock;
                    }

                    if (legIsPlain[legIdx])
                    {
                        TlsDpiSplitter.SendAllSocket(sock, helloCopy, 0, helloCopy.Length);
                    }
                    else if (legStrategies[legIdx] == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush)
                    {
                        BypassProxyEngine.SendRfcSafeGameClientHelloSplit(sock, helloCopy, helloCopy.Length, preserveSingleTlsRecord: true);
                    }
                    else
                    {
                        BypassProxyEngine.SendUserspaceStrategyPacket(
                            sock, helloCopy, helloCopy.Length, legStrategies[legIdx], strategyKey, legAttempts[legIdx], legForcePreOob[legIdx]);
                    }

                    recvBuf = RentHelloBuffer();
                    int totalRead = 0;
                    while (totalRead < 5)
                    {
                        int remMs = (int)((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                        if (remMs <= 25) break;
                        bool shouldAbort;
                        lock (raceLock) { shouldAbort = raceEnded || !_running; }
                        if (shouldAbort) break;

                        sock.ReceiveTimeout = remMs;
                        int n = sock.Receive(recvBuf, totalRead, recvBuf.Length - totalRead, SocketFlags.None);
                        if (n <= 0) break;
                        totalRead += n;
                    }

                    bool validServerHello = totalRead >= 5 &&
                        recvBuf[0] == 0x16 && recvBuf[1] == 0x03 &&
                        !TlsDpiSplitter.LooksLikeFatalTlsAlert(recvBuf, totalRead) &&
                        !TlsDpiSplitter.LooksLikeIspBlockRedirect(recvBuf, totalRead);

                    if (validServerHello)
                    {
                        Socket[] losersToClose = null;
                        byte[] obsoletePendingBuf = null;
                        bool crownedNow = false;
                        lock (raceLock)
                        {
                            if (!raceEnded && winnerIdx < 0)
                            {
                                bool isSafeImmediate = legIsPlain[legIdx];
                                bool holdForPlain = priorityPlainWindowMs > 0 &&
                                    plainLegAlive && !isSafeImmediate &&
                                    raceSw.ElapsedMilliseconds < priorityPlainWindowMs;
                                if (holdForPlain)
                                {
                                    if (pendingWinnerIdx < 0)
                                    {
                                        pendingWinnerIdx = legIdx;
                                        pendingWinnerBuf = recvBuf;
                                        pendingWinnerLen = totalRead;
                                        wonOrPendingThisLeg = true;
                                        recvBuf = null;
                                    }
                                }
                                else
                                {
                                    winnerIdx = legIdx;
                                    winnerBuf = recvBuf;
                                    winnerLen = totalRead;
                                    wonOrPendingThisLeg = true;
                                    crownedNow = true;
                                    raceEnded = true;
                                    recvBuf = null;
                                    if (pendingWinnerBuf != null)
                                    {
                                        obsoletePendingBuf = pendingWinnerBuf;
                                        pendingWinnerBuf = null;
                                        pendingWinnerIdx = -1;
                                        pendingWinnerLen = 0;
                                    }
                                    losersToClose = new Socket[legCount];
                                    for (int j = 0; j < legCount; j++)
                                    {
                                        if (j != legIdx && legSockets[j] != null)
                                        {
                                            losersToClose[j] = legSockets[j];
                                            legSockets[j] = null;
                                        }
                                    }
                                }
                            }
                        }
                        if (obsoletePendingBuf != null) ReturnHelloBuffer(obsoletePendingBuf);
                        if (crownedNow)
                        {
                            try { raceCancelCts.Cancel(); } catch { }
                            try { doneEvent.Set(); } catch { }
                            if (losersToClose != null)
                            {
                                for (int j = 0; j < legCount; j++)
                                {
                                    if (losersToClose[j] != null) AbortCloseRaceSocket(losersToClose[j]);
                                }
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    if (recvBuf != null) ReturnHelloBuffer(recvBuf);
                    if (!wonOrPendingThisLeg)
                    {
                        Socket toClose = null;
                        Socket[] promotedLosers = null;
                        bool promotedPending = false;
                        lock (raceLock)
                        {
                            if (winnerIdx != legIdx && pendingWinnerIdx != legIdx)
                            {
                                toClose = legSockets[legIdx] ?? sock;
                                legSockets[legIdx] = null;
                            }
                            if (legIdx == 0)
                            {
                                plainLegAlive = false;
                                if (!raceEnded && winnerIdx < 0 && pendingWinnerIdx >= 0)
                                {
                                    winnerIdx = pendingWinnerIdx;
                                    winnerBuf = pendingWinnerBuf;
                                    winnerLen = pendingWinnerLen;
                                    pendingWinnerIdx = -1;
                                    pendingWinnerBuf = null;
                                    pendingWinnerLen = 0;
                                    raceEnded = true;
                                    promotedPending = true;
                                    promotedLosers = new Socket[legCount];
                                    for (int j = 0; j < legCount; j++)
                                    {
                                        if (j != winnerIdx && legSockets[j] != null)
                                        {
                                            promotedLosers[j] = legSockets[j];
                                            legSockets[j] = null;
                                        }
                                    }
                                }
                            }
                        }
                        if (toClose != null) AbortCloseRaceSocket(toClose);
                        if (sock != null && !ReferenceEquals(sock, toClose)) AbortCloseRaceSocket(sock);
                        if (legIdx == 0)
                        {
                            try { leg0FailedEvent.Set(); } catch { }
                        }
                        if (promotedPending)
                        {
                            try { raceCancelCts.Cancel(); } catch { }
                            try { doneEvent.Set(); } catch { }
                            if (promotedLosers != null)
                            {
                                for (int j = 0; j < legCount; j++)
                                {
                                    if (promotedLosers[j] != null) AbortCloseRaceSocket(promotedLosers[j]);
                                }
                            }
                        }
                    }
                }
            };

            bool runLeg0Inline = false;
            int spawnedLegs = 0;
            for (int i = 0; i < legCount; i++)
            {
                int legIdx = i;
                if (!TryAcquireTlsRaceLegSlot())
                {
                    if (legIdx == 0)
                    {
                        runLeg0Inline = true;
                        break;
                    }
                    continue;
                }
                Interlocked.Increment(ref remainingLegs);
                Interlocked.Increment(ref eventRefs);
                spawnedLegs++;
                try
                {
                    ThreadPool.QueueUserWorkItem(delegate(object state)
                    {
                        try
                        {
                            executeForeignLeg(legIdx, true);
                        }
                        finally
                        {
                            ReleaseTlsRaceLegSlot();
                            if (Interlocked.Decrement(ref remainingLegs) == 0)
                            {
                                try { doneEvent.Set(); } catch { }
                            }
                            if (Interlocked.Decrement(ref eventRefs) == 0)
                            {
                                try { doneEvent.Dispose(); } catch { }
                                try { leg0FailedEvent.Dispose(); } catch { }
                                try { raceCancelCts.Dispose(); } catch { }
                            }
                        }
                    });
                }
                catch
                {
                    ReleaseTlsRaceLegSlot();
                    Interlocked.Decrement(ref remainingLegs);
                    Interlocked.Decrement(ref eventRefs);
                    spawnedLegs--;
                    if (legIdx == 0)
                    {
                        runLeg0Inline = true;
                        break;
                    }
                }
            }

            if (runLeg0Inline)
            {
                Interlocked.Increment(ref _tlsRaceInlineFallbacks);
                executeForeignLeg(0, false);
                bool tryInlineLeg1 = false;
                lock (raceLock) { tryInlineLeg1 = !raceEnded && winnerIdx < 0 && pendingWinnerIdx < 0 && _running && legCount > 1; }
                if (tryInlineLeg1 && ((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond) > 250)
                {
                    executeForeignLeg(1, false);
                }
                Interlocked.Decrement(ref remainingLegs);
            }
            else
            {
                if (Interlocked.Decrement(ref remainingLegs) == 0)
                {
                    try { doneEvent.Set(); } catch { }
                }

                // Pure-native foreign race wait.
                if (spawnedLegs > 0)
                {
                    if (priorityPlainWindowMs > 0 && priorityPlainWindowMs < budgetMs)
                    {
                        try { doneEvent.Wait(priorityPlainWindowMs); } catch { }
                        bool promotedAfterPriorityWindow = false;
                        lock (raceLock)
                        {
                            plainLegAlive = false;
                            if (!raceEnded && winnerIdx < 0 && pendingWinnerIdx >= 0)
                            {
                                winnerIdx = pendingWinnerIdx;
                                winnerBuf = pendingWinnerBuf;
                                winnerLen = pendingWinnerLen;
                                pendingWinnerIdx = -1;
                                pendingWinnerBuf = null;
                                pendingWinnerLen = 0;
                                raceEnded = true;
                                promotedAfterPriorityWindow = true;
                            }
                        }
                        if (!promotedAfterPriorityWindow)
                        {
                            int remWait = budgetMs - (int)raceSw.ElapsedMilliseconds;
                            if (remWait > 0)
                            {
                                try { doneEvent.Wait(remWait); } catch { }
                            }
                        }
                    }
                    else
                    {
                        try { doneEvent.Wait(budgetMs); } catch { }
                    }

                    // If semaphore capped this plain-first race to Leg 0 only and Leg 0 failed fast, try cert-safe Leg 1 inline!
                    bool needInlineDesyncFallback = false;
                    if (spawnedLegs == 1 && legCount > 1 && legIsPlain[0] && _running)
                    {
                        lock (raceLock)
                        {
                            if (!raceEnded && winnerIdx < 0 && pendingWinnerIdx < 0 && Volatile.Read(ref remainingLegs) == 0)
                            {
                                needInlineDesyncFallback = true;
                            }
                        }
                    }
                    if (needInlineDesyncFallback &&
                        ((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond) > 250)
                    {
                        Interlocked.Increment(ref _tlsRaceInlineFallbacks);
                        executeForeignLeg(1, false);
                    }
                }
            }

            raceSw.Stop();
            Socket winnerSocket = null;
            Socket[] leftoverClosers = null;
            byte[] unusedPendingBuf = null;
            lock (raceLock)
            {
                raceEnded = true;
                if (winnerIdx < 0 && pendingWinnerIdx >= 0)
                {
                    winnerIdx = pendingWinnerIdx;
                    winnerBuf = pendingWinnerBuf;
                    winnerLen = pendingWinnerLen;
                    pendingWinnerIdx = -1;
                    pendingWinnerBuf = null;
                    pendingWinnerLen = 0;
                }
                if (winnerIdx >= 0)
                {
                    winnerSocket = legSockets[winnerIdx];
                    legSockets[winnerIdx] = null;
                    winningStrategy = legStrategies[winnerIdx];
                    winningPreferPreHeaderOob = legForcePreOob[winnerIdx];
                    winningWasPlain = legIsPlain[winnerIdx];
                    initialReplyBuf = winnerBuf;
                    initialReplyLen = winnerLen;
                    winningElapsedMs = (int)Math.Min(int.MaxValue, raceSw.ElapsedMilliseconds);
                    winnerBuf = null;
                }
                if (pendingWinnerBuf != null)
                {
                    unusedPendingBuf = pendingWinnerBuf;
                    pendingWinnerBuf = null;
                }
                for (int i = 0; i < legCount; i++)
                {
                    if (legSockets[i] != null)
                    {
                        if (leftoverClosers == null) leftoverClosers = new Socket[legCount];
                        leftoverClosers[i] = legSockets[i];
                        legSockets[i] = null;
                    }
                }
            }
            try { raceCancelCts.Cancel(); } catch { }
            try { leg0FailedEvent.Set(); } catch { }
            try { doneEvent.Set(); } catch { }
            if (unusedPendingBuf != null) ReturnHelloBuffer(unusedPendingBuf);
            if (leftoverClosers != null)
            {
                for (int i = 0; i < legCount; i++)
                {
                    if (leftoverClosers[i] != null) AbortCloseRaceSocket(leftoverClosers[i]);
                }
            }

            if (Interlocked.Decrement(ref eventRefs) == 0)
            {
                try { doneEvent.Dispose(); } catch { }
                try { leg0FailedEvent.Dispose(); } catch { }
                try { raceCancelCts.Dispose(); } catch { }
            }

            if (winnerSocket != null)
            {
                try { winnerSocket.ReceiveTimeout = 0; } catch { }
                BypassProxyEngine.UpsizeSocketBuffersForBulk(winnerSocket);
            }

            return winnerSocket;
        }

        private static bool IsInspectableHttpOrTlsPort(ushort port)
        {
            return port == 443 || port == 80 || port == 8443 || port == 8080 || port == 8880 ||
                   port == 2053 || port == 2083 || port == 2087 || port == 2096;
        }

        private void HandleAcceptedTcpStream(TunTcpStream tunStream, uint origDstIpHostOrder, ushort origDstPort)
        {
            SyncWorkerThreadAntiThrottle();
            if (origDstIpHostOrder == TunnelDnsIpv4HostOrder && origDstPort == 53)
            {
                HandleTunDnsTcpStream(tunStream);
                return;
            }

            string dstIpStr = PacketDesyncCodec.FormatIPv4(origDstIpHostOrder);
            bool fullVpnAtAccept = _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
            if (!fullVpnAtAccept && PacketDesyncCodec.IsTelegramDcIPv4(origDstIpHostOrder))
            {
                TelegramWssFront.HandleTransparentStream(tunStream, dstIpStr, origDstPort, 6000);
                return;
            }

            // Full-parity pure-native transparent TCP engine for ALL blocked websites, YouTube/Shorts/GGC,
            // Discord WSS/API, game HTTPS APIs, and Anti-Cheat CDNs.
            Socket remoteSock = null;
            byte[] firstBuf = null;
            bool handedOffToBridge = false;
            try
            {
                bool isSharedCdnIp = IspStrategyCore.IsSharedAnycastCdnIpv4(origDstIpHostOrder);
                HostHintEntry acceptHintEntry;
                // Guard _hostHintByIp against cross-tenant decisions on shared CDN IPs when SNI is absent!
                string acceptHostHint = (!isSharedCdnIp &&
                    _hostHintByIp.TryGetValue(origDstIpHostOrder, out acceptHintEntry) && acceptHintEntry != null)
                    ? acceptHintEntry.Host
                    : null;

                IPAddress dstIp = IPAddress.Parse(dstIpStr);
                bool isLocalGgcIp = IsLocalIspGgcIpv4(origDstIpHostOrder);
                // Known dead-443 GGC / blackholed foreign IP: fast-abort (RST) in <1ms so browser Happy Eyeballs
                // switches immediately to the next healthy A-record — EXCEPT for local ISP GGC when healthy siblings exist
                // in _liveLocalGgcClusterIps, where we defer until ClientHello SNI reveals the cluster for transparent failover!
                if (origDstPort == 443 && !fullVpnAtAccept && !isSharedCdnIp && ShouldRouteDead443Immediately(origDstIpHostOrder, acceptHostHint) &&
                    (!isLocalGgcIp || _liveLocalGgcClusterIps.IsEmpty))
                {
                    Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                    tunStream.Abort();
                    return;
                }
                int synTimeoutMs = isLocalGgcIp ? LocalIspGgcSynTimeoutMs : (origDstPort == 443 ? ForeignHttpsSynTimeoutMs : 3500);
                int synRttMs = 0;
                // Skip 2000ms client-first read wait for non-TLS/non-HTTP ports (SSH/SMTP/FTP/custom server-speaks-first game protocols!)
                bool skipClientFirstRead = origDstPort == 443 && IsServerSpeaksFirstPort443Host(acceptHostHint);
                // v2.3.3: Defer DialPhysicalOutboundTcp on inspectable port 443 until after ReadInitialClientHelloFromTun
                // so idle Chrome Shorts preconnects never open/FIN an upstream socket prematurely AND global GGC jumps
                // straight into parallel Wave 1 without wasting 1 serial SYN RTT!
                bool deferPort443Dial = origDstPort == 443 && !skipClientFirstRead && !fullVpnAtAccept;

                Func<bool> ensurePrimaryRemoteSock = delegate()
                {
                    if (remoteSock != null) return true;
                    remoteSock = DialPhysicalOutboundTcp(dstIp, origDstPort, synTimeoutMs, out synRttMs);
                    if (remoteSock == null)
                    {
                        bool vpnNowSyn = fullVpnAtAccept || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                        if (origDstPort == 443 && !vpnNowSyn && isLocalGgcIp)
                        {
                            // Local ISP GGC node timed out on TCP SYN:
                            // track dead-443 fast-fail (45s TTL / 20s probe) so Shorts fail over in <1ms instead of hanging!
                            RecordGgcRaceFailure(origDstIpHostOrder);
                            Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                            tunStream.Abort();
                            return false;
                        }
                        // Physical TCP SYN blackholed on foreign TCP:443: native 2-strike promotion for global GGC + fast-abort (RST).
                        if (origDstPort == 443 && !vpnNowSyn)
                        {
                            if (!isSharedCdnIp && IsGoogleGlobalGgcIpv4(origDstIpHostOrder) && RecordGgcRaceFailure(origDstIpHostOrder))
                            {
                                bool isPinnedSyn = !string.IsNullOrEmpty(acceptHostHint) && DohResolver.IsClusterPinnedGgcHost(acceptHostHint);
                                PromoteConfirmedDead443GlobalGgc(origDstIpHostOrder, acceptHostHint, isPinnedSyn);
                            }
                            else
                            {
                                IspStrategyCore.RecordBlackholedTcp443Ip(origDstIpHostOrder, acceptHostHint, false);
                            }
                            Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                        }
                        tunStream.Abort();
                        return false;
                    }
                    return true;
                };

                if (!deferPort443Dial && !ensurePrimaryRemoteSock())
                {
                    return;
                }

                int firstLen = 0;
                bool initialReadTimedOut = false;
                if (IsInspectableHttpOrTlsPort(origDstPort) && !skipClientFirstRead)
                {
                    firstBuf = RentHelloBuffer();
                    firstLen = ReadInitialClientHelloFromTun(tunStream, firstBuf, out initialReadTimedOut);
                    if (firstLen <= 0 && !initialReadTimedOut && origDstPort == 443 && !fullVpnAtAccept && !IsServerSpeaksFirstPort443Host(acceptHostHint))
                    {
                        // Real EOF or client-side reset before sending ClientHello: abort cleanly without lingering.
                        if (remoteSock != null)
                        {
                            AbortCloseRaceSocket(remoteSock);
                            remoteSock = null;
                        }
                        tunStream.Abort();
                        return;
                    }
                }

                bool lazyClientHelloBypass = (firstLen <= 0 && initialReadTimedOut && origDstPort == 443 && !fullVpnAtAccept && !skipClientFirstRead);
                string bridgeStrategyKey = lazyClientHelloBypass ? acceptHostHint : null;
                UserspaceDesyncStrategy bridgeStrategy = ColdStartForeignDefaultStrategy;
                bool bridgeIsTlsBypassed = false;
                bool bridgeIsYoutube = false;
                long initialRemoteBytes = 0;

                if (firstLen <= 0 && !lazyClientHelloBypass && !ensurePrimaryRemoteSock())
                {
                    return;
                }

                if (firstLen > 0)
                {
                    bool fullVpn = NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                    if (TlsDpiSplitter.LooksLikeClientHello(firstBuf, firstLen))
                    {
                        string sni = TlsDpiSplitter.ExtractSniHostname(firstBuf, firstLen);
                        if (!string.IsNullOrEmpty(sni) && !isSharedCdnIp)
                        {
                            BackfillHostHintByIp(origDstIpHostOrder, sni);
                        }
                        // Guard against cross-tenant hint bleed on shared CDN IPs when SNI is absent (ECH/IP-literal)
                        string hostHint = !string.IsNullOrEmpty(sni) ? sni : acceptHostHint;
                        string strategyKey = !string.IsNullOrEmpty(hostHint) ? hostHint.ToLowerInvariant() : dstIpStr;
                        TunTcpHandlingMode mode = ClassifyTunTcpMode(hostHint, fullVpn);

                        if (mode == TunTcpHandlingMode.DirectPassthrough)
                        {
                            if (!ensurePrimaryRemoteSock()) return;
                            TlsDpiSplitter.SendAllSocket(remoteSock, firstBuf, 0, firstLen);
                        }
                        else if (mode == TunTcpHandlingMode.RfcSafeAntiCheatSplit)
                        {
                            // NEVER apply OobSniSplit or any TLS split to Anti-Cheat domains (even when IspGameThrottlingDetected == true)!
                            if (!ensurePrimaryRemoteSock()) return;
                            TlsDpiSplitter.SendAllSocket(remoteSock, firstBuf, 0, firstLen);
                        }
                        else if (mode == TunTcpHandlingMode.RfcSafeGameSplit)
                        {
                            // NetPulse V2.1.4 Zero-Lag RFC-Safe Game TLS path (DBD/EOS/Roblox/Steam/Riot/EA/Ubisoft/PlayFab/Photon):
                            // 1. Warm cache hit -> fast single-socket probe (0-OOB, 0-fake; respects _singleRecordOnlyHosts!).
                            // 2. Cold game host -> 0-sleep intact single-record TCP split (SldRecord3Tcp1BFlush) on primarySock first
                            //    (preserves strict TLS cert pinning & WAFs while defeating TSPU SNI inspection on packet #1!).
                            // 3. Only if TSPU drops/RSTs the single-record split -> PARALLEL 0-OOB, 0-fake race
                            //    (Compact4Tcp16, Micro4FullFlush, Compact4Record, Hdr2Sni2Bulk) instead of a slow 4x serial waterfall!
                            bool isSingleRecordGame = IsSingleRecordOnlyHost(strategyKey);
                            bool gameHandled = false;
                            TunStrategyEntry cachedGameStrat;
                            long gameCutoff = NowUtcTicks() - TimeSpan.FromMinutes(30).Ticks;
                            bool hasCachedGame = _wintunStrategyCache.TryGetValue(strategyKey, out cachedGameStrat) &&
                                                 cachedGameStrat.UpdatedAtTicks >= gameCutoff &&
                                                 cachedGameStrat.Strategy != UserspaceDesyncStrategy.OobSniSplit &&
                                                 (!isSingleRecordGame || !IsMultiRecordDesyncStrategy(cachedGameStrat.Strategy));

                            if (hasCachedGame && !ensurePrimaryRemoteSock())
                            {
                                return;
                            }

                            byte[] probeBuf = RentHelloBuffer();
                            try
                            {
                                if (hasCachedGame)
                                {
                                    var gameFastSw = Stopwatch.StartNew();
                                    if (cachedGameStrat.Strategy == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush)
                                    {
                                        BypassProxyEngine.SendRfcSafeGameClientHelloSplit(remoteSock, firstBuf, firstLen, preserveSingleTlsRecord: true);
                                    }
                                    else
                                    {
                                        BypassProxyEngine.SendUserspaceStrategyPacket(remoteSock, firstBuf, firstLen, cachedGameStrat.Strategy, strategyKey, 0, false);
                                    }
                                    int gameFastTimeoutMs = ComputeForeignFastProbeTimeoutMs(cachedGameStrat.LastHandshakeMs);
                                    int pr = TryReadFirstValidTlsReply(remoteSock, probeBuf, gameFastTimeoutMs);
                                    gameFastSw.Stop();
                                    if (pr > 0)
                                    {
                                        RecordTunStrategySuccess(strategyKey, cachedGameStrat.Strategy, false,
                                            (int)Math.Min(int.MaxValue, gameFastSw.ElapsedMilliseconds), dstIpStr);
                                        if (origDstPort == 443)
                                        {
                                            ClearDead443GgcIp(origDstIpHostOrder);
                                            IspStrategyCore.ClearBlackholedTcp443Ip(origDstIpHostOrder, hostHint);
                                        }
                                        try { tunStream.WriteTimeout = 5000; } catch { }
                                        tunStream.Write(probeBuf, 0, pr);
                                        try { tunStream.WriteTimeout = Timeout.Infinite; } catch { }
                                        bridgeStrategyKey = strategyKey;
                                        bridgeStrategy = cachedGameStrat.Strategy;
                                        bridgeIsTlsBypassed = true;
                                        initialRemoteBytes = pr;
                                        gameHandled = true;
                                    }
                                    else
                                    {
                                        EvictTunStrategyCache(strategyKey);
                                        AbortCloseRaceSocket(remoteSock);
                                        remoteSock = null;
                                        hasCachedGame = false;
                                    }
                                }
                            }
                            finally
                            {
                                ReturnHelloBuffer(probeBuf);
                            }

                            if (!gameHandled)
                            {
                                // V2.2 Staggered 0-OOB, 0-fake RFC-legal game race (saves ~650ms vs 950ms serial probe!):
                                // Leg 0 @ 0ms (primarySock): intact single-record SldRecord3Tcp1BFlush;
                                // Legs 1..3 @ 80ms (or immediately on Leg 0 RST/EOF): Compact4Tcp16 + Micro4FullFlush + PlainIntact.
                                Socket primaryGameSock = remoteSock;
                                remoteSock = null;
                                UserspaceDesyncStrategy[] gameStrats;
                                bool[] gamePre;
                                int[] gameAtt;
                                bool[] gamePlain;
                                int[] gameDelays;
                                BuildStaggeredGameRaceLegs(isSingleRecordGame, out gameStrats, out gamePre, out gameAtt, out gamePlain, out gameDelays);

                                UserspaceDesyncStrategy winGameStrat;
                                bool winGamePreOob;
                                bool winGameWasPlain;
                                byte[] winGameReplyBuf;
                                int winGameReplyLen;
                                int winGameElapsedMs;

                                Socket gameWinner = TryRaceWintunForeignTlsHandshakeCore(
                                    primaryGameSock, dstIp, origDstPort, strategyKey,
                                    firstBuf, firstLen,
                                    gameStrats, gamePre, gameAtt, gamePlain, gameDelays,
                                    GameParallelRaceBudgetMs, priorityPlainWindowMs: 0,
                                    out winGameStrat, out winGamePreOob, out winGameWasPlain,
                                    out winGameReplyBuf, out winGameReplyLen, out winGameElapsedMs);

                                if (gameWinner != null)
                                {
                                    remoteSock = gameWinner;
                                    if (!winGameWasPlain)
                                    {
                                        RecordTunStrategySuccess(strategyKey, winGameStrat, false, winGameElapsedMs, dstIpStr);
                                    }
                                    if (origDstPort == 443)
                                    {
                                        ClearDead443GgcIp(origDstIpHostOrder);
                                        IspStrategyCore.ClearBlackholedTcp443Ip(origDstIpHostOrder, hostHint);
                                    }
                                    try
                                    {
                                        if (winGameReplyBuf != null && winGameReplyLen > 0)
                                        {
                                            try { tunStream.WriteTimeout = 5000; } catch { }
                                            tunStream.Write(winGameReplyBuf, 0, winGameReplyLen);
                                            try { tunStream.WriteTimeout = Timeout.Infinite; } catch { }
                                        }
                                    }
                                    finally
                                    {
                                        if (winGameReplyBuf != null) ReturnHelloBuffer(winGameReplyBuf);
                                    }
                                    bridgeStrategyKey = strategyKey;
                                    bridgeStrategy = winGameWasPlain ? UserspaceDesyncStrategy.SldRecord3Tcp1BFlush : winGameStrat;
                                    bridgeIsTlsBypassed = !winGameWasPlain;
                                    initialRemoteBytes = winGameReplyLen;
                                }
                                else
                                {
                                    if (winGameReplyBuf != null) ReturnHelloBuffer(winGameReplyBuf);
                                    EvictTunStrategyCache(strategyKey);
                                    if (origDstPort == 443 && !fullVpn && !NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive)
                                    {
                                        IspStrategyCore.RecordBlackholedTcp443Ip(origDstIpHostOrder, hostHint, false);
                                    }
                                    tunStream.Abort();
                                    return;
                                }
                            }
                        }
                        else
                        {
                            // Parallel 6-leg TLS race (Pre-Header OOB, Compact4Tcp16, Compact4Record, Post-Header OOB, Micro4FullFlush, SldRecord3Tcp1BFlush; 1200ms budget)
                            // for YouTube/GGC AND ALL Discord hosts (discord.media / discord.gg / discord.com / discordapp.*)!
                            bool isYt = (mode == TunTcpHandlingMode.YoutubeShortsOobSplit);
                            bool isDiscordRace = IsDiscordTcpRaceHost(hostHint);
                            bool isPinnedGgc443 = (origDstPort == 443 && !string.IsNullOrEmpty(hostHint) &&
                                                   DohResolver.IsClusterPinnedGgcHost(hostHint));
                            bool useParallelGgcRace = isYt || isPinnedGgc443 || isDiscordRace ||
                                (origDstPort == 443 && string.IsNullOrEmpty(hostHint) && IsKnownGgcSubnetIpv4(origDstIpHostOrder));

                            if (useParallelGgcRace)
                            {
                                if (!TryCompleteYoutubeGgcTlsFlow(
                                    tunStream, ref remoteSock, dstIp, ref dstIpStr, ref origDstIpHostOrder, origDstPort,
                                    hostHint, strategyKey, firstBuf, firstLen, synRttMs, fullVpn, isDiscordRace, isPinnedGgc443,
                                    out bridgeStrategyKey, out bridgeStrategy, out bridgeIsTlsBypassed, out bridgeIsYoutube,
                                    out initialRemoteBytes))
                                {
                                    tunStream.Abort();
                                    return;
                                }
                            }
                            else
                            {
                                bool isStrictTspuHost = !string.IsNullOrEmpty(hostHint) && PacketDesyncCodec.IsStrictTspuTargetHost(hostHint);
                                bool isOobHostileOrCf = !string.IsNullOrEmpty(hostHint) && PacketDesyncCodec.IsOobHostileOrCloudFrontHost(hostHint);
                                UserspaceDesyncStrategy curStrat;
                                bool cachedPreOob;
                                int cachedForeignLastMs;
                                bool hasCachedForeign = TryGetCachedTunStrategy(strategyKey, out curStrat, out cachedPreOob, out cachedForeignLastMs);
                                if (!hasCachedForeign)
                                {
                                    curStrat = ColdStartForeignDefaultStrategy;
                                    cachedPreOob = false;
                                }
                                else if (isOobHostileOrCf && curStrat == UserspaceDesyncStrategy.OobSniSplit)
                                {
                                    EvictTunStrategyCache(strategyKey);
                                    hasCachedForeign = false;
                                    curStrat = UserspaceDesyncStrategy.Compact4Tcp16;
                                    cachedPreOob = false;
                                }

                                if (isOobHostileOrCf)
                                {
                                    // NetPulse v2.3.0 SoundCloud/CloudFront strictly zero-OOB pure-native path (0 OOB, 0 fake):
                                    bool cfHandled = false;
                                    if (hasCachedForeign && curStrat != UserspaceDesyncStrategy.OobSniSplit)
                                    {
                                        if (!ensurePrimaryRemoteSock()) return;
                                        byte[] cfFastBuf = RentHelloBuffer();
                                        try
                                        {
                                            var cfFastSw = Stopwatch.StartNew();
                                            SendOobHostileStrategyPacket(remoteSock, firstBuf, firstLen, curStrat, strategyKey);
                                            int cfFastTimeoutMs = ComputeOobHostileFastProbeTimeoutMs(cachedForeignLastMs);
                                            int cfFastRead = TryReadFirstValidTlsReply(remoteSock, cfFastBuf, cfFastTimeoutMs);
                                            cfFastSw.Stop();
                                            if (cfFastRead > 0)
                                            {
                                                RecordTunStrategySuccess(strategyKey, curStrat, false, (int)Math.Min(int.MaxValue, cfFastSw.ElapsedMilliseconds), dstIpStr);
                                                if (origDstPort == 443)
                                                {
                                                    ClearDead443GgcIp(origDstIpHostOrder);
                                                    IspStrategyCore.ClearBlackholedTcp443Ip(origDstIpHostOrder, hostHint);
                                                }
                                                try { tunStream.WriteTimeout = 5000; } catch { }
                                                tunStream.Write(cfFastBuf, 0, cfFastRead);
                                                try { tunStream.WriteTimeout = Timeout.Infinite; } catch { }
                                                bridgeStrategyKey = strategyKey;
                                                bridgeStrategy = curStrat;
                                                bridgeIsTlsBypassed = true;
                                                bridgeIsYoutube = false;
                                                initialRemoteBytes = cfFastRead;
                                                cfHandled = true;
                                            }
                                        }
                                        catch { cfHandled = false; }
                                        finally
                                        {
                                            ReturnHelloBuffer(cfFastBuf);
                                        }

                                        if (!cfHandled)
                                        {
                                            EvictTunStrategyCache(strategyKey);
                                            AbortCloseRaceSocket(remoteSock);
                                            remoteSock = null;
                                        }
                                    }

                                    if (!cfHandled)
                                    {
                                        Socket primaryCf = remoteSock;
                                        remoteSock = null;
                                        UserspaceDesyncStrategy winCfStrat;
                                        bool winCfWasPlain;
                                        byte[] winCfReplyBuf;
                                        int winCfReplyLen;
                                        int winCfElapsedMs;
                                        int cfBudgetMs = (origDstPort == 443) ? OobHostileParallelRaceBudgetMs : 1200;

                                        Socket cfWinner = TryRaceWintunOobHostileTlsHandshake(
                                            primaryCf, dstIp, origDstPort, strategyKey,
                                            firstBuf, firstLen, cfBudgetMs,
                                            out winCfStrat, out winCfWasPlain, out winCfReplyBuf, out winCfReplyLen, out winCfElapsedMs);

                                        if (cfWinner != null)
                                        {
                                            remoteSock = cfWinner;
                                            if (!winCfWasPlain)
                                            {
                                                RecordTunStrategySuccess(strategyKey, winCfStrat, false, winCfElapsedMs, dstIpStr);
                                            }
                                            if (origDstPort == 443)
                                            {
                                                ClearDead443GgcIp(origDstIpHostOrder);
                                                IspStrategyCore.ClearBlackholedTcp443Ip(origDstIpHostOrder, hostHint);
                                            }
                                            try
                                            {
                                                if (winCfReplyBuf != null && winCfReplyLen > 0)
                                                {
                                                    try { tunStream.WriteTimeout = 5000; } catch { }
                                                    tunStream.Write(winCfReplyBuf, 0, winCfReplyLen);
                                                    try { tunStream.WriteTimeout = Timeout.Infinite; } catch { }
                                                }
                                            }
                                            finally
                                            {
                                                if (winCfReplyBuf != null) ReturnHelloBuffer(winCfReplyBuf);
                                            }
                                            bridgeStrategyKey = strategyKey;
                                            bridgeStrategy = winCfWasPlain ? UserspaceDesyncStrategy.Compact4Tcp16 : winCfStrat;
                                            bridgeIsTlsBypassed = !winCfWasPlain;
                                            bridgeIsYoutube = false;
                                            initialRemoteBytes = winCfReplyLen;
                                        }
                                        else
                                        {
                                            if (winCfReplyBuf != null) ReturnHelloBuffer(winCfReplyBuf);
                                            EvictTunStrategyCache(strategyKey);
                                            bool vpnNowCf = fullVpn || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                                            if (origDstPort == 443 && !isDiscordRace && !vpnNowCf)
                                            {
                                                IspStrategyCore.RecordBlackholedTcp443Ip(origDstIpHostOrder, hostHint, isStrictTspuHost);
                                                Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                                            }
                                            tunStream.Abort();
                                            return;
                                        }
                                    }
                                }
                                else
                                {
                                    // NetPulse V2.1.4 Cert-Safe Pure-Native Foreign TLS Path:
                                    // 1. Single-record-only self-healed host (client previously rejected multi-record fallback cert):
                                    //    force strictly intact single-record paths (SldRecord3Tcp1BFlush / PlainIntact), evicting any multi-record cache.
                                    // 2. Warm cache hit -> single-socket fast-probe (450-900ms); on miss, evict & enter parallel race.
                                    // 3. Cold UNLISTED / non-strict foreign host (!isStrictTspuHost && !hasCachedForeign && !isSingleRecordOnly):
                                    //    race PlainIntact + SldRecord3Tcp1BFlush + Compact4Tcp16 + PreOob + Micro4FullFlush in parallel @ t=0ms
                                    //    (PlainIntact priority hold <=120ms applies ONLY to bank/WAF allowlist hosts).
                                    // 4. Cold STRICT TSPU host (isStrictTspuHost): race immediately with 0ms delay!
                                    bool foreignHandled = false;
                                    bool hadWarmCacheAttempt = false;
                                    bool isSingleRecordOnly = IsSingleRecordOnlyHost(strategyKey);
                                    if (isSingleRecordOnly && hasCachedForeign && IsMultiRecordDesyncStrategy(curStrat))
                                    {
                                        EvictTunStrategyCache(strategyKey);
                                        hasCachedForeign = false;
                                        curStrat = UserspaceDesyncStrategy.SldRecord3Tcp1BFlush;
                                        cachedPreOob = false;
                                    }

                                    if (hasCachedForeign)
                                    {
                                        hadWarmCacheAttempt = true;
                                        if (!ensurePrimaryRemoteSock()) return;
                                        byte[] foreignFastBuf = RentHelloBuffer();
                                        try
                                        {
                                            int foreignFastAttempt = (curStrat == UserspaceDesyncStrategy.OobSniSplit && !cachedPreOob) ? 1 : 0;
                                            var foreignFastSw = Stopwatch.StartNew();
                                            if (curStrat == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush)
                                            {
                                                BypassProxyEngine.SendRfcSafeGameClientHelloSplit(remoteSock, firstBuf, firstLen, preserveSingleTlsRecord: true);
                                            }
                                            else
                                            {
                                                BypassProxyEngine.SendUserspaceStrategyPacket(
                                                    remoteSock, firstBuf, firstLen, curStrat, strategyKey, foreignFastAttempt,
                                                    curStrat == UserspaceDesyncStrategy.OobSniSplit && cachedPreOob);
                                            }
                                            int foreignFastTimeoutMs = ComputeForeignFastProbeTimeoutMs(cachedForeignLastMs);
                                            int foreignFastRead = TryReadFirstValidTlsReply(remoteSock, foreignFastBuf, foreignFastTimeoutMs);
                                            foreignFastSw.Stop();
                                            if (foreignFastRead > 0)
                                            {
                                                RecordTunStrategySuccess(
                                                    strategyKey, curStrat, cachedPreOob,
                                                    (int)Math.Min(int.MaxValue, foreignFastSw.ElapsedMilliseconds), dstIpStr);
                                                if (origDstPort == 443)
                                                {
                                                    ClearDead443GgcIp(origDstIpHostOrder);
                                                    IspStrategyCore.ClearBlackholedTcp443Ip(origDstIpHostOrder, hostHint);
                                                }
                                                try { tunStream.WriteTimeout = 5000; } catch { }
                                                tunStream.Write(foreignFastBuf, 0, foreignFastRead);
                                                try { tunStream.WriteTimeout = Timeout.Infinite; } catch { }
                                                bridgeStrategyKey = strategyKey;
                                                bridgeStrategy = curStrat;
                                                bridgeIsTlsBypassed = true;
                                                bridgeIsYoutube = false;
                                                initialRemoteBytes = foreignFastRead;
                                                foreignHandled = true;
                                            }
                                        }
                                        catch { foreignHandled = false; }
                                        finally
                                        {
                                            ReturnHelloBuffer(foreignFastBuf);
                                        }

                                        if (!foreignHandled)
                                        {
                                            EvictTunStrategyCache(strategyKey);
                                            AbortCloseRaceSocket(remoteSock);
                                            remoteSock = null;
                                            hasCachedForeign = false;
                                            curStrat = isSingleRecordOnly ? UserspaceDesyncStrategy.SldRecord3Tcp1BFlush : ColdStartForeignDefaultStrategy;
                                            cachedPreOob = false;
                                        }
                                    }

                                    if (!foreignHandled)
                                    {
                                        Socket primaryForeign = remoteSock;
                                        remoteSock = null;
                                        UserspaceDesyncStrategy winForeignStrat;
                                        bool winForeignPreOob;
                                        bool winForeignWasPlain;
                                        byte[] winForeignReplyBuf;
                                        int winForeignReplyLen;
                                        int winForeignElapsedMs;
                                        int foreignBudgetMs = (origDstPort == 443) ? NonGgcParallelRaceBudgetMs : 1500;
                                        bool allowOobLeg = !isSingleRecordOnly && !isOobHostileOrCf &&
                                            (string.IsNullOrEmpty(hostHint) ||
                                             (!PacketDesyncCodec.IsPureDomesticDomain(hostHint) &&
                                              !PacketDesyncCodec.IsAntiCheatDomain(hostHint) &&
                                              !PacketDesyncCodec.IsPassthroughGameDomain(hostHint)));

                                        Socket foreignWinner;
                                        if (!hadWarmCacheAttempt && ShouldProbePlainIntactFirst(isStrictTspuHost, hasCachedForeign, isSingleRecordOnly))
                                        {
                                            // v2.3.3 OOB-Safe Parallel Plain-First Race:
                                            // - Non-strict unlisted foreign hosts: PlainIntact + Sld3 + Compact4Tcp16 + Micro4FullFlush @ 0ms,
                                            //   while keeping OobSniSplit staggered at PlainFirstMultiRecordStaggerMs (150ms) so OOB-hostile
                                            //   custom origins aren't poisoned at t=0ms!
                                            // - Known bank/WAF allowlist hosts keep full 150ms stagger + PlainIntact priority window.
                                            UserspaceDesyncStrategy[] stStrats;
                                            bool[] stPre;
                                            int[] stAtt;
                                            bool[] stPlain;
                                            int[] stDelays;
                                            BuildStaggeredPlainFirstRaceLegs(allowOobLeg, out stStrats, out stPre, out stAtt, out stPlain, out stDelays);
                                            bool isBankOrWaf = IsPlainFirstBankOrWafHost(hostHint);
                                            if (!isBankOrWaf && stDelays != null)
                                            {
                                                for (int di = 0; di < stDelays.Length; di++)
                                                {
                                                    if (stStrats[di] != UserspaceDesyncStrategy.OobSniSplit)
                                                    {
                                                        stDelays[di] = 0;
                                                    }
                                                }
                                            }
                                            int plainWindowMs = isBankOrWaf ? NonStrictPlainFirstTimeoutMs : 0;
                                            foreignWinner = TryRaceWintunForeignTlsHandshakeCore(
                                                primaryForeign, dstIp, origDstPort, strategyKey,
                                                firstBuf, firstLen,
                                                stStrats, stPre, stAtt, stPlain, stDelays,
                                                foreignBudgetMs, priorityPlainWindowMs: plainWindowMs,
                                                out winForeignStrat, out winForeignPreOob, out winForeignWasPlain,
                                                out winForeignReplyBuf, out winForeignReplyLen, out winForeignElapsedMs);
                                        }
                                        else
                                        {
                                            bool includePlainLeg = isSingleRecordOnly || (!isStrictTspuHost && !hasCachedForeign);
                                            UserspaceDesyncStrategy raceLeg0Strat = isSingleRecordOnly
                                                ? UserspaceDesyncStrategy.SldRecord3Tcp1BFlush
                                                : curStrat;

                                            foreignWinner = TryRaceWintunForeignTlsHandshake(
                                                primaryForeign, dstIp, origDstPort, strategyKey,
                                                firstBuf, firstLen, raceLeg0Strat, cachedPreOob, foreignBudgetMs,
                                                allowOobLeg, includePlainLeg,
                                                out winForeignStrat, out winForeignPreOob, out winForeignWasPlain,
                                                out winForeignReplyBuf, out winForeignReplyLen, out winForeignElapsedMs,
                                                singleRecordOnly: isSingleRecordOnly);
                                        }

                                        if (foreignWinner != null)
                                        {
                                            remoteSock = foreignWinner;
                                            if (!winForeignWasPlain)
                                            {
                                                RecordTunStrategySuccess(strategyKey, winForeignStrat, winForeignPreOob, winForeignElapsedMs, dstIpStr);
                                            }
                                            if (origDstPort == 443)
                                            {
                                                ClearDead443GgcIp(origDstIpHostOrder);
                                                IspStrategyCore.ClearBlackholedTcp443Ip(origDstIpHostOrder, hostHint);
                                            }
                                            try
                                            {
                                                if (winForeignReplyBuf != null && winForeignReplyLen > 0)
                                                {
                                                    try { tunStream.WriteTimeout = 5000; } catch { }
                                                    tunStream.Write(winForeignReplyBuf, 0, winForeignReplyLen);
                                                    try { tunStream.WriteTimeout = Timeout.Infinite; } catch { }
                                                }
                                            }
                                            finally
                                            {
                                                if (winForeignReplyBuf != null) ReturnHelloBuffer(winForeignReplyBuf);
                                            }
                                            bridgeStrategyKey = strategyKey;
                                            bridgeStrategy = winForeignWasPlain ? ColdStartForeignDefaultStrategy : winForeignStrat;
                                            bridgeIsTlsBypassed = !winForeignWasPlain;
                                            bridgeIsYoutube = false;
                                            initialRemoteBytes = winForeignReplyLen;
                                        }
                                        else
                                        {
                                            if (winForeignReplyBuf != null) ReturnHelloBuffer(winForeignReplyBuf);
                                            EvictTunStrategyCache(strategyKey);
                                            bool vpnNowForeign = fullVpn || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                                            if (origDstPort == 443 && !isDiscordRace && !vpnNowForeign)
                                            {
                                                // Direct TCP/TLS genuinely failed across all strategies: record host-scoped failure (2-strike for non-strict hosts)
                                                IspStrategyCore.RecordBlackholedTcp443Ip(origDstIpHostOrder, hostHint, isStrictTspuHost);
                                                Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                                            }
                                            tunStream.Abort();
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    else if (!fullVpn && TlsDpiSplitter.FindHttpHostSplit(firstBuf, firstLen) > 0)
                    {
                        if (!ensurePrimaryRemoteSock()) return;
                        string httpHost = TryExtractHttpHostHeader(firstBuf, firstLen);
                        if (!string.IsNullOrEmpty(httpHost) &&
                            (PacketDesyncCodec.IsPureDomesticDomain(httpHost) ||
                             PacketDesyncCodec.IsNcsiOrConnectivityDomain(httpHost) ||
                             IsNcsiOrConnectivityCheckDomain(httpHost) ||
                             PacketDesyncCodec.IsAntiCheatDomain(httpHost) ||
                             PacketDesyncCodec.IsPassthroughGameDomain(httpHost) ||
                             PacketDesyncCodec.IsPkiOrStrictHttpHost(httpHost)))
                        {
                            // Never fragment NCSI, domestic, game, anti-cheat, or PKI (OCSP/CRL) HTTP requests!
                            TlsDpiSplitter.SendAllSocket(remoteSock, firstBuf, 0, firstLen);
                        }
                        else
                        {
                            TlsDpiSplitter.SendFirstPacketUserspaceV4(remoteSock, firstBuf, firstLen, UserspaceDesyncStrategy.Compact4Record, dstIpStr);
                        }
                    }
                    else
                    {
                        if (!ensurePrimaryRemoteSock()) return;
                        TlsDpiSplitter.SendAllSocket(remoteSock, firstBuf, 0, firstLen);
                    }
                }

                // Hand off to zero-blocked-thread IOCP TunAsyncTcpBridge (eliminates ThreadPool starvation at 250+ Mbps!)
                int bridgeId = Interlocked.Increment(ref _nextBridgeId);
                var bridge = new TunAsyncTcpBridge(
                    this, bridgeId, tunStream, remoteSock,
                    bridgeStrategyKey, dstIpStr, origDstIpHostOrder, origDstPort, bridgeStrategy,
                    bridgeIsTlsBypassed, bridgeIsYoutube, initialRemoteBytes,
                    ignoreOwnerRunning: false, lazyClientHelloBypass: lazyClientHelloBypass);
                handedOffToBridge = true;
                bridge.Start();
            }
            catch
            {
                if (!handedOffToBridge)
                {
                    try { tunStream.Abort(); } catch { }
                }
            }
            finally
            {
                if (firstBuf != null)
                {
                    ReturnHelloBuffer(firstBuf);
                }
                if (!handedOffToBridge)
                {
                    if (remoteSock != null) AbortCloseRaceSocket(remoteSock);
                    try { tunStream.Dispose(); } catch { }
                }
            }
        }

        private bool TryCompleteYoutubeGgcTlsFlow(
            TunTcpStream tunStream,
            ref Socket remoteSock,
            IPAddress dstIp,
            ref string dstIpStr,
            ref uint origDstIpHostOrder,
            ushort origDstPort,
            string hostHint,
            string strategyKey,
            byte[] firstBuf,
            int firstLen,
            int synRttMs,
            bool fullVpn,
            bool isDiscordRace,
            bool isPinnedGgc443,
            out string bridgeStrategyKey,
            out UserspaceDesyncStrategy bridgeStrategy,
            out bool bridgeIsTlsBypassed,
            out bool bridgeIsYoutube,
            out long initialRemoteBytes)
        {
            bridgeStrategyKey = null;
            bridgeStrategy = ColdStartForeignDefaultStrategy;
            bridgeIsTlsBypassed = false;
            bridgeIsYoutube = false;
            initialRemoteBytes = 0;

            if (!isDiscordRace)
            {
                TouchYoutubeOrGgcActivity();
            }

            bool isLocalGgcEntry = !isDiscordRace && IsLocalIspOrNonGoogleGgc(origDstIpHostOrder, hostHint);
            bool siblingRetried = false;
            uint failedLocalOrigIp = 0u;
            bool failedLocalAlreadyDead = false;
            bool failedLocalStrikeRecorded = false;
            // If this local ISP GGC IP (e.g. dead rr4..rr9 95.181.16.15-.20) is already marked dead-443,
            // transparently jump straight to a healthy sibling in the same sn-* cluster in <1ms!
            if (origDstPort == 443 && !fullVpn && isLocalGgcEntry && ShouldRouteDead443Immediately(origDstIpHostOrder, hostHint))
            {
                uint deadSiblingIp;
                if (TryPickLiveLocalGgcSiblingIp(origDstIpHostOrder, hostHint, out deadSiblingIp))
                {
                    if (remoteSock != null) { AbortCloseRaceSocket(remoteSock); remoteSock = null; }
                    failedLocalOrigIp = origDstIpHostOrder;
                    failedLocalAlreadyDead = true;
                    origDstIpHostOrder = deadSiblingIp;
                    dstIp = Ipv4FromHostOrder(deadSiblingIp);
                    dstIpStr = PacketDesyncCodec.FormatIPv4(deadSiblingIp);
                    siblingRetried = true;
                }
                else
                {
                    Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                    return false;
                }
            }

            bool isGoogleApisTarget = !string.IsNullOrEmpty(strategyKey) &&
                strategyKey.EndsWith(".googleapis.com", StringComparison.OrdinalIgnoreCase);
            UserspaceDesyncStrategy cachedStrat;
            bool cachedPreOob;
            int cachedLastMs;
            // v2.4.0: Re-enable warm cache fast-probe for healthy GGCs (including non-95.181.16.* ISP GGCs & global GGCs)
            // so healthy shards complete in 1 socket without spawning 6-leg races; misses evict cache and fall straight into the race.
            // On *.googleapis.com, skip stale non-OobPre cache entries so youtubei.googleapis.com upgrades straight to OobPre.
            if (!siblingRetried &&
                !ShouldRouteDead443Immediately(origDstIpHostOrder, hostHint) &&
                TryGetCachedTunStrategy(strategyKey, out cachedStrat, out cachedPreOob, out cachedLastMs) &&
                (!isGoogleApisTarget || cachedStrat == UserspaceDesyncStrategy.OobSniSplit))
            {
                if (remoteSock == null)
                {
                    bool isUltraLocalGgcIp = IsLocalIspGgcIpv4(origDstIpHostOrder);
                    bool isLocalGgcIpFast = IsLocalIspOrNonGoogleGgc(origDstIpHostOrder, hostHint);
                    int fastSynTimeoutMs = isUltraLocalGgcIp ? LocalIspGgcSynTimeoutMs : (origDstPort == 443 ? ForeignHttpsSynTimeoutMs : 3500);
                    remoteSock = DialPhysicalOutboundTcp(dstIp, origDstPort, fastSynTimeoutMs, out synRttMs);
                    if (remoteSock == null)
                    {
                        bool vpnNowFast = fullVpn || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                        if (origDstPort == 443 && !vpnNowFast && isLocalGgcIpFast)
                        {
                            RecordGgcRaceFailure(origDstIpHostOrder);
                            uint synSiblingIp;
                            if (!siblingRetried && TryPickLiveLocalGgcSiblingIp(origDstIpHostOrder, hostHint, out synSiblingIp))
                            {
                                failedLocalOrigIp = origDstIpHostOrder;
                                failedLocalStrikeRecorded = true;
                                origDstIpHostOrder = synSiblingIp;
                                dstIp = Ipv4FromHostOrder(synSiblingIp);
                                dstIpStr = PacketDesyncCodec.FormatIPv4(synSiblingIp);
                                siblingRetried = true;
                            }
                            else
                            {
                                Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                                return false;
                            }
                        }
                        else
                        {
                            if (origDstPort == 443 && !vpnNowFast && !isDiscordRace)
                            {
                                if (!IspStrategyCore.IsSharedAnycastCdnIpv4(origDstIpHostOrder) &&
                                    IsGoogleGlobalGgcIpv4(origDstIpHostOrder) &&
                                    RecordGgcRaceFailure(origDstIpHostOrder))
                                {
                                    PromoteConfirmedDead443GlobalGgc(origDstIpHostOrder, hostHint, isPinnedGgc443);
                                }
                                else
                                {
                                    IspStrategyCore.RecordBlackholedTcp443Ip(origDstIpHostOrder, hostHint, false);
                                }
                                Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                            }
                            return false;
                        }
                    }
                }
                if (remoteSock != null)
                {
                    byte[] fastProbeBuf = RentHelloBuffer();
                    try
                    {
                        int fastAttempt = (cachedStrat == UserspaceDesyncStrategy.OobSniSplit && !cachedPreOob) ? 1 : 0;
                        var fastSw = Stopwatch.StartNew();
                        BypassProxyEngine.SendUserspaceStrategyPacket(
                            remoteSock, firstBuf, firstLen, cachedStrat, strategyKey, fastAttempt,
                            cachedStrat == UserspaceDesyncStrategy.OobSniSplit && cachedPreOob);
                        int fastProbeTimeoutMs = ComputeCachedGgcFastProbeTimeoutMs(origDstIpHostOrder, cachedLastMs);
                        int fastRead = TryReadFirstValidTlsReply(remoteSock, fastProbeBuf, fastProbeTimeoutMs);
                        fastSw.Stop();
                        if (fastRead > 0)
                        {
                            int fastElapsedMs = (int)Math.Min(int.MaxValue, fastSw.ElapsedMilliseconds);
                            RecordTunStrategySuccess(strategyKey, cachedStrat, cachedPreOob, fastElapsedMs, dstIpStr);
                            if (origDstPort == 443)
                            {
                                ClearDead443GgcIp(origDstIpHostOrder);
                                IspStrategyCore.ClearBlackholedTcp443Ip(origDstIpHostOrder, hostHint);
                                RecordLiveLocalGgcClusterIp(origDstIpHostOrder, hostHint);
                                if (isPinnedGgc443)
                                {
                                    int feedbackRttMs = synRttMs > 0 ? synRttMs : Math.Max(1, Math.Min(10000, fastElapsedMs));
                                    DohResolver.RecordPopHealthFeedback(origDstIpHostOrder, feedbackRttMs, false);
                                }
                            }
                            try { tunStream.WriteTimeout = 5000; } catch { }
                            tunStream.Write(fastProbeBuf, 0, fastRead);
                            try { tunStream.WriteTimeout = Timeout.Infinite; } catch { }
                            bridgeStrategyKey = strategyKey;
                            bridgeStrategy = cachedStrat;
                            bridgeIsTlsBypassed = true;
                            bridgeIsYoutube = !isDiscordRace;
                            initialRemoteBytes = fastRead;
                            return true;
                        }
                        else
                        {
                            // Warm fast-path missed -> ALWAYS evict stale strategy cache & fall straight into parallel race!
                            EvictTunStrategyCache(strategyKey);
                            AbortCloseRaceSocket(remoteSock);
                            remoteSock = null;
                        }
                    }
                    finally
                    {
                        ReturnHelloBuffer(fastProbeBuf);
                    }
                }
            }

            retryLocalSibling:
            Socket primaryForRace = remoteSock;
            remoteSock = null;
            UserspaceDesyncStrategy winStrat;
            bool winPreOob;
            byte[] winReplyBuf;
            int winReplyLen;
            int winElapsedMs;
            int winSynRttMs;
            int ggcBudgetMs = ComputeGgcRaceBudgetMs(origDstIpHostOrder, hostHint, synRttMs);

            Socket raceWinner = TryRaceWintunGgcTlsHandshake(
                primaryForRace, dstIp, origDstIpHostOrder, origDstPort, strategyKey,
                firstBuf, firstLen, ggcBudgetMs, isPriorityGgc: !isDiscordRace, isDiscordRace: isDiscordRace,
                out winStrat, out winPreOob, out winReplyBuf, out winReplyLen, out winElapsedMs, out winSynRttMs,
                cancelStream: tunStream);

            if (raceWinner != null)
            {
                remoteSock = raceWinner;
                RecordTunStrategySuccess(strategyKey, winStrat, winPreOob, winElapsedMs, dstIpStr);
                if (origDstPort == 443)
                {
                    // v2.4.0: Do NOT re-call RecordDead443GgcIp for already-dead IPs (stops eternal 45s TTL refresh)
                    // and route any unrecorded sibling-failover failure through 2-strike RecordGgcRaceFailure (no 1-strike bypass).
                    if (failedLocalOrigIp != 0u && failedLocalOrigIp != origDstIpHostOrder &&
                        !failedLocalAlreadyDead && !failedLocalStrikeRecorded)
                    {
                        RecordGgcRaceFailure(failedLocalOrigIp);
                    }
                    ClearDead443GgcIp(origDstIpHostOrder);
                    IspStrategyCore.ClearBlackholedTcp443Ip(origDstIpHostOrder, hostHint);
                    RecordLiveLocalGgcClusterIp(origDstIpHostOrder, hostHint);
                    if (isPinnedGgc443)
                    {
                        int raceFeedbackRttMs = winSynRttMs > 0
                            ? winSynRttMs
                            : (synRttMs > 0 ? synRttMs : Math.Max(1, Math.Min(10000, winElapsedMs)));
                        DohResolver.RecordPopHealthFeedback(origDstIpHostOrder, raceFeedbackRttMs, false);
                    }
                }
                try
                {
                    if (winReplyBuf != null && winReplyLen > 0)
                    {
                        try { tunStream.WriteTimeout = 5000; } catch { }
                        tunStream.Write(winReplyBuf, 0, winReplyLen);
                        try { tunStream.WriteTimeout = Timeout.Infinite; } catch { }
                    }
                }
                finally
                {
                    if (winReplyBuf != null) ReturnHelloBuffer(winReplyBuf);
                }
                bridgeStrategyKey = strategyKey;
                bridgeStrategy = winStrat;
                bridgeIsTlsBypassed = true;
                bridgeIsYoutube = !isDiscordRace;
                initialRemoteBytes = winReplyLen;
                return true;
            }

            if (winReplyBuf != null) ReturnHelloBuffer(winReplyBuf);
            if (tunStream != null && tunStream.IsClosedOrAborted)
                return false;
            bool vpnNowGgc = fullVpn || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
            bool localRaceFailureRecorded = false;
            bool localThresholdReached = false;
            if (origDstPort == 443 && !isDiscordRace && !vpnNowGgc && IsLocalIspOrNonGoogleGgc(origDstIpHostOrder, hostHint))
            {
                localRaceFailureRecorded = true;
                localThresholdReached = RecordGgcRaceFailure(origDstIpHostOrder);
                uint failSiblingIp;
                if (!siblingRetried && TryPickLiveLocalGgcSiblingIp(origDstIpHostOrder, hostHint, out failSiblingIp))
                {
                    failedLocalOrigIp = origDstIpHostOrder;
                    failedLocalStrikeRecorded = true;
                    origDstIpHostOrder = failSiblingIp;
                    dstIp = Ipv4FromHostOrder(failSiblingIp);
                    dstIpStr = PacketDesyncCodec.FormatIPv4(failSiblingIp);
                    siblingRetried = true;
                    goto retryLocalSibling;
                }
            }
            EvictTunStrategyCache(strategyKey);
            if (origDstPort == 443 && !isDiscordRace && !vpnNowGgc)
            {
                // Full pure-native parallel race failure promotes natively on 2-strike threshold
                // (local ISP GGC capped at 45s TTL / 20s probe; dedicated global Google GGC promoted directly with persistence).
                // v2.4.0: Call RecordGgcRaceFailure ONCE per failed IP (skip when local ISP branch already recorded it).
                // NEVER poison Cloudflare Discord IPs or ANY local ISP GGC into 600s blackhole!
                bool thresholdReached = localRaceFailureRecorded
                    ? localThresholdReached
                    : RecordGgcRaceFailure(origDstIpHostOrder);
                if (thresholdReached)
                {
                    if (!IsLocalIspOrNonGoogleGgc(origDstIpHostOrder, hostHint))
                    {
                        if (IsGoogleGlobalGgcIpv4(origDstIpHostOrder))
                        {
                            PromoteConfirmedDead443GlobalGgc(origDstIpHostOrder, hostHint, isPinnedGgc443);
                        }
                        else
                        {
                            IspStrategyCore.RecordBlackholedTcp443Ip(origDstIpHostOrder, hostHint, true);
                        }
                    }
                    if (isPinnedGgc443)
                    {
                        DohResolver.RecordPopHealthFeedback(origDstIpHostOrder, -1, true);
                    }
                }
                Interlocked.Increment(ref _blackholedGgcFastFailsCount);
            }
            return false;
        }

        private void HandleUpgradedLazyYoutubeClientHello(TunTcpStream tunStream, uint origDstIpHostOrder, ushort origDstPort, byte[] firstBuf)
        {
            SyncWorkerThreadAntiThrottle();
            Socket remoteSock = null;
            bool handedOffToBridge = false;
            try
            {
                if (!_running || tunStream == null || firstBuf == null || firstBuf.Length == 0)
                    return;

                string dstIpStr = PacketDesyncCodec.FormatIPv4(origDstIpHostOrder);
                bool fullVpn = _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                bool isSharedCdnIp = IspStrategyCore.IsSharedAnycastCdnIpv4(origDstIpHostOrder);
                string sni = (firstBuf.Length >= 5 && TlsDpiSplitter.LooksLikeClientHello(firstBuf, firstBuf.Length))
                    ? TlsDpiSplitter.ExtractSniHostname(firstBuf, firstBuf.Length)
                    : null;
                if (!string.IsNullOrEmpty(sni) && !isSharedCdnIp)
                {
                    BackfillHostHintByIp(origDstIpHostOrder, sni);
                }
                HostHintEntry hintEntry;
                string cachedHint = (!isSharedCdnIp &&
                    _hostHintByIp.TryGetValue(origDstIpHostOrder, out hintEntry) && hintEntry != null)
                    ? hintEntry.Host
                    : null;
                string hostHint = !string.IsNullOrEmpty(sni) ? sni : cachedHint;
                string strategyKey = !string.IsNullOrEmpty(hostHint) ? hostHint.ToLowerInvariant() : dstIpStr;
                bool isPinnedGgc443 = (origDstPort == 443 && !string.IsNullOrEmpty(hostHint) &&
                                       DohResolver.IsClusterPinnedGgcHost(hostHint));

                if (origDstPort == 443 && !fullVpn && !isSharedCdnIp && ShouldRouteDead443Immediately(origDstIpHostOrder, hostHint))
                {
                    Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                    return;
                }

                IPAddress dstIp = IPAddress.Parse(dstIpStr);
                int synRttMs = 0;
                // Defer dial into TryCompleteYoutubeGgcTlsFlow on port 443 so upgraded lazy global GGC preconnects
                // jump straight into parallel Wave 1 without wasting 1 serial SYN RTT!
                if (origDstPort != 443 || fullVpn)
                {
                    bool isLocalGgcIp = IsLocalIspGgcIpv4(origDstIpHostOrder);
                    int synTimeoutMs = isLocalGgcIp ? LocalIspGgcSynTimeoutMs : (origDstPort == 443 ? ForeignHttpsSynTimeoutMs : 3500);
                    remoteSock = DialPhysicalOutboundTcp(dstIp, origDstPort, synTimeoutMs, out synRttMs);
                    if (remoteSock == null)
                    {
                        bool vpnNowSyn = fullVpn || _vpnPausedRoutes || NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                        if (origDstPort == 443 && !vpnNowSyn && isLocalGgcIp)
                        {
                            RecordGgcRaceFailure(origDstIpHostOrder);
                            Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                            return;
                        }
                        if (origDstPort == 443 && !vpnNowSyn)
                        {
                            if (!isSharedCdnIp && IsGoogleGlobalGgcIpv4(origDstIpHostOrder) && RecordGgcRaceFailure(origDstIpHostOrder))
                            {
                                PromoteConfirmedDead443GlobalGgc(origDstIpHostOrder, hostHint, isPinnedGgc443);
                            }
                            else
                            {
                                IspStrategyCore.RecordBlackholedTcp443Ip(origDstIpHostOrder, hostHint, false);
                            }
                            Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                        }
                        return;
                    }
                }

                string bridgeStrategyKey;
                UserspaceDesyncStrategy bridgeStrategy;
                bool bridgeIsTlsBypassed;
                bool bridgeIsYoutube;
                long initialRemoteBytes;
                if (!TryCompleteYoutubeGgcTlsFlow(
                    tunStream, ref remoteSock, dstIp, ref dstIpStr, ref origDstIpHostOrder, origDstPort,
                    hostHint, strategyKey, firstBuf, firstBuf.Length, synRttMs, fullVpn, false, isPinnedGgc443,
                    out bridgeStrategyKey, out bridgeStrategy, out bridgeIsTlsBypassed, out bridgeIsYoutube,
                    out initialRemoteBytes))
                {
                    return;
                }

                int bridgeId = Interlocked.Increment(ref _nextBridgeId);
                var bridge = new TunAsyncTcpBridge(
                    this, bridgeId, tunStream, remoteSock,
                    bridgeStrategyKey, dstIpStr, origDstIpHostOrder, origDstPort, bridgeStrategy,
                    bridgeIsTlsBypassed, bridgeIsYoutube, initialRemoteBytes,
                    ignoreOwnerRunning: false, lazyClientHelloBypass: false);
                handedOffToBridge = true;
                bridge.Start();
            }
            catch { }
            finally
            {
                if (!handedOffToBridge)
                {
                    if (remoteSock != null) AbortCloseRaceSocket(remoteSock);
                    try { tunStream?.Abort(); } catch { }
                    try { tunStream?.Dispose(); } catch { }
                }
            }
        }

        internal static string TryExtractHttpHostHeader(byte[] buf, int len)
        {
            if (buf == null || len < 16) return null;
            int scanEnd = Math.Min(len, 1024);
            string head = System.Text.Encoding.ASCII.GetString(buf, 0, scanEnd);
            int idx = head.IndexOf("\nHost:", StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return null;
            int start = idx + 6;
            while (start < head.Length && (head[start] == ' ' || head[start] == '\t')) start++;
            int end = head.IndexOfAny(new[] { '\r', '\n', ':' }, start);
            if (end <= start) return null;
            return head.Substring(start, end - start).Trim();
        }

        private static int TryReadFirstValidTlsReply(Socket sock, byte[] buf, int timeoutMs)
        {
            if (sock == null || buf == null || buf.Length < 5) return -1;
            try
            {
                long deadlineTicks = DateTime.UtcNow.AddMilliseconds(Math.Max(50, timeoutMs)).Ticks;
                int totalRead = 0;
                while (totalRead < 5)
                {
                    int remMs = (int)((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                    if (remMs <= 10) break;
                    sock.ReceiveTimeout = remMs;
                    int n = sock.Receive(buf, totalRead, buf.Length - totalRead, SocketFlags.None);
                    if (n <= 0) break;
                    totalRead += n;
                    if (totalRead >= 1 && buf[0] != 0x16) break;
                    if (totalRead >= 2 && buf[1] != 0x03) break;
                }
                sock.ReceiveTimeout = 0;
                if (totalRead >= 5 &&
                    buf[0] == 0x16 && buf[1] == 0x03 &&
                    !TlsDpiSplitter.LooksLikeFatalTlsAlert(buf, totalRead) &&
                    !TlsDpiSplitter.LooksLikeIspBlockRedirect(buf, totalRead))
                {
                    return totalRead;
                }
                return -1;
            }
            catch
            {
                try { sock.ReceiveTimeout = 0; } catch { }
                return -1;
            }
        }

        private static void WaitForWintunRingDrain(int retry)
        {
            if (retry < 4)
                Thread.Yield();
            else if (retry < 8)
                Thread.Sleep(0);
            else
                Thread.Sleep(1);
        }

        private void WriteHighPriorityPacketToTun(byte[] pkt, int len)
        {
            if (!_running || _session == IntPtr.Zero || pkt == null || len <= 0) return;
            Interlocked.Increment(ref _tunHighPrioPending);
            try
            {
                // High-priority lane for game/voice UDP, QUIC VN, DNS, ICMP, and small TCP ACKs:
                // jumps strictly ahead of bulk TCP batches (worst-case wait <= 1 bulk packet!).
                for (int retry = 0; retry < WintunRingFullMaxRetries && _running; retry++)
                {
                    lock (_tunSendLock)
                    {
                        if (!_running || _session == IntPtr.Zero) return;
                        IntPtr dst = WintunNative.WintunAllocateSendPacket(_session, (uint)len);
                        if (dst != IntPtr.Zero)
                        {
                            Marshal.Copy(pkt, 0, dst, len);
                            WintunNative.WintunSendPacket(_session, dst);
                            return;
                        }
                    }
                    WaitForWintunRingDrain(retry);
                }
                if (_running)
                {
                    Interlocked.Increment(ref _tunRingFullDrops);
                }
            }
            finally
            {
                if (Interlocked.Decrement(ref _tunHighPrioPending) == 0)
                {
                    lock (_tunHighPrioGate)
                    {
                        Monitor.PulseAll(_tunHighPrioGate);
                    }
                }
            }
        }

        private void WritePacketToTun(byte[] pkt, int len)
        {
            if (!_running || _session == IntPtr.Zero || pkt == null || len <= 0) return;
            // Small packets (TCP ACKs/SYN-ACK/FIN/RST, DNS, small UDP) take the priority lane automatically.
            if (len <= 128)
            {
                WriteHighPriorityPacketToTun(pkt, len);
                return;
            }
            // Larger single packet yields to any active high-priority waiters.
            for (int retry = 0; retry < WintunRingFullMaxRetries && _running; retry++)
            {
                if (Volatile.Read(ref _tunHighPrioPending) > 0)
                {
                    lock (_tunHighPrioGate)
                    {
                        if (Volatile.Read(ref _tunHighPrioPending) > 0 && _running)
                            Monitor.Wait(_tunHighPrioGate, 1);
                    }
                }
                lock (_tunSendLock)
                {
                    if (!_running || _session == IntPtr.Zero) return;
                    IntPtr dst = WintunNative.WintunAllocateSendPacket(_session, (uint)len);
                    if (dst != IntPtr.Zero)
                    {
                        Marshal.Copy(pkt, 0, dst, len);
                        WintunNative.WintunSendPacket(_session, dst);
                        return;
                    }
                }
                WaitForWintunRingDrain(retry);
            }
            if (_running)
            {
                Interlocked.Increment(ref _tunRingFullDrops);
                UserspaceTcpStack stack = _tcpStack;
                if (stack != null) stack.NotifyTunPacketDropped(pkt, len);
            }
        }

        private void WritePacketsBatchToTun(byte[][] pkts, int[] lens, int count)
        {
            if (!_running || _session == IntPtr.Zero || pkts == null || lens == null || count <= 0) return;
            int idx = 0;
            int stallRetries = 0;
            List<int> droppedIndices = null;
            lock (_tunBulkLock)
            {
                while (idx < count && _running)
                {
                    // Yield immediately BEFORE locking whenever high-priority game/voice UDP or small ACKs are queued
                    // without blocking 1-15.6ms inside Monitor.Wait(_tunHighPrioGate, 1)!
                    if (Volatile.Read(ref _tunHighPrioPending) > 0)
                    {
                        Thread.Yield();
                        if (!_running) return;
                    }
                    bool ringFull = false;
                    int chunkWritten = 0;
                    // Max 16 bulk packets per lock acquisition AND immediate break if ANY high-priority waiter arrives!
                    lock (_tunSendLock)
                    {
                        if (!_running || _session == IntPtr.Zero) return;
                        while (idx < count && chunkWritten < 16)
                        {
                            if (chunkWritten > 0 && Volatile.Read(ref _tunHighPrioPending) > 0)
                                break;
                            byte[] pkt = pkts[idx];
                            int len = lens[idx];
                            if (pkt == null || len <= 0)
                            {
                                idx++;
                                continue;
                            }
                            IntPtr dst = WintunNative.WintunAllocateSendPacket(_session, (uint)len);
                            if (dst == IntPtr.Zero)
                            {
                                ringFull = true;
                                break;
                            }
                            Marshal.Copy(pkt, 0, dst, len);
                            WintunNative.WintunSendPacket(_session, dst);
                            idx++;
                            chunkWritten++;
                            stallRetries = 0;
                        }
                    }
                    if (!ringFull) continue;
                    int retryIdx = stallRetries++;
                    if (retryIdx >= WintunRingFullMaxRetries)
                    {
                        // Skip stalled segment only after bounded gentle waits (~64-100ms) to avoid infinite wait on torn-down adapter
                        Interlocked.Increment(ref _tunRingFullDrops);
                        if (droppedIndices == null) droppedIndices = new List<int>(4);
                        droppedIndices.Add(idx);
                        idx++;
                        stallRetries = 0;
                        continue;
                    }
                    WaitForWintunRingDrain(retryIdx);
                }
            }
            // v2.4.0: Notify UserspaceTcpStack outside _tunBulkLock/_tunSendLock (before caller recycles buffers)
            // so ring-full dropped segments trigger immediate fast retransmit instead of 62.7s exponential RTO.
            if (droppedIndices != null && droppedIndices.Count > 0)
            {
                UserspaceTcpStack stack = _tcpStack;
                if (stack != null)
                {
                    for (int di = 0; di < droppedIndices.Count; di++)
                    {
                        int dropIdx = droppedIndices[di];
                        if (dropIdx >= 0 && dropIdx < count)
                        {
                            stack.NotifyTunPacketDropped(pkts[dropIdx], lens[dropIdx]);
                        }
                    }
                }
            }
        }

        private void SweepUdpAndVoiceState()
        {
            if (!_running) return;
            SyncWorkerThreadAntiThrottle();
            if (!HasCleanupWork())
            {
                lock (_cleanupTimerLock)
                {
                    if (_running && !HasCleanupWork() && Volatile.Read(ref _cleanupTimerArmed) != 0)
                    {
                        try
                        {
                            Timer t = _cleanupTimer;
                            if (t != null) t.Change(Timeout.Infinite, Timeout.Infinite);
                            Volatile.Write(ref _cleanupTimerIntervalMs, 0);
                            Volatile.Write(ref _cleanupTimerArmed, 0);
                        }
                        catch { }
                    }
                }
                return;
            }
            if (Interlocked.CompareExchange(ref _cleanupInFlight, 1, 0) != 0) return;

            try
            {
                long now = NowUtcTicks();
                if (!_activeBridges.IsEmpty)
                {
                    long halfClosedCutoff = now - TimeSpan.FromSeconds(ActiveBridgeHalfClosedTimeoutSeconds).Ticks;
                    long idleBridgeCutoff = now - TimeSpan.FromMinutes(ActiveBridgeIdleTimeoutMinutes).Ticks;
                    long longLivedIdleCutoff = now - TimeSpan.FromMinutes(ActiveBridgeLongLivedIdleTimeoutMinutes).Ticks;
                    foreach (var kv in _activeBridges)
                    {
                        TunAsyncTcpBridge br = kv.Value;
                        if (br.CheckAndAbortIfPostTlsStalled(now))
                            continue;
                        long lastAct = Interlocked.Read(ref br.LastActivityTicks);
                        long effectiveIdleCutoff = br.IsLongLivedBridge ? longLivedIdleCutoff : idleBridgeCutoff;
                        if ((br.IsHalfClosed && lastAct < halfClosedCutoff) || lastAct < effectiveIdleCutoff)
                        {
                            try { br.AbortBridge(); } catch { }
                        }
                        else
                        {
                            try { br.NudgePendingR2CIfNeeded(); } catch { }
                        }
                    }
                }

                // Throttle heavy UDP/voice/route/cache sweeps to 30s intervals while active bridges sweep every 1s
                long lastSlow = Interlocked.Read(ref _lastSlowCleanupTicks);
                bool runSlowSweep = (lastSlow == 0) || (now - lastSlow) >= TimeSpan.FromSeconds(30).Ticks;
                if (runSlowSweep)
                {
                    Interlocked.Exchange(ref _lastSlowCleanupTicks, now);

                    // Refresh YouTube/GGC session activity if any active YouTube/GGC direct bridge transferred data recently.
                    if (!_activeBridges.IsEmpty)
                    {
                        long activeYtCutoff = now - TimeSpan.FromSeconds(60).Ticks;
                        foreach (var kv in _activeBridges)
                        {
                            TunAsyncTcpBridge br = kv.Value;
                            if (br != null && br.IsYoutubeOrGgcBridge &&
                                Interlocked.Read(ref br.LastActivityTicks) >= activeYtCutoff)
                            {
                                Interlocked.Exchange(ref _lastYoutubeOrGgcActivityTicks, now);
                                break;
                            }
                        }
                    }

                    // Trim buffer pools periodically even when 1-4 quiet bridges remain (not only when completely empty).
                    if (_activeBridges.IsEmpty)
                    {
                        TrimIdleBufferPools(2, 2);
                    }
                    else if (_activeBridges.Count <= 4)
                    {
                        TrimIdleBufferPools(4, 4);
                    }
                    if (_udpSessions.IsEmpty)
                    {
                        TrimUdpRecvBufferPool(4);
                    }

                    if (!_udpSessions.IsEmpty)
                    {
                        long udpCutoff = now - TimeSpan.FromSeconds(UdpSessionIdleSeconds).Ticks;
                        foreach (var kv in _udpSessions)
                        {
                            if (kv.Value.IsDisposed || Interlocked.Read(ref kv.Value.LastActivityTicks) < udpCutoff)
                            {
                                UdpRelaySession removed;
                                if (_udpSessions.TryRemove(kv.Key, out removed))
                                {
                                    try { removed.Dispose(); } catch { }
                                }
                            }
                        }
                    }

                    if (_voiceFlows.Count > 64)
                    {
                        long voiceCutoff = now - TimeSpan.FromMinutes(30).Ticks;
                        foreach (var kv in _voiceFlows)
                        {
                            if (Interlocked.Read(ref kv.Value.LastSeenTicks) < voiceCutoff)
                            {
                                VoiceFlowState ignored;
                                _voiceFlows.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }

                    if (!_dynamicDiscordVoiceIps.IsEmpty || DynamicForeignRouteCount > 0)
                    {
                        PruneExpiredDynamicRoutes(now);
                    }

                    if (_gameUdpFlows.Count > 64)
                    {
                        long gameCutoff = now - TimeSpan.FromMinutes(5).Ticks;
                        foreach (var kv in _gameUdpFlows)
                        {
                            if (Interlocked.Read(ref kv.Value.LastSeenTicks) < gameCutoff)
                            {
                                GameUdpFlowState ignored;
                                _gameUdpFlows.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }

                    // 24/7 anti-degradation cache pruning: bound idle RAM & evict stale entries cleanly
                    if (_hostHintByIp.Count > 256)
                    {
                        long hintCutoff = now - TimeSpan.FromMinutes(60).Ticks;
                        foreach (var kv in _hostHintByIp)
                        {
                            if (kv.Value == null || kv.Value.UpdatedAtTicks < hintCutoff)
                            {
                                HostHintEntry ignored;
                                _hostHintByIp.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }
                    if (_wintunStrategyCache.Count > 128)
                    {
                        long stratCutoff = now - TimeSpan.FromMinutes(30).Ticks;
                        foreach (var kv in _wintunStrategyCache)
                        {
                            if (kv.Value == null || kv.Value.UpdatedAtTicks < stratCutoff)
                            {
                                TunStrategyEntry ignored;
                                _wintunStrategyCache.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }
                    if (!_singleRecordOnlyHosts.IsEmpty)
                    {
                        foreach (var kv in _singleRecordOnlyHosts)
                        {
                            if (now >= kv.Value)
                            {
                                long ignored;
                                _singleRecordOnlyHosts.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }
                    if (!_dead443GgcIps.IsEmpty)
                    {
                        foreach (var kv in _dead443GgcIps)
                        {
                            if (kv.Value == null || now >= kv.Value.ExpiresAtTicks)
                            {
                                Dead443GgcEntry ignored;
                                _dead443GgcIps.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }
                    if (!_ggcRaceFailureStreaks.IsEmpty)
                    {
                        long streakCutoff = now - GgcRaceFailureWindowTicks;
                        foreach (var kv in _ggcRaceFailureStreaks)
                        {
                            if (kv.Value == null || kv.Value.LastFailureTicks < streakCutoff)
                            {
                                GgcRaceFailureState ignored;
                                _ggcRaceFailureStreaks.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }
                    if (!_localIspGgcLastStallTicks.IsEmpty)
                    {
                        long localStallCutoff = now - TimeSpan.FromSeconds(30).Ticks;
                        foreach (var kv in _localIspGgcLastStallTicks)
                        {
                            if (kv.Value == null || kv.Value.LastStallTicks < localStallCutoff)
                            {
                                LocalIspGgcStallEntry ignored;
                                _localIspGgcLastStallTicks.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }
                    if (!_dead443ClusterParentKeys.IsEmpty)
                    {
                        foreach (var kv in _dead443ClusterParentKeys)
                        {
                            if (now >= kv.Value)
                            {
                                long ignored;
                                _dead443ClusterParentKeys.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }
                    if (!_midStreamThrottleStrikes.IsEmpty)
                    {
                        long msCutoff = now - MidStreamThrottleConfirmWindowTicks;
                        foreach (var kv in _midStreamThrottleStrikes)
                        {
                            if (kv.Value == null || kv.Value.WindowStartTicks < msCutoff)
                            {
                                MidStreamThrottleStrikeState ignored;
                                _midStreamThrottleStrikes.TryRemove(kv.Key, out ignored);
                            }
                        }
                    }
                }

                lock (_cleanupTimerLock)
                {
                    if (!_running || _cleanupTimer == null)
                    {
                        // stopped concurrently
                    }
                    else if (!HasCleanupWork())
                    {
                        try
                        {
                            _cleanupTimer.Change(Timeout.Infinite, Timeout.Infinite);
                            Volatile.Write(ref _cleanupTimerIntervalMs, 0);
                            Volatile.Write(ref _cleanupTimerArmed, 0);
                        }
                        catch { }
                    }
                    else
                    {
                        int desiredMs = ComputeDesiredCleanupIntervalMs();
                        if (Volatile.Read(ref _cleanupTimerIntervalMs) != desiredMs)
                        {
                            // Smoothly transition 200ms (GGC awaiting) <-> 1000ms (active bridges) <-> 30000ms (idle UDP/routes)
                            try
                            {
                                _cleanupTimer.Change(desiredMs, desiredMs);
                                Volatile.Write(ref _cleanupTimerIntervalMs, desiredMs);
                                Volatile.Write(ref _cleanupTimerArmed, 1);
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _cleanupInFlight, 0);
            }
        }

        private void SubscribeNetworkEvents()
        {
            if (Interlocked.CompareExchange(ref _networkEventsSubscribed, 1, 0) == 0)
            {
                try
                {
                    NetworkChange.NetworkAddressChanged += OnNetworkChangeEvent;
                    NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityEvent;
                    SystemPowerCoordinator.RegisterResumeHandler(OnPowerResume);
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
                SystemPowerCoordinator.UnregisterResumeHandler(OnPowerResume);
            }
            lock (_networkChangeLock)
            {
                if (_networkChangeTimer != null)
                {
                    try { _networkChangeTimer.Dispose(); } catch { }
                    _networkChangeTimer = null;
                }
                if (_resumeRetryTimer1 != null)
                {
                    try { _resumeRetryTimer1.Dispose(); } catch { }
                    _resumeRetryTimer1 = null;
                }
                if (_resumeRetryTimer2 != null)
                {
                    try { _resumeRetryTimer2.Dispose(); } catch { }
                    _resumeRetryTimer2 = null;
                }
            }
        }

        internal static bool ShouldResetCachesAndCarrierOnRefresh(
            string prevFp,
            string curFp,
            int prevPhysIf,
            int curPhysIf,
            bool foundPhys,
            bool resumingFromVpn,
            bool preserveActiveUdpSessions)
        {
            if (!preserveActiveUdpSessions)
                return true;
            if (resumingFromVpn)
                return true;
            if (foundPhys && curPhysIf > 0 && prevPhysIf > 0 && curPhysIf != prevPhysIf)
                return true;

            bool curIsTransientEmpty = string.IsNullOrWhiteSpace(curFp) ||
                string.Equals(curFp, "unknown", StringComparison.Ordinal) ||
                string.Equals(curFp, "none", StringComparison.Ordinal);
            if (curIsTransientEmpty)
                return false;

            bool prevIsTransientEmpty = string.IsNullOrWhiteSpace(prevFp) ||
                string.Equals(prevFp, "unknown", StringComparison.Ordinal) ||
                string.Equals(prevFp, "none", StringComparison.Ordinal);
            if (prevIsTransientEmpty)
                return false;

            return !string.Equals(prevFp, curFp, StringComparison.Ordinal);
        }

        public void ForceRefreshNetworkState()
        {
            ForceRefreshNetworkState(true);
        }

        public void ForceRefreshNetworkState(bool preserveActiveUdpSessions)
        {
            if (!_running) return;
            try
            {
                try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                var vpnSnap = NetworkAccelerator.GetVpnSymbiosisSnapshot();
                if (vpnSnap.FullTunnelVpnActive)
                {
                    // Full-tunnel VPN symbiosis pause: withdraw Wintun split routes & NRPT DNS cleanly so we never
                    // fight or hijack the VPN, zero dead-443 poisoning, zero route churn, while preserving learned ISP strategies!
                    bool wasPaused = _vpnPausedRoutes;
                    _vpnPausedRoutes = true;
                    _dead443GgcIps.Clear();
                    _ggcRaceFailureStreaks.Clear();
                    if (_nrptInstalledByUs)
                    {
                        _nrptInstalledByUs = false;
                        try { RemoveScopedWintunDnsNrptRule(); } catch { }
                    }
                    try { ClearAllDynamicRoutes(); } catch { }
                    if (_adapterLuid != 0 && _adapterIfIndex != 0)
                    {
                        try { DeleteAllStaticRoutes(_adapterLuid, _adapterIfIndex); } catch { }
                    }
                    if (!wasPaused)
                    {
                        Log("Wintun: полнотуннельный VPN активен" +
                            (string.IsNullOrEmpty(vpnSnap.ActiveVpnName) ? "" : " (" + vpnSnap.ActiveVpnName + ")") +
                            " — маршруты и DoH NRPT приостановлены для чистого симбиоза.");
                    }
                    return;
                }

                bool resumingFromVpn = _vpnPausedRoutes;
                _vpnPausedRoutes = false;

                int mtu = 1500;
                try { mtu = NetworkAccelerator.RefreshActiveMtu(); } catch { }
                uint newTunMtu = ComputeAdaptiveTunMtu(mtu);
                _tunMtu = (int)newTunMtu;

                string currentFp = DohResolver.GetActiveNetworkFingerprint();
                bool curIsTransientEmptyFp = string.IsNullOrWhiteSpace(currentFp) ||
                    string.Equals(currentFp, "unknown", StringComparison.Ordinal) ||
                    string.Equals(currentFp, "none", StringComparison.Ordinal);
                string prevFp;
                int prevPhysIf;
                lock (_networkChangeLock)
                {
                    prevFp = _lastNetworkFingerprint;
                    prevPhysIf = _lastPhysicalIfIndex;
                }

                int v4, v6;
                string name;
                bool foundPhys = PhysicalInterfaceRouter.FindPhysicalInternetInterface(out v4, out v6, out name);
                if (foundPhys)
                {
                    PhysicalInterfaceRouter.SetActivePhysicalInterface(v4, v6, name);
                }

                bool networkIdentityChanged = ShouldResetCachesAndCarrierOnRefresh(
                    prevFp, currentFp, prevPhysIf, v4, foundPhys, resumingFromVpn, preserveActiveUdpSessions);
                bool physOrFpChanged = ShouldResetCachesAndCarrierOnRefresh(
                    prevFp, currentFp, prevPhysIf, v4, foundPhys, resumingFromVpn: false, preserveActiveUdpSessions: preserveActiveUdpSessions);

                IPAddress prevDns = _cachedPhysicalDnsServer;
                IPAddress foundDns = PhysicalInterfaceRouter.FindPhysicalIpv4DnsServer();
                if (foundDns != null || networkIdentityChanged)
                {
                    _cachedPhysicalDnsServer = foundDns;
                }

                lock (_networkChangeLock)
                {
                    if (!curIsTransientEmptyFp)
                    {
                        _lastNetworkFingerprint = currentFp;
                    }
                    if (foundPhys && v4 > 0)
                    {
                        _lastPhysicalIfIndex = v4;
                    }
                    if (_cachedPhysicalDnsServer != null)
                    {
                        _lastPhysicalDnsForChange = _cachedPhysicalDnsServer;
                    }
                }

                if (networkIdentityChanged)
                {
                    _gameUdpFlows.Clear();
                    if (!resumingFromVpn || physOrFpChanged)
                    {
                        _wintunStrategyCache.Clear();
                        _singleRecordOnlyHosts.Clear();
                    }
                    _dead443GgcIps.Clear();
                    _localIspGgcLastStallTicks.Clear();
                    _dead443ClusterParentKeys.Clear();
                    _ggcRaceFailureStreaks.Clear();
                    _midStreamThrottleStrikes.Clear();
                    if (!curIsTransientEmptyFp)
                    {
                        IspStrategyCore.HandleNetworkChanged(currentFp);
                    }
                    LoadPersistedDead443GlobalGgcIps();
                    Interlocked.Exchange(ref _lastYoutubeOrGgcActivityTicks, 0);
                }

                if (!_nrptInstalledByUs)
                {
                    if (InstallScopedWintunDnsNrptRule(_cachedPhysicalDnsServer))
                    {
                        _nrptInstalledByUs = true;
                    }
                }
                else if (!Equals(prevDns, _cachedPhysicalDnsServer))
                {
                    InstallScopedWintunDnsNrptRule(_cachedPhysicalDnsServer);
                }

                if (preserveActiveUdpSessions)
                {
                    // Preserve active Discord Voice / UDP sessions and dynamic /32 routes across network refresh!
                    long now = NowUtcTicks();
                    long udpCutoff = now - TimeSpan.FromSeconds(UdpSessionIdleSeconds).Ticks;
                    foreach (var kv in _udpSessions)
                    {
                        if (kv.Value.IsDisposed || Interlocked.Read(ref kv.Value.LastActivityTicks) < udpCutoff)
                        {
                            UdpRelaySession removed;
                            if (_udpSessions.TryRemove(kv.Key, out removed))
                            {
                                try { removed.Dispose(); } catch { }
                            }
                        }
                        else
                        {
                            try { kv.Value.ReapplyPhysicalBypass(); } catch { }
                        }
                    }
                    PruneExpiredDynamicRoutes(now);
                }
                else
                {
                    _voiceFlows.Clear();
                    foreach (var kv in _udpSessions)
                    {
                        UdpRelaySession removed;
                        if (_udpSessions.TryRemove(kv.Key, out removed))
                        {
                            try { removed.Dispose(); } catch { }
                        }
                    }
                    ClearAllDynamicRoutes();
                }

                _tcpStack?.SetInterfaceMtu((int)newTunMtu);

                if (_adapterLuid != 0 && _adapterIfIndex != 0)
                {
                    try
                    {
                        WintunNative.MIB_IPINTERFACE_ROW ifRow;
                        WintunNative.InitializeIpInterfaceEntry(out ifRow);
                        ifRow.Family = WintunNative.AfInet;
                        ifRow.InterfaceLuid = _adapterLuid;
                        if (WintunNative.GetIpInterfaceEntry(ref ifRow) == 0)
                        {
                            ifRow.SitePrefixLength = 0;
                            ifRow.UseAutomaticMetric = 0;
                            ifRow.Metric = PoliteRouteMetric;
                            ifRow.NlMtu = newTunMtu;
                            ifRow.WeakHostReceive = 1;
                            ifRow.DisableDefaultRoutes = 1;
                            WintunNative.SetIpInterfaceEntry(ref ifRow);
                        }
                    }
                    catch { }

                    bool voiceActive = Volatile.Read(ref _discordVoiceActive) != 0;
                    for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
                    {
                        SplitRoutePrefix r = StaticSplitRoutesV4[i];
                        if (!ShouldInstallStaticRouteOnBoot(r, voiceActive)) continue;
                        uint ignored;
                        AddSplitRouteV4(_adapterLuid, _adapterIfIndex, r.NetworkHostOrder, r.PrefixLength, PoliteRouteMetric, out ignored);
                    }

                    // Re-add Telegram IPv6 fail-fast routes after sleep/resume/DHCP reset
                    try
                    {
                        for (int i = 0; i < TelegramIpv6Prefixes.Length; i++)
                        {
                            AddSplitRouteV6(_adapterLuid, _adapterIfIndex, TelegramIpv6Prefixes[i].Key, TelegramIpv6Prefixes[i].Value, PoliteRouteMetric);
                        }
                    }
                    catch { }

                    // Re-add ALL surviving dynamic /32 routes to the OS routing table (Windows drops them on sleep/adapter reset!)
                    List<uint> survivingDynamicIps = null;
                    lock (_dynamicRouteLock)
                    {
                        if (_dynamicRoutes.Count > 0)
                        {
                            survivingDynamicIps = new List<uint>(_dynamicRoutes.Keys);
                        }
                    }
                    if (survivingDynamicIps != null)
                    {
                        for (int i = 0; i < survivingDynamicIps.Count; i++)
                        {
                            AddDynamicRouteOs(survivingDynamicIps[i]);
                        }
                    }
                }

                SyncExistingDiscordMediaRoutes();
                SyncExistingForeignRoutesFromDohCache();
                Log("Wintun: сетевое состояние, адаптер (" + (string.IsNullOrEmpty(name) ? ActivePhysicalInterfaceName : name) + "), MTU " + newTunMtu + " и маршруты обновлены.");
            }
            catch { }
        }

        public void OnPowerResume()
        {
            if (!_running) return;
            ForceRefreshNetworkState();
            // Schedule delayed +3s and +8s resume re-checks so Wi-Fi/DHCP bring-up settles physical ifIndex & router DNS
            lock (_networkChangeLock)
            {
                if (!_running) return;
                try
                {
                    if (_resumeRetryTimer1 == null)
                        _resumeRetryTimer1 = new Timer(delegate(object s) { if (_running) ForceRefreshNetworkState(true); }, null, 3000, Timeout.Infinite);
                    else
                        _resumeRetryTimer1.Change(3000, Timeout.Infinite);
                }
                catch { }
                try
                {
                    if (_resumeRetryTimer2 == null)
                        _resumeRetryTimer2 = new Timer(delegate(object s) { if (_running) ForceRefreshNetworkState(true); }, null, 8000, Timeout.Infinite);
                    else
                        _resumeRetryTimer2.Change(8000, Timeout.Infinite);
                }
                catch { }
            }
        }

        private void OnNetworkChangeEvent(object sender, EventArgs e) => ScheduleNetworkRefresh();
        private void OnNetworkAvailabilityEvent(object sender, NetworkAvailabilityEventArgs e) => ScheduleNetworkRefresh();

        private void ScheduleNetworkRefresh()
        {
            if (!_running) return;
            lock (_networkChangeLock)
            {
                if (!_running) return;
                if (_networkChangeTimer == null)
                    _networkChangeTimer = new Timer(_ => HandleDebouncedNetworkChange(), null, 500, Timeout.Infinite);
                else
                    try { _networkChangeTimer.Change(500, Timeout.Infinite); } catch { }
            }
        }

        private void HandleDebouncedNetworkChange()
        {
            if (!_running) return;
            try
            {
                try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                bool fullVpnNow = NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                bool vpnStateChanged = fullVpnNow != _vpnPausedRoutes;

                string currentFp = DohResolver.GetActiveNetworkFingerprint();
                int curV4 = 0, curV6 = 0;
                string curName = null;
                bool foundPhys = PhysicalInterfaceRouter.FindPhysicalInternetInterface(out curV4, out curV6, out curName);
                IPAddress curDns = PhysicalInterfaceRouter.FindPhysicalIpv4DnsServer();

                bool fpChanged;
                bool ifChanged;
                bool dnsChanged;
                bool shouldRefresh;
                lock (_networkChangeLock)
                {
                    // Peek without overwriting _lastNetworkFingerprint/_lastPhysicalIfIndex so ForceRefreshNetworkState
                    // accurately detects real gateway/interface/local-IP/VPN changes vs transient DNS/NIC flicker.
                    string peekFp = _lastNetworkFingerprint;
                    fpChanged = BypassProxyEngine.ShouldResetForNetworkFingerprint(ref peekFp, currentFp);
                    ifChanged = foundPhys && curV4 > 0 && _lastPhysicalIfIndex > 0 && curV4 != _lastPhysicalIfIndex;
                    dnsChanged = curDns != null && !Equals(curDns, _lastPhysicalDnsForChange);
                    shouldRefresh = fpChanged || ifChanged || dnsChanged || vpnStateChanged;
                }
                if (!shouldRefresh) return;

                if (!fullVpnNow && (fpChanged || ifChanged))
                {
                    IspStrategyCore.HandleNetworkChanged(currentFp);
                }
                ForceRefreshNetworkState(true);
            }
            catch { }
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
