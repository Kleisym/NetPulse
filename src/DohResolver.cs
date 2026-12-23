using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Ultra-Low-Latency Hybrid UDP + Persistent Keep-Alive DoH/DoT DNS Resolver:
    /// - 30-minute in-memory ConcurrentDictionary cache + negative cache protection
    /// - Instant UDP DNS race (< 3 ms via Dns.GetHostAddressesAsync) with bogon/sinkhole filtering
    /// - Persistent singleton HttpClient DoH connection pool (https://1.1.1.1/dns-query & https://8.8.8.8/dns-query)
    /// - 3-Way Raw Multi-Split DoH/DoT fallback (Cloudflare 1.1.1.1 + Google 8.8.8.8 + Yandex 77.88.8.8:853)
    /// - Background startup pre-warming for top YouTube, Google, Discord, Telegram, X, Instagram & ChatGPT domains
    /// </summary>
    public static class DohResolver
    {
        public sealed class Endpoint
        {
            public readonly string Name;
            public readonly string Ip;
            public readonly int Port;
            public readonly string Sni;
            public readonly string VerifyHost;
            public readonly bool IsDot;
            public readonly bool SupportsSpoofedSni;

            public Endpoint(string name, string ip, int port, string sni, string verifyHost, bool isDot, bool supportsSpoofedSni)
            {
                Name = name;
                Ip = ip;
                Port = port;
                Sni = sni;
                VerifyHost = verifyHost;
                IsDot = isDot;
                SupportsSpoofedSni = supportsSpoofedSni;
            }
        }

        // Primary diverse wave ordered by lowest live RTT (Cloudflare 1.1.1.1 + Google 8.8.8.8 ECS + AdGuard Non-Filtering + Quad9 + Yandex DoT[4]) + backups
        public static readonly Endpoint[] Endpoints = new Endpoint[]
        {
            new Endpoint("Cloudflare DoH", "1.1.1.1", 443, "cloudflare-dns.com", "cloudflare-dns.com", false, true),
            new Endpoint("Google DoH", "8.8.8.8", 443, "dns.google", "dns.google", false, true),
            new Endpoint("AdGuard Non-Filtering DoH", "94.140.14.140", 443, "unfiltered.adguard-dns.com", "adguard-dns.com", false, false),
            new Endpoint("Quad9 DoH", "9.9.9.9", 443, "dns.quad9.net", "quad9.net", false, false),
            new Endpoint("Yandex DoT", "77.88.8.8", 853, "common.dot.dns.yandex.net", "dot.dns.yandex.net", true, true),
            new Endpoint("Cloudflare Backup", "1.0.0.1", 443, "cloudflare-dns.com", "cloudflare-dns.com", false, true),
            new Endpoint("Google Backup", "8.8.4.4", 443, "dns.google", "dns.google", false, true),
            new Endpoint("AdGuard Non-Filtering Backup", "94.140.15.141", 443, "unfiltered.adguard-dns.com", "adguard-dns.com", false, false),
            new Endpoint("Yandex DoT Backup", "77.88.8.1", 853, "common.dot.dns.yandex.net", "dot.dns.yandex.net", true, true)
        };

        // Top domains pre-warmed on engine startup for 0ms instant lookups (incl. YouTube Shorts, ytimg shards, GGC manifest, Discord & TG media)
        public static readonly string[] TopPreWarmDomains = new string[]
        {
            "www.youtube.com",
            "m.youtube.com",
            "music.youtube.com",
            "youtube.com",
            "youtu.be",
            "i.ytimg.com",
            "i1.ytimg.com",
            "i2.ytimg.com",
            "i3.ytimg.com",
            "i4.ytimg.com",
            "s.ytimg.com",
            "yt3.ggpht.com",
            "yt4.ggpht.com",
            "googlevideo.com",
            "redirector.googlevideo.com",
            "manifest.googlevideo.com",
            "youtubei.googleapis.com",
            "jnn-pa.googleapis.com",
            "yt3.googleusercontent.com",
            "lh3.googleusercontent.com",
            "i9.ytimg.com",
            "youtube-nocookie.com",
            "suggestqueries.google.com",
            "www.google.com",
            "google.com",
            "accounts.google.com",
            "gstatic.com",
            "fonts.gstatic.com",
            "googleapis.com",
            "fonts.googleapis.com",
            "ajax.googleapis.com",
            "discord.com",
            "discordapp.com",
            "cdn.discordapp.com",
            "media.discordapp.net",
            "images-ext-1.discordapp.net",
            "images-ext-2.discordapp.net",
            "gateway.discord.gg",
            "discordapp.net",
            "discord.media",
            "discord.gg",
            "status.discord.com",
            "telegram.org",
            "api.telegram.org",
            "web.telegram.org",
            "t.me",
            "core.telegram.org",
            "kws1.web.telegram.org",
            "kws1-1.web.telegram.org",
            "kws2.web.telegram.org",
            "kws2-1.web.telegram.org",
            "kws4.web.telegram.org",
            "kws4-1.web.telegram.org",
            "x.com",
            "abs.twimg.com",
            "pbs.twimg.com",
            "instagram.com",
            "www.instagram.com",
            "cdninstagram.com",
            "facebook.com",
            "rutracker.org",
            "ntc.party",
            "chatgpt.com",
            "hcaptcha.com",
            "recaptcha.net",
            "challenges.cloudflare.com",
            "tenor.com",
            "github.com",
            "reddit.com",
            "www.reddit.com",
            "twitch.tv",
            "www.twitch.tv",
            "gql.twitch.tv",
            "spotify.com",
            "open.spotify.com",
            "apresolve.spotify.com",
            "soundcloud.com",
            "api-v2.soundcloud.com",
            "api-auth.soundcloud.com",
            "secure.soundcloud.com",
            "w.soundcloud.com",
            "a-v2.sndcdn.com",
            "i1.sndcdn.com",
            "style.sndcdn.com",
            "cf-media.sndcdn.com",
            "cf-hls-media.sndcdn.com",
            "wave.sndcdn.com",
            "playback.media-streaming.soundcloud.cloud",
            "bhvrdbd.com",
            "prod.bhvrdbd.com",
            "steam.live.bhvrdbd.com",
            "deadbydaylight.com",
            "gamelift.eu-central-1.amazonaws.com",
            "ec2.eu-central-1.amazonaws.com",
            "eac-cdn.com",
            "easyanticheat.net",
            "api.easyanticheat.net",
            "cdn.easy.ac",
            "modules-cdn.eac-prod.on.epicgames.com",
            "battleye.com",
            "roblox.com",
            "rbxcdn.com",
            "apis.roblox.com",
            "steampowered.com",
            "api.steampowered.com",
            "store.steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "clientconfig.akamai.steamstatic.com",
            "epicgames.com",
            "api.epicgames.dev",
            "account-public-service-prod.ol.epicgames.com",
            "riotgames.com",
            "auth.riotgames.com",
            "api.ea.com",
            "public-ubiservices.ubi.com"
        };

        internal static readonly string[] KnownDohUrls = new string[]
        {
            "https://1.1.1.1/dns-query",
            "https://1.0.0.1/dns-query",
            "https://8.8.8.8/dns-query",
            "https://8.8.4.4/dns-query"
        };

        private static readonly string[] GoogleEcsDohUrls = new string[]
        {
            "https://8.8.8.8/dns-query",
            "https://8.8.4.4/dns-query"
        };

        internal static readonly string[] FallbackDohUrls = new string[]
        {
            "https://1.0.0.1/dns-query",
            "https://1.1.1.1/dns-query",
            "https://9.9.9.9/dns-query",
            "https://149.112.112.112/dns-query",
            "https://94.140.14.140/dns-query"
        };

        // Domains where Russian ISPs commonly return NXDOMAIN or fake sinkhole IPs in plain UDP DNS
        private static readonly HashSet<string> KnownDnsPoisonedDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "youtube.com",
            "www.youtube.com",
            "youtu.be",
            "i.ytimg.com",
            "s.ytimg.com",
            "ytimg.com",
            "ggpht.com",
            "googlevideo.com",
            "youtubei.googleapis.com",
            "jnn-pa.googleapis.com",
            "yt3.googleusercontent.com",
            "lh3.googleusercontent.com",
            "i9.ytimg.com",
            "youtube-nocookie.com",
            "suggestqueries.google.com",
            "googleapis.com",
            "googleusercontent.com",
            "discord.com",
            "discordapp.com",
            "cdn.discordapp.com",
            "media.discordapp.net",
            "gateway.discord.gg",
            "discordapp.net",
            "discord.media",
            "discord.gg",
            "discord.co",
            "dis.gd",
            "discordcdn.com",
            "discordstatus.com",
            "telesco.pe",
            "telegram.org",
            "web.telegram.org",
            "api.telegram.org",
            "instagram.com",
            "www.instagram.com",
            "cdninstagram.com",
            "facebook.com",
            "www.facebook.com",
            "fbcdn.net",
            "twitter.com",
            "x.com",
            "twimg.com",
            "soundcloud.com",
            "sndcdn.com",
            "soundcloud.cloud",
            "sc-static.net",
            "soundcloud.app.goo.gl",
            "canva.com",
            "rutracker.org",
            "ntc.party",
            "chatgpt.com",
            "openai.com",
            "claude.ai",
            "anthropic.com"
        };

        private sealed class CacheEntry
        {
            public IPAddress[] Addresses;
            public long CreatedAtTicks;
            public long ExpiresAtTicks;
            public string Provider;
            public bool IsNegative;
            public int RefreshStarted;
        }

        private sealed class WireCacheEntry
        {
            public byte[] WireResponse;
            public byte[] StaleWireResponse;
            public long CreatedAtTicks;
            public long ExpiresAtTicks;
            public int RefreshStarted;
            public long LastStaleRefreshAttemptTicks;
        }

        private sealed class PooledDohTlsConn : IDisposable
        {
            public string EndpointIp;
            public string PoolKey;
            public Socket RawSocket;
            public ushort TrackedLocalPort;
            public SslStream Ssl;
            public BufferedHttpReader Reader;
            public bool IsDot;
            public long CreatedAtTicks;
            public long LastUsedTicks;
            public long Epoch;

            public bool IsUsable(long nowTicks, long currentEpoch)
            {
                int buffered = Reader != null ? Reader.BufferedCount : 0;
                return EvaluatePooledConnHealth(RawSocket, buffered, CreatedAtTicks, LastUsedTicks, nowTicks, Epoch, currentEpoch);
            }

            public void Dispose()
            {
                try { Ssl?.Dispose(); } catch { }
                try { RawSocket?.Close(); } catch { }
                if (TrackedLocalPort != 0)
                {
                    PolymorphicStealthCodec.ReleaseBypassOwnedPortMs(TrackedLocalPort, 800, 0u, 0);
                    TrackedLocalPort = 0;
                }
            }
        }

        internal static bool EvaluatePooledConnHealth(
            Socket rawSocket, int readerBufferedBytes,
            long createdAtTicks, long lastUsedTicks, long nowTicks,
            long connEpoch, long currentEpoch)
        {
            if (connEpoch != currentEpoch || rawSocket == null) return false;
            if (nowTicks - lastUsedTicks > TimeSpan.FromSeconds(20).Ticks) return false;
            if (nowTicks - createdAtTicks > TimeSpan.FromSeconds(90).Ticks) return false;
            if (readerBufferedBytes > 0) return false;
            try
            {
                if (!rawSocket.Connected) return false;
                if (rawSocket.Poll(0, SelectMode.SelectError)) return false;
                // Any unread bytes (e.g. TLS close_notify alert or unsolicited frame) or EOF readability on an idle socket makes it unsafe to reuse
                if (rawSocket.Available > 0) return false;
                if (rawSocket.Poll(0, SelectMode.SelectRead)) return false;
                return true;
            }
            catch { return false; }
        }

        private const int MaxAddressCacheEntries = 1024;
        private const int PrunedAddressCacheTarget = 768;
        private const int MaxWireCacheEntries = 1024;
        private const int PrunedWireCacheTarget = 768;
        private const int MaxPooledTlsPerEndpoint = 2;
        public const int DohMaxConnectionsPerEndpoint = 12;
        internal const int DohKeepAliveDrainMinFreeSlots = 6;
        public const int DohServicePointLeaseTimeoutMs = 90000;
        public const int DohServicePointMaxIdleTimeMs = 120000;
        public const int KeepWarmMaxConcurrency = 2;
        internal const int RawTlsFallbackDelayMs = 80;
        internal const int RawTlsEcsFallbackDelayMs = 95;
        internal const int GgcSiblingPreWarmMaxNode = 16;
        internal const int GgcSiblingPreWarmBudgetMs = 1200;
        internal const int GgcSiblingPreWarmMaxConcurrency = 8;
        internal const int GgcSynProbeTimeoutMs = 800;
        internal const int GgcSynProbeMaxAttempts = 2;
        internal const int GgcSynProbeRetryDelayMs = 100;
        internal const int GgcSynProbeMaxConcurrency = 8;
        public const int GgcSiblingDeadTtlSeconds = 120;
        public const int GgcSiblingMaxDeadTtlSeconds = 180;
        public const int GgcSiblingAliveTtlSeconds = 300;
        internal const int GgcSynTimeoutStrikeWindowSeconds = 180;
        private const int MaxGgcLivenessEntries = 1024;
        private static readonly long GgcSiblingDeadTtlTicks = TimeSpan.FromSeconds(GgcSiblingDeadTtlSeconds).Ticks;
        private static readonly long GgcSiblingAliveTtlTicks = TimeSpan.FromSeconds(GgcSiblingAliveTtlSeconds).Ticks;
        private static readonly long GgcSynTimeoutStrikeWindowTicks = TimeSpan.FromSeconds(GgcSynTimeoutStrikeWindowSeconds).Ticks;
        internal static int MaxPooledTlsPerEndpointForTest => MaxPooledTlsPerEndpoint;
        private const int MaxBypassTargetIps = 4096;
        private const int MaxMetaEnrichedEntries = 1024;
        private const int MaxTcpReachableEntries = 2048;
        private const int MaxDiscordAddressEntries = 1024;
        internal static int MaxAddressCacheEntriesForTest => MaxAddressCacheEntries;
        internal static int MaxWireCacheEntriesForTest => MaxWireCacheEntries;
        private static readonly long MetaEnrichedTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        private static readonly long TcpReachablePositiveTtlTicks = TimeSpan.FromMinutes(15).Ticks;
        private static readonly long TcpReachableNegativeTtlTicks = TimeSpan.FromSeconds(60).Ticks;
        private static readonly long DiscordAddressTtlTicks = TimeSpan.FromMinutes(30).Ticks;

        internal static Func<long> UtcNowTicksOverrideForTest;
        private static long NowUtcTicks()
        {
            Func<long> hook = UtcNowTicksOverrideForTest;
            return hook != null ? hook() : DateTime.UtcNow.Ticks;
        }

        private sealed class RttCacheEntry
        {
            public int RttMs;
            public long ExpiresAtUtcTicks;
        }

        private static readonly SemaphoreSlim DnsQueryGate = new SemaphoreSlim(32, 32);
        private static readonly SemaphoreSlim PopProbeGate = new SemaphoreSlim(16, 16);

        private static readonly ConcurrentDictionary<string, CacheEntry> Cache =
            new ConcurrentDictionary<string, CacheEntry>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, WireCacheEntry> WireCache =
            new ConcurrentDictionary<string, WireCacheEntry>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, CacheEntry> MetaEnrichedCache =
            new ConcurrentDictionary<string, CacheEntry>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, long> MetaEnrichInFlight =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, Lazy<Task<byte[]>>> InFlightWireQueries =
            new ConcurrentDictionary<string, Lazy<Task<byte[]>>>(StringComparer.Ordinal);

        private static readonly ConcurrentDictionary<string, byte> InFlightBackgroundWireRefreshes =
            new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

        private sealed class DohTlsIpBucket
        {
            public readonly object Sync = new object();
            public readonly List<PooledDohTlsConn> Conns = new List<PooledDohTlsConn>(MaxPooledTlsPerEndpoint);
        }

        private static readonly ConcurrentDictionary<string, DohTlsIpBucket> DohTlsPool =
            new ConcurrentDictionary<string, DohTlsIpBucket>(StringComparer.Ordinal);

        private static readonly ConcurrentDictionary<string, Uri> DohEndpointUriCache =
            new ConcurrentDictionary<string, Uri>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, SemaphoreSlim> DohEndpointHttpGates =
            new ConcurrentDictionary<string, SemaphoreSlim>(StringComparer.OrdinalIgnoreCase);

        internal const int DohServicePointReconfigureIntervalSeconds = 60;
        private static readonly long DohServicePointReconfigureIntervalTicks = DohServicePointReconfigureIntervalSeconds * TimeSpan.TicksPerSecond;
        private static long _httpClientEpoch;
        private static readonly ConcurrentDictionary<string, long> ConfiguredServicePointEpochs =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<string, long> ConfiguredServicePointUtcTicks =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<uint, long> BypassTargetIpv4s =
            new ConcurrentDictionary<uint, long>();

        private static readonly ConcurrentDictionary<string, long> BypassTargetIpv6s =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<uint, RttCacheEntry> TcpReachableRttV4 =
            new ConcurrentDictionary<uint, RttCacheEntry>();

        private static readonly ConcurrentDictionary<uint, RttCacheEntry> TcpSubnetRttV4 =
            new ConcurrentDictionary<uint, RttCacheEntry>();

        private static readonly ConcurrentDictionary<uint, int> PopPenaltyCounts =
            new ConcurrentDictionary<uint, int>();

        private static readonly ConcurrentDictionary<string, long> DiscordAddressExpiresAt =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, byte> TcpProbeInFlight =
            new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, long> PreWarmedGgcClusters =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<uint, long> GgcDeadSiblingsV4 =
            new ConcurrentDictionary<uint, long>();
        private static readonly ConcurrentDictionary<uint, long> GgcAliveSiblingsV4 =
            new ConcurrentDictionary<uint, long>();
        private static readonly ConcurrentDictionary<uint, long> GgcSynTimeoutStrikesV4 =
            new ConcurrentDictionary<uint, long>();
        private static readonly SemaphoreSlim GgcSynProbeGate =
            new SemaphoreSlim(GgcSynProbeMaxConcurrency, GgcSynProbeMaxConcurrency);
        private const int MaxPreWarmedGgcClusters = 128;
        private const int MaxDynamicPoisonedDomains = 2048;
        private static readonly ConcurrentDictionary<string, long> DynamicPoisonedDomains =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private static readonly Timer DohTlsPoolReaperTimer =
            new Timer(_ => PruneAllCachesPeriodic(), null, 30000, 30000);

        private static int _addressCachePruning;
        private static int _ipv6ConnectivityState = -1; // -1 unknown, 0 no, 1 yes
        private static long _ipv6CheckedExpiresAtTicks;
        private static int _ipv6RefreshInFlight;
        private static long _ipv6OsProbeCount;
        internal static long Ipv6OsProbeCount => Volatile.Read(ref _ipv6OsProbeCount);

        // Exposed 30-minute IP cache dictionary for direct inspection
        public static readonly ConcurrentDictionary<string, IPAddress[]> AddressCache =
            new ConcurrentDictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase);

        // Dedicated Discord IP cache so WinDivertEngine does not scan all 4096 AddressCache entries during UDP calls
        public static readonly ConcurrentDictionary<string, IPAddress[]> DiscordAddressCache =
            new ConcurrentDictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase);

        private static volatile HttpClient _sharedDohHttpClient = CreateSharedDohHttpClient();
        private static int _preWarmStarted;
        private static int _backgroundPreWarmRunning;
        internal static bool IsBackgroundPreWarmRunning { get { return Volatile.Read(ref _backgroundPreWarmRunning) > 0; } }
        private static long _discordAddressVersion;
        private static long _networkEpoch;
        private static long _lastNetworkResetTicks;
        private static long _backgroundRefreshCount;
        private static long _serveStaleHits;
        private static long _keepWarmSweepCount;
        private static long _tlsPoolHits;
        private static long _lastHttpRecycleTicks;
        private static long _osDnsFlushCount;
        private static readonly object KeepWarmTimerLock = new object();
        private static Timer _keepWarmTimer;
        private static int _keepWarmInFlight;
        private static int _keepWarmExplicitlyStarted;
        private static int _keepWarmProcessExitHooked;

        public const int WireReplyMinTtlSeconds = 30;
        public const int WireReplyMaxTtlSeconds = 300;
        public const int GgcWireReplyMaxTtlSeconds = 45;
        public const int StaleGraceSeconds = 300;
        public const int StaleReplyWireTtlSeconds = 15;
        public const int KeepWarmIntervalSeconds = 60;
        public const int KeepWarmIdlePauseSeconds = 300;
        public const int KeepWarmTopDomainLimit = 30;
        public const int NxDomainNegativeCacheTtlSeconds = 15;
        public const int AuthenticatedNegativeCacheTtlSeconds = 60;
        public const int EmptyANodataCacheTtlSeconds = 10;
        public const int TransientNegativeCacheTtlSeconds = 2;

        static DohResolver()
        {
            try { SeedIpv6ConnectivityFast(); } catch { }
        }
        private static readonly long BypassTargetClassTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        private static long _lastDnsActivityTicks = DateTime.UtcNow.Ticks;

        private static void MarkDnsActivity()
        {
            long now = DateTime.UtcNow.Ticks;
            long prev = Volatile.Read(ref _lastDnsActivityTicks);
            if (now - prev >= TimeSpan.TicksPerSecond)
            {
                Interlocked.Exchange(ref _lastDnsActivityTicks, now);
            }
        }

        public static readonly string[] CoreKeepWarmDomains = new string[]
        {
            "www.youtube.com",
            "youtube.com",
            "m.youtube.com",
            "music.youtube.com",
            "youtu.be",
            "i.ytimg.com",
            "s.ytimg.com",
            "i9.ytimg.com",
            "yt3.ggpht.com",
            "yt4.ggpht.com",
            "yt3.googleusercontent.com",
            "lh3.googleusercontent.com",
            "youtubei.googleapis.com",
            "jnn-pa.googleapis.com",
            "googlevideo.com",
            "redirector.googlevideo.com",
            "manifest.googlevideo.com",
            "accounts.google.com",
            "www.google.com",
            "fonts.gstatic.com",
            "discord.com",
            "cdn.discordapp.com",
            "media.discordapp.net",
            "gateway.discord.gg",
            "telegram.org",
            "api.telegram.org",
            "web.telegram.org",
            "t.me",
            "kws2.web.telegram.org",
            "kws4.web.telegram.org",
            "soundcloud.com",
            "api-v2.soundcloud.com",
            "api-auth.soundcloud.com",
            "a-v2.sndcdn.com",
            "i1.sndcdn.com",
            "style.sndcdn.com",
            "cf-media.sndcdn.com",
            "cf-hls-media.sndcdn.com",
            "wave.sndcdn.com",
            "secure.soundcloud.com",
            "playback.media-streaming.soundcloud.cloud",
            "x.com",
            "www.instagram.com",
            "instagram.com",
            "www.reddit.com",
            "reddit.com",
            "www.twitch.tv",
            "twitch.tv",
            "gql.twitch.tv",
            "chatgpt.com",
            "open.spotify.com",
            "spotify.com",
            "rutracker.org",
            "ntc.party",
            "store.steampowered.com",
            "steamcommunity.com",
            "github.com"
        };

        public static bool RoutineNetworkChangeFlushesOsDns { get { return false; } }
        public static long OsDnsFlushCount { get { return Interlocked.Read(ref _osDnsFlushCount); } }
        public static long ServeStaleHits { get { return Interlocked.Read(ref _serveStaleHits); } }
        internal static long KeepWarmSweepCountForTest { get { return Interlocked.Read(ref _keepWarmSweepCount); } }
        internal static bool IsKeepWarmTimerRunningForTest { get { lock (KeepWarmTimerLock) { return _keepWarmTimer != null; } } }

        public static long DiscordAddressVersion => Interlocked.Read(ref _discordAddressVersion);
        public static event Action<string, IPAddress[]> OnDiscordAddressesResolved;
        public static event Action<string, IPAddress[]> OnBlockedGameAddressesResolved;
        public static event Action<string, IPAddress[]> OnForeignIpsResolved;
        public static event Action<uint, string> OnGgcIpResolved;
        internal static long BackgroundRefreshCountForTest => Interlocked.Read(ref _backgroundRefreshCount);
        internal static long TlsPoolHitsForTest => Interlocked.Read(ref _tlsPoolHits);

        private static string _lastActiveProvider = "DoH ECS (8.8.8.8 / 1.1.1.1)";

        public static string LastActiveProvider => _lastActiveProvider;

        private static Uri GetCachedDohUri(string url)
        {
            return DohEndpointUriCache.GetOrAdd(url, u => new Uri(u));
        }

        private static SemaphoreSlim GetDohEndpointHttpGate(string url)
        {
            string key = url ?? "";
            try
            {
                if (!string.IsNullOrEmpty(url))
                    key = GetCachedDohUri(url).GetLeftPart(UriPartial.Authority);
            }
            catch { }
            return DohEndpointHttpGates.GetOrAdd(
                key,
                _ => new SemaphoreSlim(DohMaxConnectionsPerEndpoint, DohMaxConnectionsPerEndpoint));
        }

        internal static bool IsServicePointConfigFreshForTest(string url, long nowTicks)
        {
            if (string.IsNullOrEmpty(url)) return false;
            long curEpoch = Volatile.Read(ref _httpClientEpoch);
            long doneEpoch, doneTicks;
            return curEpoch > 0 &&
                   ConfiguredServicePointEpochs.TryGetValue(url, out doneEpoch) &&
                   doneEpoch == curEpoch &&
                   ConfiguredServicePointUtcTicks.TryGetValue(url, out doneTicks) &&
                   doneTicks > 0 && nowTicks >= doneTicks &&
                   (nowTicks - doneTicks) < DohServicePointReconfigureIntervalTicks;
        }

        internal static void SetServicePointConfigTicksForTest(string url, long utcTicks)
        {
            if (string.IsNullOrEmpty(url)) return;
            long curEpoch = Volatile.Read(ref _httpClientEpoch);
            if (curEpoch <= 0) curEpoch = 1;
            ConfiguredServicePointEpochs[url] = curEpoch;
            ConfiguredServicePointUtcTicks[url] = utcTicks;
        }

        private static void ConfigureDohServicePoint(string url, bool force = false)
        {
            if (string.IsNullOrEmpty(url)) return;
            long curEpoch = Volatile.Read(ref _httpClientEpoch);
            long nowTicks = NowUtcTicks();
            if (!force && curEpoch > 0)
            {
                long doneEpoch, doneTicks;
                if (ConfiguredServicePointEpochs.TryGetValue(url, out doneEpoch) &&
                    doneEpoch == curEpoch &&
                    ConfiguredServicePointUtcTicks.TryGetValue(url, out doneTicks) &&
                    doneTicks > 0 && nowTicks >= doneTicks &&
                    (nowTicks - doneTicks) < DohServicePointReconfigureIntervalTicks)
                {
                    return;
                }
            }
            try
            {
                Uri uri = GetCachedDohUri(url);
                for (int attempt = 0; attempt < 16; attempt++)
                {
                    ServicePoint sp = ServicePointManager.FindServicePoint(uri);
                    bool modified = false;
                    // Set MaxIdleTime FIRST so any short .NET 4.x idle timer is cancelled before mutating other fields
                    if (sp.MaxIdleTime != DohServicePointMaxIdleTimeMs)
                    {
                        sp.MaxIdleTime = DohServicePointMaxIdleTimeMs;
                        modified = true;
                    }
                    if (sp.ConnectionLimit != DohMaxConnectionsPerEndpoint)
                    {
                        sp.ConnectionLimit = DohMaxConnectionsPerEndpoint;
                        modified = true;
                    }
                    if (sp.ConnectionLeaseTimeout != DohServicePointLeaseTimeoutMs)
                    {
                        sp.ConnectionLeaseTimeout = DohServicePointLeaseTimeoutMs;
                        modified = true;
                    }
                    if (modified)
                    {
                        sp.Expect100Continue = false;
                        sp.UseNagleAlgorithm = false;
                        try { sp.SetTcpKeepAlive(true, 15000, 3000); } catch { }
                    }

                    // In .NET 4.x, if sp's prior MaxIdleTime already expired, m_ExpiringTimer.Cancel() returns false:
                    // set_MaxIdleTime silently no-ops while TimerThread removes `sp` from s_ServicePointTable!
                    // Re-verify `live` is the same instance with all 3 properties applied; if `sp` is dying/evicted,
                    // briefly yield so TimerThread finishes removing the corpse, then configure the fresh live instance.
                    ServicePoint live = ServicePointManager.FindServicePoint(uri);
                    if (ReferenceEquals(sp, live) &&
                        live.ConnectionLimit == DohMaxConnectionsPerEndpoint &&
                        live.ConnectionLeaseTimeout == DohServicePointLeaseTimeoutMs &&
                        live.MaxIdleTime == DohServicePointMaxIdleTimeMs)
                    {
                        if (curEpoch > 0)
                        {
                            ConfiguredServicePointEpochs[url] = curEpoch;
                            ConfiguredServicePointUtcTicks[url] = NowUtcTicks();
                        }
                        return;
                    }

                    if (attempt == 0)
                    {
                        Thread.Yield();
                    }
                    else
                    {
                        Thread.Sleep(attempt < 5 ? 1 : 5);
                    }
                }
            }
            catch { }
        }

        internal static int GetDohServicePointConnectionLimitForTest(string url)
        {
            try
            {
                return ServicePointManager.FindServicePoint(GetCachedDohUri(url)).ConnectionLimit;
            }
            catch { return -1; }
        }

        internal static int GetDohServicePointMaxIdleTimeForTest(string url)
        {
            try
            {
                return ServicePointManager.FindServicePoint(GetCachedDohUri(url)).MaxIdleTime;
            }
            catch { return -1; }
        }

        internal static int GetDohServicePointLeaseTimeoutForTest(string url)
        {
            try
            {
                return ServicePointManager.FindServicePoint(GetCachedDohUri(url)).ConnectionLeaseTimeout;
            }
            catch { return -1; }
        }

        internal static int GetDohEndpointGateCurrentCountForTest(string url)
        {
            try { return GetDohEndpointHttpGate(url).CurrentCount; }
            catch { return -1; }
        }

        internal static void ReapplyDohServicePointForTest(string url)
        {
            ConfigureDohServicePoint(url, true);
        }

        internal static int GetPooledTlsCountForIpForTest(string endpointIp)
        {
            if (string.IsNullOrEmpty(endpointIp)) return 0;
            DohTlsIpBucket bucket;
            if (!DohTlsPool.TryGetValue(endpointIp, out bucket) || bucket == null) return 0;
            lock (bucket.Sync)
            {
                return bucket.Conns.Count;
            }
        }

        private static volatile int _windowsBuildCache = -1;

        public static int DetectWindowsBuildNumber()
        {
            int cached = _windowsBuildCache;
            if (cached > 0) return cached;
            int build = 0;
            try
            {
                using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", false))
                {
                    if (key != null)
                    {
                        string s = Convert.ToString(key.GetValue("CurrentBuildNumber", "")) ?? "";
                        int parsed;
                        if (int.TryParse(s.Trim(), out parsed) && parsed > 0) build = parsed;
                    }
                }
            }
            catch { }
            if (build <= 0)
            {
                try { build = Environment.OSVersion.Version.Build; } catch { build = 19045; }
            }
            _windowsBuildCache = build;
            return build;
        }

        public static SslProtocols GetSafeSslProtocolsForBuild(int windowsBuild)
        {
            // Schannel TLS 1.3 (0x3000 = 12288) is only supported natively on Windows Server 2022 (20348+) & Windows 11 (22000+).
            // On Windows 7/8/8.1/10 (e.g. build 7601..19045), passing 12288 to SslStream can throw SEC_E_UNSUPPORTED_FUNCTION!
            if (windowsBuild >= 20348)
            {
                return SslProtocols.Tls12 | (SslProtocols)12288;
            }
            return SslProtocols.Tls12;
        }

        public static SslProtocols SafeClientSslProtocols => GetSafeSslProtocolsForBuild(DetectWindowsBuildNumber());

        public static void ConfigureSafeGlobalTls()
        {
            // Set TLS 1.2 FIRST in its own try/catch so Windows 7/8/10 never stay stuck on TLS 1.0 if 12288 throws!
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }
            if (DetectWindowsBuildNumber() >= 20348)
            {
                try { ServicePointManager.SecurityProtocol |= (SecurityProtocolType)12288; } catch { }
            }
        }

        private static HttpClient CreateSharedDohHttpClient()
        {
            ConfigureSafeGlobalTls();
            Interlocked.Increment(ref _httpClientEpoch);
            ConfiguredServicePointEpochs.Clear();
            ConfiguredServicePointUtcTicks.Clear();
            try
            {
                ServicePointManager.DefaultConnectionLimit = 512;
                ServicePointManager.Expect100Continue = false;
                ServicePointManager.UseNagleAlgorithm = false;
                for (int i = 0; i < KnownDohUrls.Length; i++)
                {
                    ConfigureDohServicePoint(KnownDohUrls[i], true);
                }
                for (int i = 0; i < GoogleEcsDohUrls.Length; i++)
                {
                    ConfigureDohServicePoint(GoogleEcsDohUrls[i], true);
                }
                for (int i = 0; i < FallbackDohUrls.Length; i++)
                {
                    ConfigureDohServicePoint(FallbackDohUrls[i], true);
                }
            }
            catch { }

            var handler = new HttpClientHandler
            {
                UseProxy = false,
                Proxy = null,
                UseCookies = false
            };

            var client = new HttpClient(handler, true)
            {
                // Keep below raceBudgetMs (1300-1400ms) so hung/zombie endpoints hit HttpClient.Timeout
                // (!ct.IsCancellationRequested) and get marked unhealthy before the race CTS fires.
                Timeout = TimeSpan.FromMilliseconds(1150)
            };
            client.DefaultRequestHeaders.Accept.Clear();
            client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
            client.DefaultRequestHeaders.ConnectionClose = false; // Persistent HTTP keep-alive pool
            return client;
        }

        internal const int FastDohHedgeDelayMs = 30;
        internal const int YoutubeGgcDohHedgeMaxMs = 65;
        internal static HttpClient SharedDohHttpClientForTest => _sharedDohHttpClient;
        internal static bool HasAnyHealthyDohUrlForTest() => HasAnyHealthyDohUrl();
        internal static int ComputeDohHedgeDelayMs() => !HasAnyHealthyDohUrl() ? 0 : FastDohHedgeDelayMs;

        private static int GetBestHealthyDohEmaRttMs(int defaultMs)
        {
            int best = int.MaxValue;
            for (int i = 0; i < KnownDohUrls.Length; i++)
            {
                string u = KnownDohUrls[i];
                if (!IsEndpointHealthy(u)) continue;
                int rtt = GetEndpointEmaRttMs(u, 0);
                if (rtt > 0 && rtt < best) best = rtt;
            }
            return best < int.MaxValue ? best : defaultMs;
        }

        internal static int ComputeAdaptiveDohHedgeDelayMs(string primaryUrl = null, string hostHint = null)
        {
            if (!HasAnyHealthyDohUrl()) return 0;
            int ema = !string.IsNullOrEmpty(primaryUrl)
                ? GetEndpointEmaRttMs(primaryUrl, 65)
                : GetBestHealthyDohEmaRttMs(65);
            if (!string.IsNullOrEmpty(hostHint))
            {
                if (IsClusterPinnedGgcHost(hostHint))
                {
                    // Snappy uncached rr*---sn-* GGC lookups during Shorts swipes: fixed FastDohHedgeDelayMs (30ms)
                    return FastDohHedgeDelayMs;
                }
                if (IsGoogleOrYouTubeDomain(hostHint))
                {
                    // Tight hedge <= 65ms for YouTube/googlevideo.com lookups (never 180ms cold-DNS stall!)
                    return Math.Max(FastDohHedgeDelayMs, Math.Min(YoutubeGgcDohHedgeMaxMs, ema + 15));
                }
            }
            return Math.Max(FastDohHedgeDelayMs, Math.Min(65, ema + 25));
        }

        internal static int ComputeRawTlsFallbackDelayMs(bool ecsSensitive)
        {
            if (!HasAnyHealthyDohUrl()) return 0;
            // Keep healthy DoH fallback pinned to baseDelay (80ms / 95ms) so fast EMA samples
            // don't prematurely trigger raw TLS fallback when a cold or ECS lookup takes 60-90ms.
            return ecsSensitive ? RawTlsEcsFallbackDelayMs : RawTlsFallbackDelayMs;
        }
        internal static void ResetHttpRecycleCooldownForTest() => Interlocked.Exchange(ref _lastHttpRecycleTicks, 0);
        internal static void TriggerHttpPoolFailureForTest(string url) => RecordHttpPoolFailure(url);
        internal static void HandleDohCancellationForTest(string url, bool callerCancelled)
        {
            if (!callerCancelled)
            {
                RecordEndpointFailure(url);
                RecordHttpPoolFailure(url);
            }
        }

        private static void RecordHttpPoolSuccess()
        {
            // Per-endpoint health is updated via RecordEndpointSuccess(url, rttMs); no global streak to clear.
        }

        private static void RecordHttpPoolFailure(string url = null)
        {
            // v6.5.1: Track DoH failure streaks per-endpoint via EndpointHealth rather than tearing down
            // the entire shared HttpClient pool on a single slow/blocked resolver (e.g. 8.8.8.8 / 94.140.14.14).
            // Only recycle the shared HttpClient when ALL KnownDohUrls are currently unhealthy,
            // and never abort pending requests on live pool swap so healthy in-flight queries finish cleanly!
            if (HasAnyHealthyDohUrl())
                return;

            long nowTicks = DateTime.UtcNow.Ticks;
            long prevTicks = Interlocked.Read(ref _lastHttpRecycleTicks);
            if (nowTicks - prevTicks < TimeSpan.FromSeconds(10).Ticks)
                return;
            if (Interlocked.CompareExchange(ref _lastHttpRecycleTicks, nowTicks, prevTicks) != prevTicks)
                return;

            try
            {
                HttpClient newClient = CreateSharedDohHttpClient();
                HttpClient oldClient = Interlocked.Exchange(ref _sharedDohHttpClient, newClient);
                if (oldClient != null && !ReferenceEquals(oldClient, newClient))
                {
                    // Allow in-flight queries (1800ms Timeout) to finish draining before delayed dispose
                    Task.Delay(5000).ContinueWith(_ =>
                    {
                        try { oldClient.Dispose(); } catch { }
                    });
                }
            }
            catch { }
        }

        public static bool IsIpLiteral(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string clean = host.Trim();
            if (clean.StartsWith("[") && clean.EndsWith("]") && clean.Length > 2)
            {
                clean = clean.Substring(1, clean.Length - 2);
            }
            if (string.Equals(clean, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
            IPAddress parsed;
            return IPAddress.TryParse(clean, out parsed);
        }

        /// <summary>
        /// Pre-warms both the IP cache and UDP:53 DNS wire cache strictly asynchronously in the background,
        /// and starts the lightweight 45s keep-warm timer for core YouTube/Shorts/Discord/Telegram domains.
        /// </summary>
        public static void StartBackgroundPreWarm()
        {
            StartBackgroundPreWarm(0);
        }

        public static void StartKeepWarmTimer()
        {
            EnsureKeepWarmTimerStarted(true);
        }

        public static void StopKeepWarmTimer()
        {
            Volatile.Write(ref _keepWarmExplicitlyStarted, 0);
            Timer oldTimer;
            lock (KeepWarmTimerLock)
            {
                oldTimer = _keepWarmTimer;
                _keepWarmTimer = null;
            }
            if (oldTimer != null)
            {
                try { oldTimer.Dispose(); } catch { }
            }
        }

        public static void StopBackgroundPreWarm()
        {
            StopKeepWarmTimer();
        }

        private static void EnsureKeepWarmTimerStarted(bool explicitStart)
        {
            if (explicitStart)
            {
                Volatile.Write(ref _keepWarmExplicitlyStarted, 1);
            }
            if (Interlocked.CompareExchange(ref _keepWarmProcessExitHooked, 1, 0) == 0)
            {
                try
                {
                    AppDomain.CurrentDomain.ProcessExit += delegate { try { StopKeepWarmTimer(); } catch { } };
                }
                catch { }
            }
            lock (KeepWarmTimerLock)
            {
                if (_keepWarmTimer != null) return;
                int periodMs = KeepWarmIntervalSeconds * 1000;
                _keepWarmTimer = new Timer(delegate { RunKeepWarmSweepTick(); }, null, periodMs, periodMs);
            }
        }

        private static void RunKeepWarmSweepTick()
        {
            bool explicitMode = Volatile.Read(ref _keepWarmExplicitlyStarted) != 0;
            bool enginesActive = WintunHybridEngine.IsAnyInstanceRunning ||
                                 WinDivertEngine.IsAnyInstanceRunning ||
                                 TelegramWssFront.PrewarmedWsPool.IsActive;
            if (!explicitMode && !enginesActive)
                return;
            // Skip background DoH sweeps while paused for a third-party full-tunnel VPN or >5 min idle (zero idle churn/DNS clash)
            if (!explicitMode && NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive)
                return;
            long wallNowTicks = DateTime.UtcNow.Ticks;
            if (!explicitMode && (wallNowTicks - Volatile.Read(ref _lastDnsActivityTicks)) >= TimeSpan.FromSeconds(KeepWarmIdlePauseSeconds).Ticks)
                return;

            if (Interlocked.CompareExchange(ref _keepWarmInFlight, 1, 0) != 0)
                return;

            long epoch = Interlocked.Read(ref _networkEpoch);
            long nowTicks = NowUtcTicks();
            long refreshLeadTicks = TimeSpan.FromSeconds(60).Ticks;

            int maxKeepWarm = Math.Min(CoreKeepWarmDomains.Length, KeepWarmTopDomainLimit);
            var dueDomains = new List<string>(maxKeepWarm);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < maxKeepWarm; i++)
            {
                string d = CoreKeepWarmDomains[i];
                string key = d + "|1";
                WireCacheEntry e;
                if (!WireCache.TryGetValue(key, out e) || e == null ||
                    (e.ExpiresAtTicks - nowTicks) <= refreshLeadTicks)
                {
                    if (seen.Add(d)) dueDomains.Add(d);
                }
            }

            if (dueDomains.Count == 0)
            {
                Interlocked.Exchange(ref _keepWarmInFlight, 0);
                return;
            }

            Interlocked.Increment(ref _keepWarmSweepCount);
            Task.Run(async () =>
            {
                var gate = new SemaphoreSlim(KeepWarmMaxConcurrency, KeepWarmMaxConcurrency);
                int cursor = -1;
                int workerCount = Math.Min(KeepWarmMaxConcurrency, dueDomains.Count);
                try
                {
                    var workers = new Task[workerCount];
                    for (int w = 0; w < workerCount; w++)
                    {
                        workers[w] = Task.Run(async () =>
                        {
                            while (true)
                            {
                                if (Interlocked.Read(ref _networkEpoch) != epoch) return;
                                if (!explicitMode && NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive) return;
                                int idx = Interlocked.Increment(ref cursor);
                                if (idx >= dueDomains.Count) return;

                                string domain = dueDomains[idx];
                                string dedupKey = epoch + "|" + FastNormalizeHost(domain) + "|1";
                                if (!InFlightBackgroundWireRefreshes.TryAdd(dedupKey, 1)) continue;

                                bool entered = false;
                                try
                                {
                                    await gate.WaitAsync().ConfigureAwait(false);
                                    entered = true;
                                    if (Interlocked.Read(ref _networkEpoch) != epoch) return;
                                    await RefreshWireEntryInBackgroundAsync(domain, 1, BuildDnsQueryWire(domain, 1), epoch).ConfigureAwait(false);
                                }
                                catch { }
                                finally
                                {
                                    if (entered)
                                    {
                                        try { gate.Release(); } catch { }
                                    }
                                    byte ignored;
                                    InFlightBackgroundWireRefreshes.TryRemove(dedupKey, out ignored);
                                }
                            }
                        });
                    }
                    await Task.WhenAll(workers).ConfigureAwait(false);
                }
                catch { }
                finally
                {
                    try { gate.Dispose(); } catch { }
                    Interlocked.Exchange(ref _keepWarmInFlight, 0);
                }
            });
        }

        private static async Task RefreshWireEntryInBackgroundAsync(string cleanQname, ushort qtype, byte[] templateQueryWire, long expectedEpoch)
        {
            if (Interlocked.Read(ref _networkEpoch) != expectedEpoch) return;
            if (qtype == 1 && (IsMetaDomain(cleanQname) || IsTelegramWebDomain(cleanQname)))
            {
                DohResolveOutcome outcome = await ResolveHostUncachedAsync(cleanQname, 1400, false).ConfigureAwait(false);
                if (Interlocked.Read(ref _networkEpoch) != expectedEpoch) return;
                if (outcome != null && outcome.Rcode == 0 && outcome.Addresses != null && outcome.Addresses.Length > 0)
                {
                    IPAddress[] ips = EnrichSpecialAnycastEdges(cleanQname, outcome.Addresses);
                    StoreInCache(cleanQname, ips, outcome.Provider ?? _lastActiveProvider, 0, outcome.TtlSeconds, expectedEpoch);
                    int wireTtl = ClampWireReplyTtlSeconds(WireReplyMaxTtlSeconds);
                    byte[] synth = BuildDnsARecordWire(templateQueryWire, cleanQname, ips, (uint)wireTtl);
                    if (synth != null)
                    {
                        synth = ReorderDnsWireARecordsByRtt(synth, cleanQname);
                        StoreWireCache(cleanQname, 1, synth, ClampTtlSeconds(cleanQname, outcome.TtlSeconds > 0 ? outcome.TtlSeconds : WireReplyMaxTtlSeconds), expectedEpoch);
                    }
                    return;
                }
            }

            await ResolveWireUncachedCoalescedAsync(templateQueryWire, cleanQname, qtype, 1400, expectedEpoch).ConfigureAwait(false);
        }

        private static void StartBackgroundPreWarm(int initialDelayMs)
        {
            try { SeedIpv6ConnectivityFast(); } catch { }
            EnsureKeepWarmTimerStarted(false);
            if (Interlocked.Exchange(ref _preWarmStarted, 1) == 1)
                return;

            long epoch = Interlocked.Read(ref _networkEpoch);
            Interlocked.Increment(ref _backgroundPreWarmRunning);
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    if (initialDelayMs > 0)
                    {
                        Thread.Sleep(initialDelayMs);
                    }
                    if (Interlocked.Read(ref _networkEpoch) != epoch)
                        return;

                    // Prime keep-alive TLS sockets to all 4 primary fast HTTP/1.1 resolvers (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4)
                    try
                    {
                        byte[] probeQ = BuildDnsQueryWire("www.youtube.com", 1);
                        var primeCts = new CancellationTokenSource(1200);
                        Task p1 = QuerySingleDohRawWireAsync("https://1.1.1.1/dns-query", probeQ, primeCts.Token, "www.youtube.com", 1);
                        Task p2 = QuerySingleDohRawWireAsync("https://1.0.0.1/dns-query", probeQ, primeCts.Token, "www.youtube.com", 1);
                        Task p3 = QuerySingleDohRawWireAsync("https://8.8.8.8/dns-query", probeQ, primeCts.Token, "www.youtube.com", 1);
                        Task p4 = QuerySingleDohRawWireAsync("https://8.8.4.4/dns-query", probeQ, primeCts.Token, "www.youtube.com", 1);
                        Task[] primeTasks = new Task[] { p1, p2, p3, p4 };
                        Task.WhenAll(primeTasks).ContinueWith(_ => { try { primeCts.Dispose(); } catch { } });
                        Task.WaitAll(primeTasks, 1000);
                    }
                    catch { }

                    Parallel.ForEach(TopPreWarmDomains, new ParallelOptions { MaxDegreeOfParallelism = Math.Min(DohMaxConnectionsPerEndpoint, 6) }, domain =>
                    {
                        if (Interlocked.Read(ref _networkEpoch) != epoch)
                            return;
                        try
                        {
                            IPAddress[] ips = Resolve(domain, 2000);
                            if (ips != null && ips.Length > 0 && Interlocked.Read(ref _networkEpoch) == epoch)
                            {
                                string normDomain = FastNormalizeHost(domain);
                                int parsedTtl = 120;
                                CacheEntry ce;
                                if (Cache.TryGetValue(normDomain, out ce) && ce != null && ce.ExpiresAtTicks > ce.CreatedAtTicks)
                                {
                                    parsedTtl = (int)((ce.ExpiresAtTicks - ce.CreatedAtTicks) / TimeSpan.TicksPerSecond);
                                }
                                int wireTtl = Math.Max(60, Math.Min(300, parsedTtl));
                                byte[] qA = BuildDnsQueryWire(domain, 1);
                                byte[] aWire = BuildDnsARecordWire(qA, domain, ips, (uint)wireTtl);
                                if (aWire != null)
                                {
                                    aWire = ReorderDnsWireARecordsByRtt(aWire, domain);
                                    StoreWireCache(domain, 1, aWire, wireTtl, epoch);
                                }
                                if (ips.Length > 1)
                                {
                                    TriggerAsyncPopRttProbeForWire(normDomain, ips);
                                }
                            }
                        }
                        catch { }
                    });
                }
                finally
                {
                    Interlocked.Decrement(ref _backgroundPreWarmRunning);
                }
            });
        }

        /// <summary>
        /// Single unified canonical network fingerprint shared with IspFingerprinter.GetCurrentNetworkFingerprint()
        /// so IspStrategyCore.HandleNetworkChanged() never flaps between incompatible keys or wipes learned strategies.
        /// </summary>
        public static string BuildCanonicalNetworkFingerprint()
        {
            return NetworkAccelerator.BuildCanonicalNetworkFingerprint();
        }

        public static string GetActiveNetworkFingerprint()
        {
            return BuildCanonicalNetworkFingerprint();
        }

        private static uint ReadBigEndianIpv4(byte[] b)
        {
            return ((uint)(b[0] & 0xFF) << 24) |
                   ((uint)(b[1] & 0xFF) << 16) |
                   ((uint)(b[2] & 0xFF) << 8) |
                   (uint)(b[3] & 0xFF);
        }

        private static void PruneBypassTargetMaps(long nowTicks)
        {
            if (BypassTargetIpv4s.Count > MaxBypassTargetIps)
            {
                int excess = BypassTargetIpv4s.Count - (MaxBypassTargetIps * 3 / 4);
                foreach (var kv in BypassTargetIpv4s)
                {
                    if (kv.Value <= nowTicks || excess > 0)
                    {
                        long removed;
                        if (BypassTargetIpv4s.TryRemove(kv.Key, out removed) && excess > 0)
                            excess--;
                    }
                }
            }

            if (BypassTargetIpv6s.Count > MaxBypassTargetIps)
            {
                int excess = BypassTargetIpv6s.Count - (MaxBypassTargetIps * 3 / 4);
                foreach (var kv in BypassTargetIpv6s)
                {
                    if (kv.Value <= nowTicks || excess > 0)
                    {
                        long removed;
                        if (BypassTargetIpv6s.TryRemove(kv.Key, out removed) && excess > 0)
                            excess--;
                    }
                }
            }
        }

        public struct Ipv6Key128 : IEquatable<Ipv6Key128>
        {
            public readonly ulong Hi;
            public readonly ulong Lo;

            public Ipv6Key128(ulong hi, ulong lo)
            {
                Hi = hi;
                Lo = lo;
            }

            public bool Equals(Ipv6Key128 other) => Hi == other.Hi && Lo == other.Lo;
            public override bool Equals(object obj) => obj is Ipv6Key128 other && Equals(other);
            public override int GetHashCode()
            {
                unchecked
                {
                    return (Hi.GetHashCode() * 397) ^ Lo.GetHashCode();
                }
            }
        }

        private static readonly ConcurrentDictionary<uint, long> StrictTspuIpv4s =
            new ConcurrentDictionary<uint, long>();

        private static readonly ConcurrentDictionary<string, long> StrictTspuIpv6s =
            new ConcurrentDictionary<string, long>();

        private static readonly ConcurrentDictionary<uint, long> CachedDomesticOrAntiCheatIpv4s =
            new ConcurrentDictionary<uint, long>();

        private static readonly ConcurrentDictionary<uint, long> CachedAntiCheatIpv4s =
            new ConcurrentDictionary<uint, long>();

        private static readonly ConcurrentDictionary<uint, long> CachedPassthroughGameIpv4s =
            new ConcurrentDictionary<uint, long>();

        private static readonly ConcurrentDictionary<Ipv6Key128, long> CachedDomesticOrAntiCheatIpv6s =
            new ConcurrentDictionary<Ipv6Key128, long>();

        private static readonly ConcurrentDictionary<Ipv6Key128, long> CachedAntiCheatIpv6s =
            new ConcurrentDictionary<Ipv6Key128, long>();

        private static readonly ConcurrentDictionary<Ipv6Key128, long> CachedPassthroughGameIpv6s =
            new ConcurrentDictionary<Ipv6Key128, long>();

        internal static bool IsCachedDomesticOrGameIpv4Fast(uint dstIpHostOrder, bool ispGameThrottlingDetected)
        {
            // Pure domestic IPs and anti-cheat CDNs always stay excluded from TUN/capture routing;
            // passthrough game IPs are excluded unless ISP game throttling forces RFC-safe splitting.
            long nowTicks = DateTime.UtcNow.Ticks;
            if (CheckAndPruneIpv4TicksMap(CachedDomesticOrAntiCheatIpv4s, dstIpHostOrder, nowTicks))
                return true;
            if (CheckAndPruneIpv4TicksMap(CachedAntiCheatIpv4s, dstIpHostOrder, nowTicks))
                return true;
            if (!ispGameThrottlingDetected && CheckAndPruneIpv4TicksMap(CachedPassthroughGameIpv4s, dstIpHostOrder, nowTicks))
                return true;
            return false;
        }

        private static bool CheckAndPruneIpv4TicksMap(ConcurrentDictionary<uint, long> map, uint ipHostOrder, long nowTicks)
        {
            if (map.IsEmpty) return false;
            long exp;
            if (!map.TryGetValue(ipHostOrder, out exp)) return false;
            if (exp > nowTicks) return true;
            long ignored;
            map.TryRemove(ipHostOrder, out ignored);
            return false;
        }

        internal static bool IsCachedDomesticOrGameIpv6Fast(ulong hi, ulong lo, bool ispGameThrottlingDetected)
        {
            if (CachedDomesticOrAntiCheatIpv6s.IsEmpty) return false;
            var key = new Ipv6Key128(hi, lo);
            long exp;
            if (!CachedDomesticOrAntiCheatIpv6s.TryGetValue(key, out exp)) return false;
            if (exp > DateTime.UtcNow.Ticks) return true;
            long ignored;
            CachedDomesticOrAntiCheatIpv6s.TryRemove(key, out ignored);
            return false;
        }

        internal static bool IsCachedAntiCheatIpv4Fast(uint dstIpHostOrder)
        {
            if (CachedAntiCheatIpv4s.IsEmpty) return false;
            long exp;
            if (!CachedAntiCheatIpv4s.TryGetValue(dstIpHostOrder, out exp)) return false;
            if (exp > DateTime.UtcNow.Ticks) return true;
            long ignored;
            CachedAntiCheatIpv4s.TryRemove(dstIpHostOrder, out ignored);
            return false;
        }

        internal static bool IsCachedAntiCheatIpv6Fast(ulong hi, ulong lo)
        {
            if (CachedAntiCheatIpv6s.IsEmpty) return false;
            var key = new Ipv6Key128(hi, lo);
            long exp;
            if (!CachedAntiCheatIpv6s.TryGetValue(key, out exp)) return false;
            if (exp > DateTime.UtcNow.Ticks) return true;
            long ignored;
            CachedAntiCheatIpv6s.TryRemove(key, out ignored);
            return false;
        }

        private static bool IsExcludedDohIp(IPAddress ip)
        {
            if (ip == null) return true;
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                return WinDivertEngine.IsExcludedDoHIpv4(ReadBigEndianIpv4(ip.GetAddressBytes()));
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] b = ip.GetAddressBytes();
                ulong hi = ((ulong)b[0] << 56) | ((ulong)b[1] << 48) | ((ulong)b[2] << 40) | ((ulong)b[3] << 32) |
                           ((ulong)b[4] << 24) | ((ulong)b[5] << 16) | ((ulong)b[6] << 8) | b[7];
                ulong lo = ((ulong)b[8] << 56) | ((ulong)b[9] << 48) | ((ulong)b[10] << 40) | ((ulong)b[11] << 32) |
                           ((ulong)b[12] << 24) | ((ulong)b[13] << 16) | ((ulong)b[14] << 8) | b[15];
                return WinDivertEngine.IsExcludedDoHIpv6(hi, lo);
            }
            return true;
        }

        private static void NotifyForeignIpsResolved(string normalizedHost, IPAddress[] ips)
        {
            Action<string, IPAddress[]> handler = OnForeignIpsResolved;
            if (handler == null || string.IsNullOrEmpty(normalizedHost) || ips == null || ips.Length == 0)
                return;

            List<IPAddress> valid = null;
            for (int i = 0; i < ips.Length; i++)
            {
                IPAddress ip = ips[i];
                if (!IsValidPublicUnicastIp(ip) || IsExcludedDohIp(ip)) continue;
                if (valid == null) valid = new List<IPAddress>(ips.Length);
                valid.Add(ip);
            }
            if (valid == null || valid.Count == 0) return;

            try { handler(normalizedHost, valid.ToArray()); } catch { }
        }

        private static bool IsSoundCloudOrWebCdnHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return host.Equals("soundcloud.com", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".soundcloud.com", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("sndcdn.com", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".sndcdn.com", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("soundcloud.cloud", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".soundcloud.cloud", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("sc-static.net", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".sc-static.net", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("soundcloud.app.goo.gl", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".soundcloud.app.goo.gl", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("canva.com", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".canva.com", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("cloudfront.net", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".cloudfront.net", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("fastly.net", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".fastly.net", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("akamaized.net", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".akamaized.net", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("akamaihd.net", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".akamaihd.net", StringComparison.OrdinalIgnoreCase);
        }

        public static bool ShouldStripSvcbHttpsRecord(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2)
                h = h.Substring(1, h.Length - 2);
            if (h.Length == 0) return false;
            if (PacketDesyncCodec.IsPureDomesticDomain(h) ||
                PacketDesyncCodec.IsAntiCheatDomain(h) ||
                PacketDesyncCodec.IsPassthroughGameDomain(h))
                return false;
            // Narrow HTTPS(65)/SVCB(64) stripping strictly to TSPU-throttled/blocked/poisoned domains
            return NeedsDohOverride(h) || IsKnownPoisonedDomain(h) || IsDynamicPoisonedOrBlockedDomain(h);
        }

        internal static void TrackBypassTargetIps(string host, IPAddress[] ips)
        {
            if (string.IsNullOrEmpty(host) || ips == null || ips.Length == 0) return;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2)
                h = h.Substring(1, h.Length - 2);
            if (h.Length == 0) return;
            if (PacketDesyncCodec.IsPureDomesticDomain(h))
            {
                long classExpiresAt = DateTime.UtcNow.Ticks + BypassTargetClassTtlTicks;
                if (CachedDomesticOrAntiCheatIpv4s.Count >= MaxBypassTargetIps) EvictHalfEntries(CachedDomesticOrAntiCheatIpv4s);
                if (CachedDomesticOrAntiCheatIpv6s.Count >= MaxBypassTargetIps) EvictHalfEntries(CachedDomesticOrAntiCheatIpv6s);
                for (int i = 0; i < ips.Length; i++)
                {
                    IPAddress ip = ips[i];
                    if (ip == null) continue;
                    if (ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        uint v4 = ReadBigEndianIpv4(ip.GetAddressBytes());
                        CachedDomesticOrAntiCheatIpv4s[v4] = classExpiresAt;
                    }
                    else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        byte[] b = ip.GetAddressBytes();
                        ulong hi = ((ulong)b[0] << 56) | ((ulong)b[1] << 48) | ((ulong)b[2] << 40) | ((ulong)b[3] << 32) |
                                   ((ulong)b[4] << 24) | ((ulong)b[5] << 16) | ((ulong)b[6] << 8) | b[7];
                        ulong lo = ((ulong)b[8] << 56) | ((ulong)b[9] << 48) | ((ulong)b[10] << 40) | ((ulong)b[11] << 32) |
                                   ((ulong)b[12] << 24) | ((ulong)b[13] << 16) | ((ulong)b[14] << 8) | b[15];
                        CachedDomesticOrAntiCheatIpv6s[new Ipv6Key128(hi, lo)] = classExpiresAt;
                    }
                }
                return;
            }

            // Populate anti-cheat / passthrough game IP caches BEFORE firing OnForeignIpsResolved so
            // synchronous IsSafeForTunRoute checks immediately exclude them on first resolution.
            if (PacketDesyncCodec.IsAntiCheatDomain(h) || PacketDesyncCodec.IsPassthroughGameDomain(h))
            {
                long classExpiresAt = DateTime.UtcNow.Ticks + BypassTargetClassTtlTicks;
                bool isAc = PacketDesyncCodec.IsAntiCheatDomain(h);
                var targetV4 = isAc ? CachedAntiCheatIpv4s : CachedPassthroughGameIpv4s;
                var targetV6 = isAc ? CachedAntiCheatIpv6s : CachedPassthroughGameIpv6s;
                if (targetV4.Count >= MaxBypassTargetIps) EvictHalfEntries(targetV4);
                if (targetV6.Count >= MaxBypassTargetIps) EvictHalfEntries(targetV6);
                for (int i = 0; i < ips.Length; i++)
                {
                    IPAddress ip = ips[i];
                    if (ip == null) continue;
                    if (ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        uint v4 = ReadBigEndianIpv4(ip.GetAddressBytes());
                        targetV4[v4] = classExpiresAt;
                    }
                    else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        byte[] b = ip.GetAddressBytes();
                        ulong hi = ((ulong)b[0] << 56) | ((ulong)b[1] << 48) | ((ulong)b[2] << 40) | ((ulong)b[3] << 32) |
                                   ((ulong)b[4] << 24) | ((ulong)b[5] << 16) | ((ulong)b[6] << 8) | b[7];
                        ulong lo = ((ulong)b[8] << 56) | ((ulong)b[9] << 48) | ((ulong)b[10] << 40) | ((ulong)b[11] << 32) |
                                   ((ulong)b[12] << 24) | ((ulong)b[13] << 16) | ((ulong)b[14] << 8) | b[15];
                        targetV6[new Ipv6Key128(hi, lo)] = classExpiresAt;
                    }
                }
                NotifyForeignIpsResolved(h, ips);
                return;
            }

            // v6.5 Dynamic Route Event: notify subscribers (e.g. WintunHybridEngine) for non-domestic foreign domains
            NotifyForeignIpsResolved(h, ips);

            bool trackable = NeedsDohOverride(h) ||
                             IsGoogleOrYouTubeDomain(h) ||
                             IsMetaDomain(h) ||
                             IsSoundCloudOrWebCdnHost(h) ||
                             IsDiscordCacheHost(h) ||
                             PacketDesyncCodec.IsStrictTspuTargetHost(h);
            if (!trackable) return;

            bool isStrictTspu = PacketDesyncCodec.IsStrictTspuTargetHost(h) ||
                                IsGoogleOrYouTubeDomain(h) ||
                                IsMetaDomain(h) ||
                                IsSoundCloudOrWebCdnHost(h) ||
                                IsDiscordCacheHost(h);
            long expiresAt = DateTime.UtcNow.AddMinutes(30).Ticks;
            if (BypassTargetIpv4s.Count > MaxBypassTargetIps || BypassTargetIpv6s.Count > MaxBypassTargetIps)
            {
                PruneBypassTargetMaps(DateTime.UtcNow.Ticks);
            }
            if (StrictTspuIpv4s.Count > MaxBypassTargetIps) EvictHalfEntries(StrictTspuIpv4s);
            if (StrictTspuIpv6s.Count > MaxBypassTargetIps) EvictHalfEntries(StrictTspuIpv6s);

            for (int i = 0; i < ips.Length; i++)
            {
                IPAddress ip = ips[i];
                if (!IsValidPublicUnicastIp(ip)) continue;
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    uint ipV4 = ReadBigEndianIpv4(ip.GetAddressBytes());
                    BypassTargetIpv4s[ipV4] = expiresAt;
                    if (isStrictTspu) StrictTspuIpv4s[ipV4] = expiresAt;
                }
                else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    string ipStr = ip.ToString();
                    BypassTargetIpv6s[ipStr] = expiresAt;
                    if (isStrictTspu) StrictTspuIpv6s[ipStr] = expiresAt;
                }
            }
        }

        internal static void TrackResolvedHostIpsFromWire(
            string host, uint[] ipv4s, int v4Count, ulong[] ipv6Hi, ulong[] ipv6Lo, int v6Count)
        {
            if (string.IsNullOrEmpty(host) || (v4Count <= 0 && v6Count <= 0)) return;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2)
                h = h.Substring(1, h.Length - 2);
            if (h.Length == 0) return;

            if (PacketDesyncCodec.IsPureDomesticDomain(h))
            {
                long classExpiresAt = DateTime.UtcNow.Ticks + BypassTargetClassTtlTicks;
                if (v4Count > 0 && CachedDomesticOrAntiCheatIpv4s.Count >= MaxBypassTargetIps) EvictHalfEntries(CachedDomesticOrAntiCheatIpv4s);
                if (v6Count > 0 && CachedDomesticOrAntiCheatIpv6s.Count >= MaxBypassTargetIps) EvictHalfEntries(CachedDomesticOrAntiCheatIpv6s);
                for (int i = 0; i < v4Count; i++)
                {
                    if (ipv4s[i] != 0) CachedDomesticOrAntiCheatIpv4s[ipv4s[i]] = classExpiresAt;
                }
                for (int i = 0; i < v6Count; i++)
                {
                    if (ipv6Hi[i] != 0 || ipv6Lo[i] != 0) CachedDomesticOrAntiCheatIpv6s[new Ipv6Key128(ipv6Hi[i], ipv6Lo[i])] = classExpiresAt;
                }
                return;
            }

            // Populate anti-cheat / passthrough game IP caches BEFORE firing OnForeignIpsResolved so
            // synchronous IsSafeForTunRoute checks immediately exclude them on first resolution.
            bool isAcOrGame = PacketDesyncCodec.IsAntiCheatDomain(h) || PacketDesyncCodec.IsPassthroughGameDomain(h);
            if (isAcOrGame)
            {
                long classExpiresAt = DateTime.UtcNow.Ticks + BypassTargetClassTtlTicks;
                bool isAc = PacketDesyncCodec.IsAntiCheatDomain(h);
                var targetV4 = isAc ? CachedAntiCheatIpv4s : CachedPassthroughGameIpv4s;
                var targetV6 = isAc ? CachedAntiCheatIpv6s : CachedPassthroughGameIpv6s;
                if (v4Count > 0 && targetV4.Count >= MaxBypassTargetIps) EvictHalfEntries(targetV4);
                if (v6Count > 0 && targetV6.Count >= MaxBypassTargetIps) EvictHalfEntries(targetV6);
                for (int i = 0; i < v4Count; i++)
                {
                    if (ipv4s[i] != 0) targetV4[ipv4s[i]] = classExpiresAt;
                }
                for (int i = 0; i < v6Count; i++)
                {
                    if (ipv6Hi[i] != 0 || ipv6Lo[i] != 0) targetV6[new Ipv6Key128(ipv6Hi[i], ipv6Lo[i])] = classExpiresAt;
                }
            }

            Action<string, IPAddress[]> foreignHandler = OnForeignIpsResolved;
            if (foreignHandler != null)
            {
                List<IPAddress> foreignList = null;
                for (int i = 0; i < v4Count; i++)
                {
                    uint ipV4 = ipv4s[i];
                    if (PacketDesyncCodec.IsSinkholeOrBogonIpv4(ipV4)) continue;
                    uint b0 = (ipV4 >> 24) & 0xFF;
                    if (b0 == 25 || b0 == 26 || WinDivertEngine.IsExcludedDoHIpv4(ipV4)) continue;
                    byte[] raw4 = new byte[]
                    {
                        (byte)((ipV4 >> 24) & 0xFF),
                        (byte)((ipV4 >> 16) & 0xFF),
                        (byte)((ipV4 >> 8) & 0xFF),
                        (byte)(ipV4 & 0xFF)
                    };
                    if (foreignList == null) foreignList = new List<IPAddress>(v4Count + v6Count);
                    foreignList.Add(new IPAddress(raw4));
                }
                for (int i = 0; i < v6Count; i++)
                {
                    if (PacketDesyncCodec.IsSinkholeOrBogonIpv6(ipv6Hi[i], ipv6Lo[i]) ||
                        WinDivertEngine.IsExcludedDoHIpv6(ipv6Hi[i], ipv6Lo[i]))
                        continue;
                    byte[] raw6 = new byte[16];
                    ulong hi = ipv6Hi[i];
                    ulong lo = ipv6Lo[i];
                    for (int k = 0; k < 8; k++)
                    {
                        raw6[k] = (byte)((hi >> ((7 - k) * 8)) & 0xFF);
                        raw6[8 + k] = (byte)((lo >> ((7 - k) * 8)) & 0xFF);
                    }
                    if (foreignList == null) foreignList = new List<IPAddress>(v4Count + v6Count);
                    foreignList.Add(new IPAddress(raw6));
                }
                if (foreignList != null && foreignList.Count > 0)
                {
                    try { foreignHandler(h, foreignList.ToArray()); } catch { }
                }
            }

            if (isAcOrGame)
                return;

            bool trackable = NeedsDohOverride(h) ||
                             IsGoogleOrYouTubeDomain(h) ||
                             IsMetaDomain(h) ||
                             IsSoundCloudOrWebCdnHost(h) ||
                             IsDiscordCacheHost(h) ||
                             PacketDesyncCodec.IsStrictTspuTargetHost(h);
            if (!trackable) return;

            bool isStrictTspu = PacketDesyncCodec.IsStrictTspuTargetHost(h) ||
                                IsGoogleOrYouTubeDomain(h) ||
                                IsMetaDomain(h) ||
                                IsSoundCloudOrWebCdnHost(h) ||
                                IsDiscordCacheHost(h);
            long expiresAt = DateTime.UtcNow.AddMinutes(30).Ticks;
            if (BypassTargetIpv4s.Count > MaxBypassTargetIps || BypassTargetIpv6s.Count > MaxBypassTargetIps)
            {
                PruneBypassTargetMaps(DateTime.UtcNow.Ticks);
            }
            if (StrictTspuIpv4s.Count > MaxBypassTargetIps) EvictHalfEntries(StrictTspuIpv4s);
            if (StrictTspuIpv6s.Count > MaxBypassTargetIps) EvictHalfEntries(StrictTspuIpv6s);

            for (int i = 0; i < v4Count; i++)
            {
                uint ipV4 = ipv4s[i];
                if (PacketDesyncCodec.IsSinkholeOrBogonIpv4(ipV4)) continue;
                uint b0 = (ipV4 >> 24) & 0xFF;
                if (b0 == 25 || b0 == 26) continue;
                BypassTargetIpv4s[ipV4] = expiresAt;
                if (isStrictTspu) StrictTspuIpv4s[ipV4] = expiresAt;
            }
            for (int i = 0; i < v6Count; i++)
            {
                if (PacketDesyncCodec.IsSinkholeOrBogonIpv6(ipv6Hi[i], ipv6Lo[i])) continue;
                byte[] addrBytes = new byte[16];
                ulong hi = ipv6Hi[i];
                ulong lo = ipv6Lo[i];
                for (int k = 0; k < 8; k++)
                {
                    addrBytes[k] = (byte)((hi >> ((7 - k) * 8)) & 0xFF);
                    addrBytes[8 + k] = (byte)((lo >> ((7 - k) * 8)) & 0xFF);
                }
                string ipStr = new IPAddress(addrBytes).ToString();
                BypassTargetIpv6s[ipStr] = expiresAt;
                if (isStrictTspu) StrictTspuIpv6s[ipStr] = expiresAt;
            }
        }

        public static bool IsStrictTspuDestination(byte[] packet, int packetLen, bool isV6)
        {
            if (packet == null) return false;
            long nowTicks = DateTime.UtcNow.Ticks;
            if (!isV6)
            {
                if (packetLen < 20 || StrictTspuIpv4s.IsEmpty) return false;
                uint dstIp = ((uint)(packet[16] & 0xFF) << 24) |
                             ((uint)(packet[17] & 0xFF) << 16) |
                             ((uint)(packet[18] & 0xFF) << 8) |
                             (uint)(packet[19] & 0xFF);
                long expiresAt;
                if (StrictTspuIpv4s.TryGetValue(dstIp, out expiresAt))
                {
                    if (expiresAt > nowTicks) return true;
                    long removed;
                    StrictTspuIpv4s.TryRemove(dstIp, out removed);
                }
                return false;
            }
            else
            {
                if (packetLen < 40 || StrictTspuIpv6s.IsEmpty) return false;
                byte[] addrBytes = new byte[16];
                Buffer.BlockCopy(packet, 24, addrBytes, 0, 16);
                string key = new IPAddress(addrBytes).ToString();
                long expiresAt;
                if (StrictTspuIpv6s.TryGetValue(key, out expiresAt))
                {
                    if (expiresAt > nowTicks) return true;
                    long removed;
                    StrictTspuIpv6s.TryRemove(key, out removed);
                }
                return false;
            }
        }

        public static bool IsBypassTargetIpv4(uint bigEndianIpv4)
        {
            if (bigEndianIpv4 == 0) return false;
            long expiresAt;
            if (BypassTargetIpv4s.TryGetValue(bigEndianIpv4, out expiresAt))
            {
                if (expiresAt > DateTime.UtcNow.Ticks) return true;
                long removed;
                BypassTargetIpv4s.TryRemove(bigEndianIpv4, out removed);
            }
            return false;
        }

        public static bool IsBypassTargetDestination(byte[] packet, int packetLen, bool isV6)
        {
            if (packet == null) return false;
            long nowTicks = DateTime.UtcNow.Ticks;
            if (!isV6)
            {
                if (packetLen < 20 || BypassTargetIpv4s.IsEmpty) return false;
                uint dstIp = ((uint)(packet[16] & 0xFF) << 24) |
                             ((uint)(packet[17] & 0xFF) << 16) |
                             ((uint)(packet[18] & 0xFF) << 8) |
                             (uint)(packet[19] & 0xFF);
                long expiresAt;
                if (BypassTargetIpv4s.TryGetValue(dstIp, out expiresAt))
                {
                    if (expiresAt > nowTicks) return true;
                    long removed;
                    BypassTargetIpv4s.TryRemove(dstIp, out removed);
                }
                return false;
            }
            else
            {
                if (packetLen < 40 || BypassTargetIpv6s.IsEmpty) return false;
                byte[] addrBytes = new byte[16];
                Buffer.BlockCopy(packet, 24, addrBytes, 0, 16);
                string key = new IPAddress(addrBytes).ToString();
                long expiresAt;
                if (BypassTargetIpv6s.TryGetValue(key, out expiresAt))
                {
                    if (expiresAt > nowTicks) return true;
                    long removed;
                    BypassTargetIpv6s.TryRemove(key, out removed);
                }
                return false;
            }
        }

        /// <summary>
        /// Resets all DNS/IP/wire caches, IPv6 connectivity probe state, pooled TLS sockets, and persistent DoH HttpClient pool
        /// on network adapter/VPN/Wi-Fi transitions, flushes Windows DNS cache, and re-warms top domains.
        /// </summary>
        private static void EvictHalfEntries<TKey, TVal>(ConcurrentDictionary<TKey, TVal> dict)
        {
            if (dict == null) return;
            int target = Math.Max(1, dict.Count / 2);
            foreach (var kv in dict)
            {
                if (target-- <= 0) break;
                TVal ignored;
                dict.TryRemove(kv.Key, out ignored);
            }
        }

        public static void OnPowerResume()
        {
            ClearDohTlsPool();
            InvalidateIpv6ConnectivityCache();
            ResetEndpointHealth();
            OnNetworkChanged();
            if (!NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive)
            {
                StartBackgroundPreWarm();
            }
        }

        internal static void OnVpnTransition(bool fullTunnelVpnActive)
        {
            if (fullTunnelVpnActive)
            {
                // Full-tunnel VPN active: drop pre-VPN DoH sockets cleanly without flushing OS DNS or firing pre-warm traffic
                Interlocked.Increment(ref _networkEpoch);
                ClearDohTlsPool();
                ResetEndpointHealth();
                try
                {
                    HttpClient newClient = CreateSharedDohHttpClient();
                    HttpClient oldClient = Interlocked.Exchange(ref _sharedDohHttpClient, newClient);
                    if (oldClient != null && !ReferenceEquals(oldClient, newClient))
                    {
                        try { oldClient.CancelPendingRequests(); } catch { }
                        Task.Delay(500).ContinueWith(_ => { try { oldClient.Dispose(); } catch { } });
                    }
                }
                catch { }
                return;
            }

            // Full-tunnel VPN disconnected: clear VPN-era DNS caches/sockets cleanly (zero OS DNS flush!) and re-warm ISP DNS
            OnNetworkChanged();
        }

        public static void OnNetworkChanged()
        {
            NetworkAccelerator.InvalidateCanonicalFingerprintCache();
            Interlocked.Increment(ref _networkEpoch);
            ResetEndpointHealth();
            Cache.Clear();
            AddressCache.Clear();
            DiscordAddressCache.Clear();
            DiscordAddressExpiresAt.Clear();
            BypassTargetIpv4s.Clear();
            BypassTargetIpv6s.Clear();
            StrictTspuIpv4s.Clear();
            StrictTspuIpv6s.Clear();
            CachedDomesticOrAntiCheatIpv4s.Clear();
            CachedAntiCheatIpv4s.Clear();
            CachedPassthroughGameIpv4s.Clear();
            CachedDomesticOrAntiCheatIpv6s.Clear();
            CachedAntiCheatIpv6s.Clear();
            CachedPassthroughGameIpv6s.Clear();
            TcpReachableRttV4.Clear();
            TcpSubnetRttV4.Clear();
            PopPenaltyCounts.Clear();
            TcpProbeInFlight.Clear();
            PreWarmedGgcClusters.Clear();
            GgcDeadSiblingsV4.Clear();
            GgcAliveSiblingsV4.Clear();
            GgcSynTimeoutStrikesV4.Clear();
            InFlightWireQueries.Clear();
            InFlightBackgroundWireRefreshes.Clear();
            WireCache.Clear();
            MetaEnrichedCache.Clear();
            MetaEnrichInFlight.Clear();
            DynamicPoisonedDomains.Clear();
            PacketDesyncCodec.ClearDynamicBlockpageIpv4s();
            ClearDohTlsPool();
            Volatile.Write(ref _ipv6ConnectivityState, -1);
            Volatile.Write(ref _ipv6CheckedExpiresAtTicks, 0);
            Interlocked.Increment(ref _discordAddressVersion);

            HttpClient newClient = CreateSharedDohHttpClient();
            HttpClient oldClient = Interlocked.Exchange(ref _sharedDohHttpClient, newClient);
            if (oldClient != null && !ReferenceEquals(oldClient, newClient))
            {
                try { oldClient.CancelPendingRequests(); } catch { }
                Task.Delay(500).ContinueWith(_ =>
                {
                    try { oldClient.Dispose(); } catch { }
                });
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            long prevReset = Interlocked.Read(ref _lastNetworkResetTicks);
            bool runHeavyReset = (nowTicks - prevReset >= TimeSpan.FromMilliseconds(200).Ticks) &&
                (Interlocked.CompareExchange(ref _lastNetworkResetTicks, nowTicks, prevReset) == prevReset);
            if (runHeavyReset)
            {
                // NetPulse 7.0 (RC3): NEVER nuke Windows' global Dnscache on routine network changes!
                // DoH/synthetic wire replies are clamped to 30-120s TTL so Windows refreshes naturally without breaking active apps.
                Interlocked.Exchange(ref _preWarmStarted, 0);
                if (!NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive)
                {
                    StartBackgroundPreWarm(50);
                }
            }
        }

        /// <summary>
        /// Checks whether an IP address is a valid public unicast IP (not loopback, private LAN, link-local, CGNAT, bogon, or ISP blockpage sinkhole).
        /// </summary>
        public static bool IsValidPublicUnicastIp(IPAddress ip)
        {
            if (ip == null) return false;
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.None))
                return false;

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                int b0 = b[0] & 0xFF;
                int b1 = b[1] & 0xFF;

                if (b0 == 0 || b0 == 10 || b0 == 127) return false;
                if (b0 == 100 && b1 >= 64 && b1 <= 127) return false; // CGNAT 100.64.0.0/10
                if (b0 == 169 && b1 == 254) return false;             // Link-local 169.254.0.0/16
                if (b0 == 172 && b1 >= 16 && b1 <= 31) return false;  // RFC1918 172.16.0.0/12
                if (b0 == 192 && b1 == 168) return false;             // RFC1918 192.168.0.0/16
                if (b0 == 198 && (b1 == 18 || b1 == 19)) return false;// Benchmark / Fake-IP 198.18.0.0/15
                if (b0 == 25 || b0 == 26) return false;               // Hamachi 25.0.0.0/8 & Radmin VPN 26.0.0.0/8
                if (b0 >= 224) return false;                          // Multicast / reserved
                uint ipHostOrder = ((uint)b0 << 24) | ((uint)b1 << 16) | ((uint)(b[2] & 0xFF) << 8) | (uint)(b[3] & 0xFF);
                if (PacketDesyncCodec.IsKnownIspBlockpageIpv4(ipHostOrder)) return false;
                return true;
            }

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast)
                    return false;
                byte[] b = ip.GetAddressBytes();
                if ((b[0] & 0xFE) == 0xFC) return false; // Unique local fc00::/7
                return true;
            }

            return false;
        }

        private static IPAddress[] FilterPublicUnicastIps(IPAddress[] input)
        {
            if (input == null || input.Length == 0) return new IPAddress[0];
            var list = new List<IPAddress>(input.Length);
            for (int i = 0; i < input.Length; i++)
            {
                if (IsValidPublicUnicastIp(input[i]))
                {
                    list.Add(input[i]);
                }
            }
            return list.ToArray();
        }

        private static readonly long DynamicPoisonedDomainTtlTicks = TimeSpan.FromMinutes(30).Ticks;

        public static bool IsDynamicPoisonedOrBlockedDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host) || DynamicPoisonedDomains.IsEmpty) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0 ||
                PacketDesyncCodec.IsPureDomesticDomain(h) ||
                PacketDesyncCodec.IsAntiCheatDomain(h) ||
                PacketDesyncCodec.IsLocalOnlyHostname(h) ||
                PacketDesyncCodec.IsNcsiOrConnectivityDomain(h))
                return false;

            long nowTicks = NowUtcTicks();
            long expTicks;
            if (DynamicPoisonedDomains.TryGetValue(h, out expTicks))
            {
                if (expTicks > nowTicks) return true;
                long ignored;
                DynamicPoisonedDomains.TryRemove(h, out ignored);
            }

            int dot = h.IndexOf('.');
            while (dot > 0 && dot + 1 < h.Length)
            {
                string parent = h.Substring(dot + 1);
                if (parent.IndexOf('.') < 0) break;
                if (DynamicPoisonedDomains.TryGetValue(parent, out expTicks))
                {
                    if (expTicks > nowTicks) return true;
                    long ignored;
                    DynamicPoisonedDomains.TryRemove(parent, out ignored);
                }
                dot = h.IndexOf('.', dot + 1);
            }
            return false;
        }

        public static void MarkDynamicPoisonedDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0 ||
                PacketDesyncCodec.IsPureDomesticDomain(h) ||
                PacketDesyncCodec.IsAntiCheatDomain(h) ||
                PacketDesyncCodec.IsLocalOnlyHostname(h) ||
                PacketDesyncCodec.IsNcsiOrConnectivityDomain(h))
                return;

            if (DynamicPoisonedDomains.Count >= MaxDynamicPoisonedDomains)
            {
                EvictHalfEntries(DynamicPoisonedDomains);
            }
            DynamicPoisonedDomains[h] = NowUtcTicks() + DynamicPoisonedDomainTtlTicks;

            // Evict any cached negative entry so the next query immediately resolves via encrypted DoH
            CacheEntry existing;
            if (Cache.TryGetValue(h, out existing) && existing != null && existing.IsNegative)
            {
                CacheEntry removed;
                Cache.TryRemove(h, out removed);
            }
        }

        public static bool IsUniversalForeignBypassCandidate(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2)
                h = h.Substring(1, h.Length - 2);
            if (h.Length == 0) return false;
            return !PacketDesyncCodec.IsPureDomesticDomain(h) &&
                   !PacketDesyncCodec.IsLocalOnlyHostname(h) &&
                   !PacketDesyncCodec.IsNcsiOrConnectivityDomain(h) &&
                   !PacketDesyncCodec.IsAntiCheatDomain(h) &&
                   !PacketDesyncCodec.IsPassthroughGameDomain(h);
        }

        internal static bool ShouldAcceptPlaintextUdpOutcome(
            int rcode, IPAddress[] addrs, bool encryptedDohStillPending, bool isPoisonProne)
        {
            // Plaintext UDP:53 NXDOMAIN MUST NEVER cancel or beat in-flight encrypted DoH!
            if (rcode == 3)
                return !encryptedDohStillPending;
            if (rcode != 0 || addrs == null || addrs.Length == 0)
                return false;
            for (int i = 0; i < addrs.Length; i++)
            {
                if (!IsValidPublicUnicastIp(addrs[i]))
                    return false;
            }
            if (encryptedDohStillPending && isPoisonProne)
                return false;
            return true;
        }

        private static bool IsKnownPoisonedDomain(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            if (PacketDesyncCodec.IsDomesticDomain(host) || PacketDesyncCodec.IsPassthroughGameDomain(host))
                return false;
            if (IsDynamicPoisonedOrBlockedDomain(host)) return true;
            if (KnownDnsPoisonedDomains.Contains(host)) return true;
            foreach (string poisoned in KnownDnsPoisonedDomains)
            {
                if (host.EndsWith("." + poisoned, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Ultra-fast resolution:
        /// 1. 0ms lookup from 30-minute in-memory ConcurrentDictionary cache (+ negative cache protection).
        /// 2. Instant UDP DNS race (< 3 ms via Dns.GetHostAddressesAsync) against persistent keep-alive HttpClient DoH pool (1.1.1.1 & 8.8.8.8).
        ///    If UDP DNS returns valid public unicast IPs within 35 ms (for non-poisoned domains or verified CDN AS ranges), returns immediately!
        /// 3. Falls back to 3-way raw Multi-Split DoH/DoT endpoints if needed.
        /// </summary>
        private sealed class DohResolveOutcome
        {
            public IPAddress[] Addresses;
            public int Rcode;
            public int TtlSeconds;
            public string Provider;
        }

        internal static void ClearCachesAndFlushOsDns(bool triggerFullNetworkReset)
        {
            if (triggerFullNetworkReset)
            {
                OnNetworkChanged();
                return;
            }
            Interlocked.Increment(ref _networkEpoch);
            Cache.Clear();
            AddressCache.Clear();
            DiscordAddressCache.Clear();
            DiscordAddressExpiresAt.Clear();
            BypassTargetIpv4s.Clear();
            BypassTargetIpv6s.Clear();
            StrictTspuIpv4s.Clear();
            StrictTspuIpv6s.Clear();
            CachedDomesticOrAntiCheatIpv4s.Clear();
            CachedAntiCheatIpv4s.Clear();
            CachedPassthroughGameIpv4s.Clear();
            CachedDomesticOrAntiCheatIpv6s.Clear();
            CachedAntiCheatIpv6s.Clear();
            CachedPassthroughGameIpv6s.Clear();
            WireCache.Clear();
            TcpReachableRttV4.Clear();
            TcpSubnetRttV4.Clear();
            PopPenaltyCounts.Clear();
            TcpProbeInFlight.Clear();
            PreWarmedGgcClusters.Clear();
            GgcDeadSiblingsV4.Clear();
            GgcAliveSiblingsV4.Clear();
            GgcSynTimeoutStrikesV4.Clear();
            InFlightWireQueries.Clear();
            InFlightBackgroundWireRefreshes.Clear();
            MetaEnrichedCache.Clear();
            MetaEnrichInFlight.Clear();
            DynamicPoisonedDomains.Clear();
            ClearDohTlsPool();
            NetworkAccelerator.InvalidateCanonicalFingerprintCache();
            Interlocked.Increment(ref _discordAddressVersion);
        }

        private static bool ShouldTriggerSwr(long createdAtTicks, long expiresAtTicks, long nowTicks)
        {
            if (createdAtTicks <= 0 || expiresAtTicks <= createdAtTicks) return false;
            long ttlTicks = expiresAtTicks - createdAtTicks;
            long remainingTicks = expiresAtTicks - nowTicks;
            return remainingTicks * 4L <= ttlTicks; // <= 25% TTL remaining (>= 75% elapsed)
        }

        private static void TriggerBackgroundHostRefresh(string cleanHost, long expectedEpoch)
        {
            Interlocked.Increment(ref _backgroundRefreshCount);
            Task.Run(async () =>
            {
                try
                {
                    if (Interlocked.Read(ref _networkEpoch) != expectedEpoch) return;
                    var sw = Stopwatch.StartNew();
                    DohResolveOutcome outcome = await ResolveHostUncachedAsync(cleanHost, 1800, false).ConfigureAwait(false);
                    sw.Stop();
                    if (Interlocked.Read(ref _networkEpoch) != expectedEpoch) return;
                    if (outcome != null && outcome.Rcode == 3)
                    {
                        StoreNegativeCache(cleanHost, Math.Max(TransientNegativeCacheTtlSeconds, Math.Min(NxDomainNegativeCacheTtlSeconds, outcome.TtlSeconds > 0 ? outcome.TtlSeconds : NxDomainNegativeCacheTtlSeconds)), expectedEpoch, true);
                    }
                    else if (outcome != null && outcome.Addresses != null && outcome.Addresses.Length > 0)
                    {
                        IPAddress[] ips = EnrichSpecialAnycastEdges(cleanHost, outcome.Addresses);
                        StoreInCache(cleanHost, ips, outcome.Provider ?? _lastActiveProvider, (int)sw.ElapsedMilliseconds, outcome.TtlSeconds, expectedEpoch);
                    }
                }
                catch { }
            });
        }

        private static void TriggerBackgroundWireRefresh(string cleanQname, ushort qtype, byte[] templateQueryWire, long expectedEpoch, string dedupKey = null)
        {
            Interlocked.Increment(ref _backgroundRefreshCount);
            Task.Run(async () =>
            {
                try
                {
                    if (Interlocked.Read(ref _networkEpoch) != expectedEpoch) return;
                    await RefreshWireEntryInBackgroundAsync(cleanQname, qtype, templateQueryWire, expectedEpoch).ConfigureAwait(false);
                }
                catch { }
                finally
                {
                    if (!string.IsNullOrEmpty(dedupKey))
                    {
                        byte ignored;
                        InFlightBackgroundWireRefreshes.TryRemove(dedupKey, out ignored);
                    }
                }
            });
        }

        internal static void SeedCacheWithAgeForTest(string hostname, IPAddress[] ips, int ttlSeconds, int elapsedPercent)
        {
            string clean = hostname.Trim().TrimEnd('.').ToLowerInvariant();
            long nowTicks = DateTime.UtcNow.Ticks;
            int clampedTtl = ClampTtlSeconds(clean, ttlSeconds);
            long ttlTicks = TimeSpan.FromSeconds(clampedTtl).Ticks;
            long ageTicks = (ttlTicks * Math.Max(0, Math.Min(99, elapsedPercent))) / 100L;
            long createdAt = nowTicks - ageTicks;
            long expiresAt = createdAt + ttlTicks;
            Cache[clean] = new CacheEntry
            {
                Addresses = ips,
                CreatedAtTicks = createdAt,
                ExpiresAtTicks = expiresAt,
                Provider = "TestSeed",
                IsNegative = false,
                RefreshStarted = 0
            };
            AddressCache[clean] = ips;
            TrackBypassTargetIps(clean, ips);
            if (IsDiscordCacheHost(clean))
            {
                DiscordAddressCache[clean] = ips;
                DiscordAddressExpiresAt[clean] = expiresAt;
            }
        }

        internal static void SeedWireCacheWithAgeForTest(string qname, ushort qtype, byte[] wireResp, int ttlSeconds, int elapsedPercent)
        {
            string clean = qname.Trim().TrimEnd('.').ToLowerInvariant();
            string key = clean + "|" + qtype;
            long nowTicks = NowUtcTicks();
            int clampedTtl = ClampTtlSeconds(clean, ttlSeconds);
            long ttlTicks = TimeSpan.FromSeconds(clampedTtl).Ticks;
            long ageTicks = (ttlTicks * Math.Max(0, elapsedPercent)) / 100L;
            long createdAt = nowTicks - ageTicks;
            WireCache[key] = new WireCacheEntry
            {
                WireResponse = wireResp,
                StaleWireResponse = null,
                CreatedAtTicks = createdAt,
                ExpiresAtTicks = createdAt + ttlTicks,
                RefreshStarted = 0,
                LastStaleRefreshAttemptTicks = 0
            };
        }

        internal static void SeedExpiredWireCacheForTest(string qname, ushort qtype, byte[] wireResp, int expiredAgoSeconds)
        {
            string clean = qname.Trim().TrimEnd('.').ToLowerInvariant();
            string key = clean + "|" + qtype;
            long nowTicks = NowUtcTicks();
            long expiresAt = nowTicks - TimeSpan.FromSeconds(Math.Max(1, expiredAgoSeconds)).Ticks;
            WireCache[key] = new WireCacheEntry
            {
                WireResponse = wireResp,
                StaleWireResponse = null,
                CreatedAtTicks = expiresAt - TimeSpan.FromSeconds(WireReplyMaxTtlSeconds).Ticks,
                ExpiresAtTicks = expiresAt,
                RefreshStarted = 0,
                LastStaleRefreshAttemptTicks = 0
            };
        }

        internal static bool IsAcceptableDnsWireReplyForTest(byte[] body, string qname = null, ushort qtype = 0)
        {
            return IsAcceptableDnsWireReply(body, qname, qtype);
        }

        internal static string FastNormalizeHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return string.Empty;
            int start = 0;
            int end = host.Length;
            while (start < end && host[start] <= ' ') start++;
            while (end > start && (host[end - 1] <= ' ' || host[end - 1] == '.')) end--;
            if (start >= end) return string.Empty;
            bool needsLower = false;
            for (int i = start; i < end; i++)
            {
                char c = host[i];
                if (c >= 'A' && c <= 'Z') { needsLower = true; break; }
            }
            if (start == 0 && end == host.Length && !needsLower)
                return host;
            string slice = (start == 0 && end == host.Length) ? host : host.Substring(start, end - start);
            return needsLower ? slice.ToLowerInvariant() : slice;
        }

        /// <summary>
        /// Zero-regex parser for cluster-pinned YouTube/Shorts GGC hostnames (e.g. rr1---sn-xapbiu-ov1e.googlevideo.com).
        /// Because the cluster ID is embedded directly in the hostname, Cloudflare 1.1.1.1 and Google 8.8.8.8 resolve
        /// the exact same local ISP GGC node (e.g. 5ms), enabling zero-grace DoH return AND predictive sibling rr1..rr4 pre-warming.
        /// </summary>
        internal static bool TryParseGgcSiblingCluster(string host, out int nodeIndex, out string clusterSuffix)
        {
            string ignoredPrefix;
            return TryParseGgcSiblingCluster(host, out nodeIndex, out ignoredPrefix, out clusterSuffix);
        }

        internal static bool TryParseGgcSiblingCluster(string host, out int nodeIndex, out string clusterPrefix, out string clusterSuffix)
        {
            nodeIndex = 0;
            clusterPrefix = null;
            clusterSuffix = null;
            if (string.IsNullOrEmpty(host) || host.Length < 21) return false;
            string h = FastNormalizeHost(host);
            if (!h.EndsWith(".googlevideo.com", StringComparison.Ordinal) &&
                !h.EndsWith(".c.youtube.com", StringComparison.Ordinal))
                return false;
            int pos;
            if (h.StartsWith("rr", StringComparison.Ordinal))
            {
                clusterPrefix = "rr";
                pos = 2;
            }
            else if (h.Length > 2 && h[0] == 'r' && h[1] >= '0' && h[1] <= '9')
            {
                clusterPrefix = "r";
                pos = 1;
            }
            else
            {
                return false;
            }
            int num = 0;
            int digits = 0;
            while (pos < h.Length && h[pos] >= '0' && h[pos] <= '9' && digits < 2)
            {
                num = num * 10 + (h[pos] - '0');
                pos++;
                digits++;
            }
            if (digits == 0 || num < 1 || num > 16) return false;
            if (pos + 6 >= h.Length ||
                h[pos] != '-' || h[pos + 1] != '-' || h[pos + 2] != '-' ||
                h[pos + 3] != 's' || h[pos + 4] != 'n' || h[pos + 5] != '-')
                return false;
            nodeIndex = num;
            clusterSuffix = h.Substring(pos);
            return true;
        }

        internal static bool IsClusterPinnedGgcHost(string host)
        {
            int ignoredIdx;
            string ignoredSuffix;
            return TryParseGgcSiblingCluster(host, out ignoredIdx, out ignoredSuffix);
        }

        public static void MarkGgcSiblingDead(uint ipv4HostOrder)
        {
            MarkGgcSiblingDead(ipv4HostOrder, GgcSiblingDeadTtlSeconds);
        }

        public static void MarkGgcSiblingDead(uint ipv4HostOrder, int ttlSeconds)
        {
            if (ipv4HostOrder == 0u) return;
            int clampedTtl = Math.Max(15, Math.Min(GgcSiblingMaxDeadTtlSeconds, ttlSeconds));
            long now = NowUtcTicks();
            long ignoredAlive;
            GgcAliveSiblingsV4.TryRemove(ipv4HostOrder, out ignoredAlive);
            long ignoredStrike;
            GgcSynTimeoutStrikesV4.TryRemove(ipv4HostOrder, out ignoredStrike);

            long existingExp;
            if (GgcDeadSiblingsV4.TryGetValue(ipv4HostOrder, out existingExp))
            {
                if (existingExp > now)
                {
                    // Already marked dead and still active: do NOT refresh TTL!
                    return;
                }
                long removed;
                GgcDeadSiblingsV4.TryRemove(ipv4HostOrder, out removed);
            }

            if (GgcDeadSiblingsV4.Count >= MaxGgcLivenessEntries)
            {
                PruneGgcLivenessMap(GgcDeadSiblingsV4, now);
            }
            GgcDeadSiblingsV4.TryAdd(ipv4HostOrder, now + TimeSpan.FromSeconds(clampedTtl).Ticks);
        }

        public static void MarkGgcSiblingAlive(uint ipv4HostOrder)
        {
            if (ipv4HostOrder == 0u) return;
            long now = NowUtcTicks();
            long ignoredDead;
            GgcDeadSiblingsV4.TryRemove(ipv4HostOrder, out ignoredDead);
            long ignoredStrike;
            GgcSynTimeoutStrikesV4.TryRemove(ipv4HostOrder, out ignoredStrike);

            if (GgcAliveSiblingsV4.Count >= MaxGgcLivenessEntries)
            {
                PruneGgcLivenessMap(GgcAliveSiblingsV4, now);
            }
            GgcAliveSiblingsV4[ipv4HostOrder] = now + GgcSiblingAliveTtlTicks;
        }

        public static bool MarkGgcSiblingAliveIfNotDead(uint ipv4HostOrder)
        {
            if (ipv4HostOrder == 0u) return false;
            // A DPI-RST'd local GGC still completes raw TCP SYN in ~5ms; never clear an active dead mark here.
            if (IsGgcSiblingKnownDead(ipv4HostOrder)) return false;
            long now = NowUtcTicks();
            long ignoredStrike;
            GgcSynTimeoutStrikesV4.TryRemove(ipv4HostOrder, out ignoredStrike);

            if (GgcAliveSiblingsV4.Count >= MaxGgcLivenessEntries)
            {
                PruneGgcLivenessMap(GgcAliveSiblingsV4, now);
            }
            if (IsGgcSiblingKnownDead(ipv4HostOrder)) return false;
            GgcAliveSiblingsV4[ipv4HostOrder] = now + GgcSiblingAliveTtlTicks;
            return true;
        }

        public static bool IsGgcSiblingKnownDead(uint ipv4HostOrder)
        {
            if (ipv4HostOrder == 0u || GgcDeadSiblingsV4.IsEmpty) return false;
            long exp;
            if (!GgcDeadSiblingsV4.TryGetValue(ipv4HostOrder, out exp)) return false;
            if (exp > NowUtcTicks()) return true;
            long removed;
            GgcDeadSiblingsV4.TryRemove(ipv4HostOrder, out removed);
            return false;
        }

        private static bool IsGgcSiblingKnownAlive(uint ipv4HostOrder)
        {
            if (ipv4HostOrder == 0u || GgcAliveSiblingsV4.IsEmpty) return false;
            long exp;
            if (!GgcAliveSiblingsV4.TryGetValue(ipv4HostOrder, out exp)) return false;
            if (exp > NowUtcTicks()) return true;
            long removed;
            GgcAliveSiblingsV4.TryRemove(ipv4HostOrder, out removed);
            return false;
        }

        private static void PruneGgcLivenessMap(ConcurrentDictionary<uint, long> map, long nowTicks)
        {
            foreach (var kv in map)
            {
                if (kv.Value <= nowTicks)
                {
                    long removed;
                    map.TryRemove(kv.Key, out removed);
                }
            }
            if (map.Count >= MaxGgcLivenessEntries)
            {
                EvictHalfEntries(map);
            }
        }

        private static void CollectCachedIpv4sForHost(string host, List<uint> dst)
        {
            if (string.IsNullOrEmpty(host) || dst == null) return;
            IPAddress[] ips;
            if (AddressCache.TryGetValue(host, out ips) && ips != null && ips.Length > 0)
            {
                for (int i = 0; i < ips.Length; i++)
                {
                    if (ips[i] != null && ips[i].AddressFamily == AddressFamily.InterNetwork)
                    {
                        uint v4 = ReadBigEndianIpv4(ips[i].GetAddressBytes());
                        if (v4 != 0u && !dst.Contains(v4)) dst.Add(v4);
                    }
                }
                return;
            }

            CacheEntry ce;
            if (Cache.TryGetValue(host, out ce) && ce != null && !ce.IsNegative && ce.Addresses != null && ce.Addresses.Length > 0)
            {
                for (int i = 0; i < ce.Addresses.Length; i++)
                {
                    if (ce.Addresses[i] != null && ce.Addresses[i].AddressFamily == AddressFamily.InterNetwork)
                    {
                        uint v4 = ReadBigEndianIpv4(ce.Addresses[i].GetAddressBytes());
                        if (v4 != 0u && !dst.Contains(v4)) dst.Add(v4);
                    }
                }
                return;
            }

            WireCacheEntry wce;
            if (WireCache.TryGetValue(host + "|1", out wce) && wce != null && wce.WireResponse != null && wce.WireResponse.Length >= 28)
            {
                if ((wce.WireResponse[3] & 0x0F) == 0)
                {
                    IPAddress[] wireIps = ParseDnsResponseWire(wce.WireResponse);
                    for (int i = 0; i < wireIps.Length; i++)
                    {
                        if (wireIps[i] != null && wireIps[i].AddressFamily == AddressFamily.InterNetwork)
                        {
                            uint v4 = ReadBigEndianIpv4(wireIps[i].GetAddressBytes());
                            if (v4 != 0u && !dst.Contains(v4)) dst.Add(v4);
                        }
                    }
                }
            }
        }

        public static bool TryPickHealthyGgcSiblingIp(string host, uint deadIpHostOrder, out uint healthyIpHostOrder)
        {
            healthyIpHostOrder = 0u;
            int nodeIdx;
            string clusterPrefix;
            string clusterSuffix;
            if (!TryParseGgcSiblingCluster(host, out nodeIdx, out clusterPrefix, out clusterSuffix))
                return false;

            uint bestIp = 0u;
            int bestTier = int.MaxValue;
            int bestRank = int.MaxValue;
            var candidateIps = new List<uint>(4);
            var allClusterIps = new List<uint>(GgcSiblingPreWarmMaxNode);
            int deadCount = 0;

            for (int n = 1; n <= GgcSiblingPreWarmMaxNode; n++)
            {
                string sibling = clusterPrefix + n + clusterSuffix;
                candidateIps.Clear();
                CollectCachedIpv4sForHost(sibling, candidateIps);
                for (int i = 0; i < candidateIps.Count; i++)
                {
                    uint cand = candidateIps[i];
                    if (cand == 0u) continue;
                    if (!allClusterIps.Contains(cand)) allClusterIps.Add(cand);
                    if (IsGgcSiblingKnownDead(cand))
                    {
                        deadCount++;
                        continue;
                    }
                    if (cand == deadIpHostOrder) continue;
                    if (IspStrategyCore.IsBlackholedTcp443Ip(cand, sibling, false)) continue;

                    int rank = GetCachedReachabilityRankV4(cand, sibling);
                    bool alive = IsGgcSiblingKnownAlive(cand);
                    int tier = alive ? 0 : (rank < 100000 ? 1 : 2);
                    if (tier == 2) continue;

                    if (bestIp == 0u || tier < bestTier || (tier == bestTier && rank < bestRank))
                    {
                        bestIp = cand;
                        bestTier = tier;
                        bestRank = rank;
                    }
                }
            }

            if (bestIp != 0u)
            {
                healthyIpHostOrder = bestIp;
                return true;
            }

            // Never blackhole 100% of a GGC cluster: if every known cached sibling IP is marked dead, clear them all.
            if (allClusterIps.Count > 0 && deadCount > 0)
            {
                bool allDead = true;
                for (int i = 0; i < allClusterIps.Count; i++)
                {
                    if (!IsGgcSiblingKnownDead(allClusterIps[i]))
                    {
                        allDead = false;
                        break;
                    }
                }
                if (allDead)
                {
                    long ignoredDead;
                    for (int i = 0; i < allClusterIps.Count; i++)
                    {
                        GgcDeadSiblingsV4.TryRemove(allClusterIps[i], out ignoredDead);
                    }
                    uint bestAfterClear = 0u;
                    for (int i = 0; i < allClusterIps.Count; i++)
                    {
                        uint cand = allClusterIps[i];
                        if (cand == 0u || cand == deadIpHostOrder) continue;
                        if (IspStrategyCore.IsBlackholedTcp443Ip(cand, host, false)) continue;
                        bestAfterClear = cand;
                        break;
                    }
                    if (bestAfterClear != 0u)
                    {
                        healthyIpHostOrder = bestAfterClear;
                        return true;
                    }
                }
            }
            return false;
        }

        public static byte[] TryRewriteDeadGgcWireResponse(string host, byte[] dnsWireReply, out uint replacedDeadIp, out uint chosenHealthyIp)
        {
            replacedDeadIp = 0u;
            chosenHealthyIp = 0u;
            if (string.IsNullOrEmpty(host) || dnsWireReply == null || dnsWireReply.Length < 28)
                return null;
            if (!IsClusterPinnedGgcHost(host))
                return null;

            // Require QR=1 response, RCODE=0, QDCOUNT >= 1, ANCOUNT >= 1
            if ((dnsWireReply[2] & 0x80) == 0) return null;
            if ((dnsWireReply[3] & 0x0F) != 0) return null;
            int qdCount = ((dnsWireReply[4] & 0xFF) << 8) | (dnsWireReply[5] & 0xFF);
            int anCount = ((dnsWireReply[6] & 0xFF) << 8) | (dnsWireReply[7] & 0xFF);
            if (qdCount < 1 || anCount < 1 || anCount > 64) return null;

            int pos = 12;
            ushort firstQtype = 0;
            for (int q = 0; q < qdCount; q++)
            {
                pos = SkipDnsNameForRanker(dnsWireReply, pos);
                if (pos < 0 || pos + 4 > dnsWireReply.Length) return null;
                ushort qt = (ushort)(((dnsWireReply[pos] & 0xFF) << 8) | (dnsWireReply[pos + 1] & 0xFF));
                if (q == 0) firstQtype = qt;
                pos += 4;
            }
            if (firstQtype != 1) return null;

            var aOffsets = new List<int>(Math.Min(anCount, 8));
            var aIps = new List<uint>(Math.Min(anCount, 8));
            var ttlOffsets = new List<int>(Math.Min(anCount, 8));
            uint firstDeadIp = 0u;

            for (int a = 0; a < anCount; a++)
            {
                pos = SkipDnsNameForRanker(dnsWireReply, pos);
                if (pos < 0 || pos + 10 > dnsWireReply.Length) break;
                int rrType = ((dnsWireReply[pos] & 0xFF) << 8) | (dnsWireReply[pos + 1] & 0xFF);
                int rrClass = ((dnsWireReply[pos + 2] & 0xFF) << 8) | (dnsWireReply[pos + 3] & 0xFF);
                int ttlOff = pos + 4;
                int rdLen = ((dnsWireReply[pos + 8] & 0xFF) << 8) | (dnsWireReply[pos + 9] & 0xFF);
                pos += 10;
                if (pos + rdLen > dnsWireReply.Length) break;

                if (rrType != 41)
                {
                    ttlOffsets.Add(ttlOff);
                }
                if (rrType == 1 && rrClass == 1 && rdLen == 4)
                {
                    uint ipV4 = ((uint)(dnsWireReply[pos] & 0xFF) << 24) |
                                ((uint)(dnsWireReply[pos + 1] & 0xFF) << 16) |
                                ((uint)(dnsWireReply[pos + 2] & 0xFF) << 8) |
                                (uint)(dnsWireReply[pos + 3] & 0xFF);
                    aOffsets.Add(pos);
                    aIps.Add(ipV4);
                    if (firstDeadIp == 0u && IsGgcSiblingKnownDead(ipV4))
                    {
                        firstDeadIp = ipV4;
                    }
                }
                pos += rdLen;
            }

            if (firstDeadIp == 0u) return null;

            uint healthyIp;
            if (!TryPickHealthyGgcSiblingIp(host, firstDeadIp, out healthyIp) || healthyIp == 0u)
                return null;

            byte[] rewritten = new byte[dnsWireReply.Length];
            Buffer.BlockCopy(dnsWireReply, 0, rewritten, 0, dnsWireReply.Length);

            for (int i = 0; i < aIps.Count; i++)
            {
                if (IsGgcSiblingKnownDead(aIps[i]))
                {
                    int off = aOffsets[i];
                    rewritten[off] = (byte)((healthyIp >> 24) & 0xFF);
                    rewritten[off + 1] = (byte)((healthyIp >> 16) & 0xFF);
                    rewritten[off + 2] = (byte)((healthyIp >> 8) & 0xFF);
                    rewritten[off + 3] = (byte)(healthyIp & 0xFF);
                }
            }

            for (int i = 0; i < ttlOffsets.Count; i++)
            {
                int tOff = ttlOffsets[i];
                uint rawTtl = ((uint)(rewritten[tOff] & 0xFF) << 24) |
                              ((uint)(rewritten[tOff + 1] & 0xFF) << 16) |
                              ((uint)(rewritten[tOff + 2] & 0xFF) << 8) |
                              (uint)(rewritten[tOff + 3] & 0xFF);
                if (rawTtl > (uint)GgcWireReplyMaxTtlSeconds)
                {
                    rewritten[tOff] = (byte)((GgcWireReplyMaxTtlSeconds >> 24) & 0xFF);
                    rewritten[tOff + 1] = (byte)((GgcWireReplyMaxTtlSeconds >> 16) & 0xFF);
                    rewritten[tOff + 2] = (byte)((GgcWireReplyMaxTtlSeconds >> 8) & 0xFF);
                    rewritten[tOff + 3] = (byte)(GgcWireReplyMaxTtlSeconds & 0xFF);
                }
            }

            replacedDeadIp = firstDeadIp;
            chosenHealthyIp = healthyIp;
            return rewritten;
        }

        private static void RecordGgcSynTimeoutStrike(uint ipv4HostOrder)
        {
            if (ipv4HostOrder == 0u) return;
            long now = NowUtcTicks();
            if (GgcSynTimeoutStrikesV4.Count >= MaxGgcLivenessEntries)
            {
                PruneGgcTimeoutStrikesMap(now);
            }
            long firstTicks;
            if (GgcSynTimeoutStrikesV4.TryGetValue(ipv4HostOrder, out firstTicks) &&
                firstTicks > 0 && (now - firstTicks) <= GgcSynTimeoutStrikeWindowTicks)
            {
                long ignored;
                GgcSynTimeoutStrikesV4.TryRemove(ipv4HostOrder, out ignored);
                MarkGgcSiblingDead(ipv4HostOrder);
                RecordPopHealthFeedback(ipv4HostOrder, -1, true);
                return;
            }
            GgcSynTimeoutStrikesV4[ipv4HostOrder] = now;
        }

        private static void PruneGgcTimeoutStrikesMap(long nowTicks)
        {
            foreach (var kv in GgcSynTimeoutStrikesV4)
            {
                if (kv.Value <= 0 || (nowTicks - kv.Value) > GgcSynTimeoutStrikeWindowTicks)
                {
                    long removed;
                    GgcSynTimeoutStrikesV4.TryRemove(kv.Key, out removed);
                }
            }
            if (GgcSynTimeoutStrikesV4.Count >= MaxGgcLivenessEntries)
            {
                EvictHalfEntries(GgcSynTimeoutStrikesV4);
            }
        }

        private static void StartGgcSiblingSynProbe(uint ipv4HostOrder, long expectedEpoch, int attempt = 1)
        {
            if (ipv4HostOrder == 0u) return;
            if (attempt < 1 || attempt > GgcSynProbeMaxAttempts) return;
            if (NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive) return;
            if (Interlocked.Read(ref _networkEpoch) != expectedEpoch) return;
            if (IsGgcSiblingKnownAlive(ipv4HostOrder) || IsGgcSiblingKnownDead(ipv4HostOrder))
                return;
            if (!GgcSynProbeGate.Wait(0))
                return;

            Socket s = null;
            Timer timeoutTimer = null;
            ushort trackedPort = 0;
            int finished = 0;
            Stopwatch sw = Stopwatch.StartNew();
            IPAddress ip = new IPAddress(new byte[]
            {
                (byte)((ipv4HostOrder >> 24) & 0xFF),
                (byte)((ipv4HostOrder >> 16) & 0xFF),
                (byte)((ipv4HostOrder >> 8) & 0xFF),
                (byte)(ipv4HostOrder & 0xFF)
            });

            Action<bool, bool, bool> finishProbe = delegate(bool connected, bool failed, bool immediateRst)
            {
                if (Interlocked.Exchange(ref finished, 1) != 0) return;
                try { sw.Stop(); } catch { }
                try { if (timeoutTimer != null) timeoutTimer.Dispose(); } catch { }
                try { if (s != null) s.Close(); } catch { }
                if (trackedPort != 0)
                {
                    try
                    {
                        PolymorphicStealthCodec.ReleaseBypassOwnedPortMs(trackedPort, 800,
                            PolymorphicStealthCodec.Ipv4AddressToUint(ip), 443);
                    }
                    catch { }
                }
                try { GgcSynProbeGate.Release(); } catch { }

                if (Interlocked.Read(ref _networkEpoch) != expectedEpoch) return;
                if (NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive) return;
                if (connected)
                {
                    if (MarkGgcSiblingAliveIfNotDead(ipv4HostOrder))
                    {
                        RecordPopHealthFeedback(ipv4HostOrder, Math.Max(1, (int)sw.ElapsedMilliseconds), false);
                    }
                }
                else if (immediateRst)
                {
                    MarkGgcSiblingDead(ipv4HostOrder, 45);
                    RecordPopHealthFeedback(ipv4HostOrder, -1, true);
                }
                else if (failed)
                {
                    RecordGgcSynTimeoutStrike(ipv4HostOrder);
                    if (attempt < GgcSynProbeMaxAttempts && !IsGgcSiblingKnownDead(ipv4HostOrder))
                    {
                        try
                        {
                            Timer retryTimer = null;
                            retryTimer = new Timer(delegate
                            {
                                try { if (retryTimer != null) retryTimer.Dispose(); } catch { }
                                StartGgcSiblingSynProbe(ipv4HostOrder, expectedEpoch, attempt + 1);
                            }, null, Timeout.Infinite, Timeout.Infinite);
                            try
                            {
                                retryTimer.Change(GgcSynProbeRetryDelayMs, Timeout.Infinite);
                            }
                            catch
                            {
                                try { retryTimer.Dispose(); } catch { }
                            }
                        }
                        catch { }
                    }
                }
            };

            try
            {
                s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                uint rIp = PolymorphicStealthCodec.Ipv4AddressToUint(ip);
                PolymorphicStealthCodec.BindAndTrackBypassPort(s, rIp, 443, out trackedPort);
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, ip);

                timeoutTimer = new Timer(delegate { finishProbe(false, true, false); }, null, GgcSynProbeTimeoutMs, Timeout.Infinite);
                s.BeginConnect(ip, 443, delegate(IAsyncResult ar)
                {
                    bool ok = false;
                    bool isRst = false;
                    try
                    {
                        if (Volatile.Read(ref finished) == 0 && s != null)
                        {
                            s.EndConnect(ar);
                            ok = true;
                        }
                    }
                    catch (SocketException sex)
                    {
                        ok = false;
                        isRst = sex.SocketErrorCode == SocketError.ConnectionRefused ||
                                sex.SocketErrorCode == SocketError.ConnectionReset;
                    }
                    catch
                    {
                        ok = false;
                    }
                    finishProbe(ok, !ok, isRst);
                }, null);
            }
            catch
            {
                finishProbe(false, true, false);
            }
        }

        private static void TriggerGgcSiblingPreWarm(string cleanHost, long expectedEpoch)
        {
            int nodeIdx;
            string clusterPrefix;
            string clusterSuffix;
            if (!TryParseGgcSiblingCluster(cleanHost, out nodeIdx, out clusterPrefix, out clusterSuffix))
                return;

            string prewarmKey = clusterPrefix + clusterSuffix;
            long nowTicks = DateTime.UtcNow.Ticks;
            long prev;
            if (PreWarmedGgcClusters.TryGetValue(prewarmKey, out prev) && prev > nowTicks)
                return;
            if (PreWarmedGgcClusters.Count >= MaxPreWarmedGgcClusters)
                EvictHalfEntries(PreWarmedGgcClusters);
            PreWarmedGgcClusters[prewarmKey] = nowTicks + TimeSpan.FromSeconds(90).Ticks;

            long epoch = expectedEpoch >= 0 ? expectedEpoch : Interlocked.Read(ref _networkEpoch);
            Task.Run(async () =>
            {
                try
                {
                    var missingSiblings = new List<string>(GgcSiblingPreWarmMaxNode);
                    for (int n = 1; n <= GgcSiblingPreWarmMaxNode; n++)
                    {
                        if (Interlocked.Read(ref _networkEpoch) != epoch) return;
                        if (n == nodeIdx) continue;
                        string sibling = clusterPrefix + n + clusterSuffix;
                        byte[] existing;
                        if (!TryGetCachedDnsWire(sibling, 1, out existing))
                        {
                            missingSiblings.Add(sibling);
                        }
                    }

                    if (missingSiblings.Count > 0)
                    {
                        var sw = Stopwatch.StartNew();
                        var budgetCts = new CancellationTokenSource(GgcSiblingPreWarmBudgetMs);
                        var gate = new SemaphoreSlim(GgcSiblingPreWarmMaxConcurrency, GgcSiblingPreWarmMaxConcurrency);
                        var tasks = new Task[missingSiblings.Count];
                        for (int i = 0; i < missingSiblings.Count; i++)
                        {
                            string siblingHost = missingSiblings[i];
                            tasks[i] = Task.Run(async () =>
                            {
                                bool acquired = false;
                                try
                                {
                                    await gate.WaitAsync(budgetCts.Token).ConfigureAwait(false);
                                    acquired = true;
                                    if (budgetCts.IsCancellationRequested || Interlocked.Read(ref _networkEpoch) != epoch)
                                        return;
                                    int remMs = Math.Max(150, GgcSiblingPreWarmBudgetMs - (int)sw.ElapsedMilliseconds);
                                    byte[] q = BuildDnsQueryWire(siblingHost, 1);
                                    await ResolveWireUncachedCoalescedAsync(q, siblingHost, 1, remMs, epoch).ConfigureAwait(false);
                                }
                                catch { }
                                finally
                                {
                                    if (acquired)
                                    {
                                        try { gate.Release(); } catch { }
                                    }
                                }
                            });
                        }
                        Task allTask = Task.WhenAll(tasks);
                        allTask.ContinueWith(_ =>
                        {
                            try { budgetCts.Dispose(); } catch { }
                            try { gate.Dispose(); } catch { }
                        }, TaskScheduler.Default);
                        Task timeoutTask = Task.Delay(GgcSiblingPreWarmBudgetMs, budgetCts.Token);
                        await Task.WhenAny(allTask, timeoutTask).ConfigureAwait(false);
                        try { budgetCts.Cancel(); } catch { }
                    }

                    if (Interlocked.Read(ref _networkEpoch) != epoch) return;
                    var ipsToProbe = new List<uint>(GgcSiblingPreWarmMaxNode);
                    CollectCachedIpv4sForHost(cleanHost, ipsToProbe);
                    for (int n = 1; n <= GgcSiblingPreWarmMaxNode; n++)
                    {
                        string sibling = clusterPrefix + n + clusterSuffix;
                        CollectCachedIpv4sForHost(sibling, ipsToProbe);
                    }

                    for (int i = 0; i < ipsToProbe.Count; i++)
                    {
                        StartGgcSiblingSynProbe(ipsToProbe[i], epoch);
                    }
                }
                catch { }
            });
        }

        public static bool TryGetCachedAddresses(string hostname, out IPAddress[] ips)
        {
            ips = null;
            if (string.IsNullOrWhiteSpace(hostname)) return false;
            MarkDnsActivity();
            string clean = FastNormalizeHost(hostname);
            if (clean.StartsWith("[") && clean.EndsWith("]") && clean.Length > 2)
            {
                clean = clean.Substring(1, clean.Length - 2);
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            CacheEntry cached;
            if (Cache.TryGetValue(clean, out cached) && cached != null)
            {
                if (cached.ExpiresAtTicks > nowTicks)
                {
                    if (cached.IsNegative || cached.Addresses == null || cached.Addresses.Length == 0)
                        return false;

                    // Proactive Stale-While-Revalidate (<25% TTL remaining -> immediate <0.05ms return + 1 async background refresh)
                    if (ShouldTriggerSwr(cached.CreatedAtTicks, cached.ExpiresAtTicks, nowTicks) &&
                        Interlocked.CompareExchange(ref cached.RefreshStarted, 1, 0) == 0)
                    {
                        TriggerBackgroundHostRefresh(clean, Interlocked.Read(ref _networkEpoch));
                    }
                    IPAddress[] curAddrs = cached.Addresses;
                    if (curAddrs.Length > 1 && NeedsAddressRerank(curAddrs, clean))
                    {
                        curAddrs = SortCandidatesByReachabilityCache(new List<IPAddress>(curAddrs), clean);
                        cached.Addresses = curAddrs;
                        AddressCache[clean] = curAddrs;
                    }
                    ips = curAddrs;
                    return true;
                }
                return false;
            }

            return false;
        }

        private static bool NeedsAddressRerank(IPAddress[] addrs, string hostHint = null)
        {
            if (addrs == null || addrs.Length < 2) return false;
            int prev = GetCachedReachabilityRank(addrs[0], hostHint);
            for (int i = 1; i < addrs.Length; i++)
            {
                int cur = GetCachedReachabilityRank(addrs[i], hostHint);
                if (cur < prev) return true;
                prev = cur;
            }
            return false;
        }

        public static IPAddress[] Resolve(string hostname, int timeoutMs = 2500)
        {
            return ResolveInternal(hostname, timeoutMs, true);
        }

        /// <summary>
        /// Resolves a proxied foreign domain via encrypted DoH/DoT + verified public DNS first,
        /// never trusting router UDP:53 (which can return NXDOMAIN or ISP blockpage public IPs).
        /// </summary>
        public static IPAddress[] ResolveForProxy(string hostname, int timeoutMs = 2500)
        {
            return ResolveInternal(hostname, timeoutMs, false);
        }

        private static IPAddress[] ResolveInternal(string hostname, int timeoutMs, bool allowFastOsUdp)
        {
            if (string.IsNullOrWhiteSpace(hostname)) return new IPAddress[0];
            MarkDnsActivity();
            string clean = hostname.Trim().TrimEnd('.');
            if (clean.StartsWith("[") && clean.EndsWith("]") && clean.Length > 2)
            {
                clean = clean.Substring(1, clean.Length - 2);
            }

            if (string.Equals(clean, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                return new IPAddress[] { IPAddress.Loopback };
            }

            IPAddress literal;
            if (IPAddress.TryParse(clean, out literal))
            {
                return new IPAddress[] { literal };
            }

            long reqEpoch = Interlocked.Read(ref _networkEpoch);
            long nowTicks = DateTime.UtcNow.Ticks;
            IPAddress[] staleFallback = null;
            CacheEntry cached;
            if (Cache.TryGetValue(clean, out cached))
            {
                if (cached.ExpiresAtTicks > nowTicks)
                {
                    if (cached.IsNegative)
                    {
                        return new IPAddress[0];
                    }
                    if (cached.Addresses != null && cached.Addresses.Length > 0)
                    {
                        if (ShouldTriggerSwr(cached.CreatedAtTicks, cached.ExpiresAtTicks, nowTicks) &&
                            Interlocked.CompareExchange(ref cached.RefreshStarted, 1, 0) == 0)
                        {
                            TriggerBackgroundHostRefresh(clean, reqEpoch);
                        }
                        return cached.Addresses;
                    }
                }
                else if (!cached.IsNegative && cached.Addresses != null && cached.Addresses.Length > 0)
                {
                    // Keep last known valid IPs as stale-if-error fallback on transient ISP timeouts
                    staleFallback = cached.Addresses;
                }
            }

            var sw = Stopwatch.StartNew();
            DohResolveOutcome resolveOutcome = ResolveHostUncachedAsync(clean, timeoutMs, allowFastOsUdp).GetAwaiter().GetResult();
            sw.Stop();

            bool authoritativeNxDomain = resolveOutcome != null && resolveOutcome.Rcode == 3;
            int resolvedTtl = resolveOutcome != null ? resolveOutcome.TtlSeconds : 120;
            string winnerProvider = resolveOutcome != null ? resolveOutcome.Provider : null;
            IPAddress[] resolved = resolveOutcome != null ? resolveOutcome.Addresses : null;

            if (authoritativeNxDomain)
            {
                StoreNegativeCache(clean, Math.Max(TransientNegativeCacheTtlSeconds, Math.Min(NxDomainNegativeCacheTtlSeconds, resolvedTtl > 0 ? resolvedTtl : NxDomainNegativeCacheTtlSeconds)), reqEpoch, true);
                return new IPAddress[0];
            }

            if (resolved != null && resolved.Length > 0)
            {
                resolved = EnrichSpecialAnycastEdges(clean, resolved);
                StoreInCache(clean, resolved, winnerProvider ?? _lastActiveProvider, (int)sw.ElapsedMilliseconds, resolvedTtl, reqEpoch);
                return resolved;
            }

            IPAddress[] emergency = EnrichSpecialAnycastEdges(clean, new IPAddress[0]);
            if (emergency.Length > 0)
            {
                StoreInCache(clean, emergency, "Verified Anycast Edge", (int)sw.ElapsedMilliseconds, 60, reqEpoch);
                return emergency;
            }

            if (staleFallback != null && staleFallback.Length > 0)
            {
                StoreStaleFallbackInCache(clean, staleFallback, _lastActiveProvider, 15, reqEpoch);
                return staleFallback;
            }
            // Short 2s negative cache on SERVFAIL/timeout prevents retry storms while recovering fast (verified NXDOMAIN stays 15s).
            StoreNegativeCache(clean, TransientNegativeCacheTtlSeconds, reqEpoch, false);
            return new IPAddress[0];
        }

        private static void StoreStaleFallbackInCache(string cleanHost, IPAddress[] addresses, string provider, int ttlSeconds, long expectedEpoch)
        {
            if (expectedEpoch >= 0 && Interlocked.Read(ref _networkEpoch) != expectedEpoch)
                return;
            if (string.IsNullOrEmpty(cleanHost) || addresses == null || addresses.Length == 0)
                return;
            long nowTicks = DateTime.UtcNow.Ticks;
            int boundedTtl = Math.Max(10, Math.Min(15, ttlSeconds));
            Cache[cleanHost] = new CacheEntry
            {
                Addresses = addresses,
                CreatedAtTicks = nowTicks,
                ExpiresAtTicks = nowTicks + TimeSpan.FromSeconds(boundedTtl).Ticks,
                Provider = provider ?? _lastActiveProvider,
                IsNegative = false,
                RefreshStarted = 0
            };
        }

        private static async Task<byte[]> QuerySinglePublicUdpDnsAsync(string srv, ushort txId, byte[] normalizedQuery, int timeoutMs, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return null;
            Socket s = null;
            ushort trackedUdpPort = 0;
            try
            {
                await DnsQueryGate.WaitAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                return null;
            }

            try
            {
                byte[] q = new byte[normalizedQuery.Length];
                Buffer.BlockCopy(normalizedQuery, 0, q, 0, normalizedQuery.Length);
                q[0] = (byte)((txId >> 8) & 0xFF);
                q[1] = (byte)(txId & 0xFF);

                IPAddress srvIp = IPAddress.Parse(srv);
                s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                if (WinDivertEngine.IsAnyInstanceRunning)
                {
                    PolymorphicStealthCodec.BindAndTrackBypassPort(s, PolymorphicStealthCodec.Ipv4AddressToUint(srvIp), 53, out trackedUdpPort);
                }
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, srvIp);
                s.Connect(new IPEndPoint(srvIp, 53));

                using (ct.Register(() => { try { s?.Close(); } catch { } }))
                {
                    var sendTask = Task.Factory.FromAsync(
                        s.BeginSend(q, 0, q.Length, SocketFlags.None, null, null),
                        s.EndSend);
                    await sendTask.ConfigureAwait(false);

                    byte[] rbuf = new byte[1536];
                    var recvTask = Task.Factory.FromAsync(
                        s.BeginReceive(rbuf, 0, rbuf.Length, SocketFlags.None, null, null),
                        s.EndReceive);
                    Task delayTask = Task.Delay(timeoutMs, ct);
                    Task first = await Task.WhenAny(recvTask, delayTask).ConfigureAwait(false);
                    if (first != recvTask) return null;

                    int n = await recvTask.ConfigureAwait(false);
                    if (n >= 12 && rbuf[0] == q[0] && rbuf[1] == q[1] && (rbuf[2] & 0x80) != 0)
                    {
                        int rcode = rbuf[3] & 0x0F;
                        if (rcode == 0 || rcode == 3)
                        {
                            byte[] exact = new byte[n];
                            Buffer.BlockCopy(rbuf, 0, exact, 0, n);
                            exact[0] = 0; exact[1] = 0;
                            return exact;
                        }
                    }
                }
            }
            catch { }
            finally
            {
                DnsQueryGate.Release();
                try { s?.Close(); } catch { }
                if (trackedUdpPort != 0)
                {
                    PolymorphicStealthCodec.ReleaseBypassOwnedPortMs(trackedUdpPort, 800, 0u, 0);
                }
            }
            return null;
        }

        private static ushort NextRandomDnsTxId()
        {
            byte[] b = new byte[2];
            PolymorphicStealthCodec.FillRandomBytes(b, 0, 2);
            return (ushort)((b[0] << 8) | b[1]);
        }

        private static void DisposeCtsWhenDone(CancellationTokenSource cts, Task[] tasks)
        {
            if (cts == null) return;
            if (tasks == null || tasks.Length == 0)
            {
                try { cts.Dispose(); } catch { }
                return;
            }
            Task.WhenAll(tasks).ContinueWith(_ => { try { cts.Dispose(); } catch { } });
        }

        private static async Task<byte[]> QueryPublicUdpDnsWireAsync(byte[] normalizedQuery, int timeoutMs, CancellationToken outerCt, bool preferGoogleEcs = false)
        {
            if (normalizedQuery == null || normalizedQuery.Length < 17 || outerCt.IsCancellationRequested) return null;
            string[] servers = preferGoogleEcs
                ? new string[] { "8.8.8.8", "1.1.1.1" }
                : new string[] { "1.1.1.1", "8.8.8.8" };
            var cts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
            cts.CancelAfter(timeoutMs);
            ushort tx1 = NextRandomDnsTxId();
            ushort tx2 = NextRandomDnsTxId();
            if (tx2 == tx1) tx2 = (ushort)(tx1 ^ 0x5A3C);
            Task<byte[]> tPrimary = QuerySinglePublicUdpDnsAsync(servers[0], tx1, normalizedQuery, timeoutMs, cts.Token);
            Task<byte[]> tSecondary = QuerySinglePublicUdpDnsAsync(servers[1], tx2, normalizedQuery, timeoutMs, cts.Token);
            DisposeCtsWhenDone(cts, new Task[] { tPrimary, tSecondary });
            var tasks = new List<Task>(2) { tPrimary, tSecondary };
            byte[] nonEcsFallback = null;
            byte[] deferredEmptyA = null;
            Task ecsGrace = null;
            ushort queryQtype = ExtractQueryQtypeFromWire(normalizedQuery);

            while (tasks.Count > 0)
            {
                var waitList = new List<Task>(tasks.Count + 1);
                waitList.AddRange(tasks);
                if (ecsGrace != null) waitList.Add(ecsGrace);
                Task done = await Task.WhenAny(waitList).ConfigureAwait(false);
                if (ecsGrace != null && done == ecsGrace)
                {
                    try { cts.Cancel(); } catch { }
                    return nonEcsFallback;
                }
                tasks.Remove(done);
                try
                {
                    byte[] res = await ((Task<byte[]>)done).ConfigureAwait(false);
                    if (res != null && res.Length >= 12)
                    {
                        bool isEmptyA = IsEmptyAReplyWire(res, queryQtype);
                        if (isEmptyA)
                        {
                            if (deferredEmptyA == null) deferredEmptyA = res;
                            if (nonEcsFallback != null)
                            {
                                try { cts.Cancel(); } catch { }
                                return nonEcsFallback;
                            }
                            if (tasks.Count > 0) continue;
                            try { cts.Cancel(); } catch { }
                            return deferredEmptyA;
                        }
                        if (!preferGoogleEcs || done == tPrimary || !tasks.Contains(tPrimary))
                        {
                            try { cts.Cancel(); } catch { }
                            return res;
                        }
                        if (nonEcsFallback == null)
                        {
                            nonEcsFallback = res;
                            ecsGrace = Task.Delay(Math.Min(75, Math.Max(30, timeoutMs / 5)), cts.Token);
                        }
                    }
                    else if (nonEcsFallback != null && done == tPrimary)
                    {
                        try { cts.Cancel(); } catch { }
                        return nonEcsFallback;
                    }
                }
                catch { }
            }
            return nonEcsFallback ?? deferredEmptyA;
        }

        private static ushort ExtractQueryQtypeFromWire(byte[] queryWire)
        {
            if (queryWire == null || queryWire.Length < 17) return 0;
            int pos = SkipDnsName(queryWire, 12);
            if (pos < 0 || pos + 4 > queryWire.Length) return 0;
            return (ushort)(((queryWire[pos] & 0xFF) << 8) | (queryWire[pos + 1] & 0xFF));
        }

        private static async Task<DohResolveOutcome> ResolveHostUncachedAsync(string clean, int timeoutMs, bool allowFastUdp)
        {
            int resolvedTtl = 120;
            string winnerProvider = null;

            IspTopologyProfile activeProfile = IspStrategyCore.ActiveProfile;
            bool ispDnsPoisoned = activeProfile != null && activeProfile.HasDnsPoisoning &&
                !PacketDesyncCodec.IsPureDomesticDomain(clean) && !PacketDesyncCodec.IsLocalOnlyHostname(clean);
            bool isPoisonProne = ispDnsPoisoned ||
                IsKnownPoisonedDomain(clean) ||
                IsDynamicPoisonedOrBlockedDomain(clean) ||
                NeedsDohOverride(clean) ||
                (WinDivertEngine.IspGameThrottlingDetected && ShouldRescueGameDns(clean));
            Task<IPAddress[]> udpTask = null;
            // Skip OS DNS fallback when Wintun is active so universal NRPT (. -> 10.254.254.1) cannot re-enter NetPulse.
            if (allowFastUdp && !isPoisonProne && !WintunHybridEngine.IsAnyInstanceRunning)
            {
                udpTask = Task.Run(async () =>
                {
                    try
                    {
                        IPAddress[] raw = await Dns.GetHostAddressesAsync(clean).ConfigureAwait(false);
                        return FilterPublicUnicastIps(raw);
                    }
                    catch
                    {
                        return new IPAddress[0];
                    }
                });

                Task udpGrace = Task.Delay(35);
                Task firstFast = await Task.WhenAny(udpTask, udpGrace).ConfigureAwait(false);
                if (firstFast == udpTask && !udpTask.IsFaulted)
                {
                    IPAddress[] fast = await udpTask.ConfigureAwait(false);
                    if (fast != null && fast.Length > 0)
                    {
                        return new DohResolveOutcome
                        {
                            Addresses = fast,
                            Rcode = 0,
                            TtlSeconds = resolvedTtl,
                            Provider = "Fast UDP + DoH Guard"
                        };
                    }
                }
            }

            var sw = Stopwatch.StartNew();
            IPAddress[] resolved = null;
            bool authoritativeNxDomain = false;
            DohResolveOutcome deferredPlaintextNx = null;
            DohResolveOutcome deferredPlaintextIps = null;
            int raceBudgetMs = Math.Min(timeoutMs, 1400);

            var raceTimeout = new CancellationTokenSource(raceBudgetMs);
            CancellationToken ct = raceTimeout.Token;
            Task<DohResolveOutcome> dohPoolTask = QueryPersistentDohPoolDetailedAsync(clean, raceBudgetMs, ct);

            bool preferEcsHost = ShouldPreferGoogleEcs(clean);
            int rawTlsDelayMs = ComputeRawTlsFallbackDelayMs(preferEcsHost);
            Task<DohResolveOutcome> wave1Task = Task.Run(async () =>
            {
                if (rawTlsDelayMs > 0)
                {
                    try
                    {
                        Task delay = Task.Delay(rawTlsDelayMs, ct);
                        await Task.WhenAny(delay, dohPoolTask).ConfigureAwait(false);
                    }
                    catch { return null; }
                }
                if (ct.IsCancellationRequested) return null;
                if (dohPoolTask.IsCompleted && !dohPoolTask.IsFaulted && !dohPoolTask.IsCanceled)
                {
                    DohResolveOutcome po = dohPoolTask.Result;
                    if (po != null &&
                        ((po.Rcode == 0 && po.Addresses != null && po.Addresses.Length > 0) ||
                         (po.Rcode == 3 && IsPrimaryUnfilteredDohUrl(po.Provider))))
                    {
                        return null;
                    }
                }
                Endpoint[] waveCandidates = preferEcsHost
                    ? new Endpoint[] { Endpoints[1], Endpoints[6], Endpoints[4], Endpoints[2], Endpoints[0] }
                    : new Endpoint[] { Endpoints[0], Endpoints[1], Endpoints[2], Endpoints[3], Endpoints[4] };
                Endpoint[] primaryTop = SelectRankedEndpoints(waveCandidates, 3);
                return await RaceEncryptedEndpointsAsync(clean,
                    primaryTop,
                    Math.Max(500, raceBudgetMs - rawTlsDelayMs), ct).ConfigureAwait(false);
            });

            Task<DohResolveOutcome> publicUdpFallbackTask = Task.Run(async () =>
            {
                try { await Task.Delay(180, ct).ConfigureAwait(false); }
                catch { return null; }
                if (ct.IsCancellationRequested) return null;
                byte[] wireQ = BuildDnsQueryWire(clean, 1);
                byte[] rawReply = await QueryPublicUdpDnsWireAsync(wireQ, Math.Max(400, raceBudgetMs - 180), ct, preferEcsHost).ConfigureAwait(false);
                if (rawReply == null || rawReply.Length < 12) return null;
                if (PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(rawReply, 0, rawReply.Length, clean))
                {
                    MarkDynamicPoisonedDomain(clean);
                    return null;
                }
                IPAddress[] rawIps;
                int rcode;
                int ttl;
                TryParseDnsResponseWire(rawReply, out rawIps, out rcode, out ttl);
                if (rcode == 3)
                {
                    return new DohResolveOutcome { Addresses = new IPAddress[0], Rcode = 3, TtlSeconds = ttl > 0 ? ttl : 15, Provider = "Public DNS (1.1.1.1:53)" };
                }
                if (rcode == 0)
                {
                    IPAddress[] valid = FilterPublicUnicastIps(rawIps);
                    if (valid.Length > 0)
                    {
                        return new DohResolveOutcome { Addresses = valid, Rcode = 0, TtlSeconds = ttl, Provider = "Public DNS (1.1.1.1:53)" };
                    }
                }
                return null;
            });

            var pending = new List<Task>(4) { dohPoolTask, wave1Task, publicUdpFallbackTask };
            if (udpTask != null) pending.Add(udpTask);
            var raceAllTasks = pending.ToArray();
            DisposeCtsWhenDone(raceTimeout, raceAllTasks);
            Task delayTask = Task.Delay(raceBudgetMs, ct);
            DohResolveOutcome deferredEncryptedNx = null;

            try
            {
                while (pending.Count > 0)
                {
                    var waitList = new List<Task>(pending.Count + 1);
                    waitList.AddRange(pending);
                    waitList.Add(delayTask);
                    Task winner = await Task.WhenAny(waitList).ConfigureAwait(false);
                    if (winner == delayTask) break;
                    pending.Remove(winner);

                    if (winner == publicUdpFallbackTask)
                    {
                        var tPlain = (Task<DohResolveOutcome>)winner;
                        DohResolveOutcome plainOutcome = tPlain.IsFaulted ? null : await tPlain.ConfigureAwait(false);
                        if (plainOutcome == null) continue;
                        bool encryptedStillPending = pending.Contains(dohPoolTask) || pending.Contains(wave1Task);
                        if (plainOutcome.Rcode == 3)
                        {
                            // Plaintext UDP:53 NXDOMAIN MUST NEVER cancel in-flight encrypted DoH!
                            deferredPlaintextNx = plainOutcome;
                            continue;
                        }
                        if (plainOutcome.Addresses != null && plainOutcome.Addresses.Length > 0)
                        {
                            if (ShouldAcceptPlaintextUdpOutcome(0, plainOutcome.Addresses, encryptedStillPending, isPoisonProne))
                            {
                                resolved = plainOutcome.Addresses;
                                resolvedTtl = plainOutcome.TtlSeconds;
                                winnerProvider = plainOutcome.Provider ?? _lastActiveProvider;
                                _lastActiveProvider = winnerProvider;
                                raceTimeout.Cancel();
                                break;
                            }
                            deferredPlaintextIps = plainOutcome;
                        }
                    }
                    else if (winner == dohPoolTask || winner == wave1Task)
                    {
                        var tOutcome = (Task<DohResolveOutcome>)winner;
                        DohResolveOutcome outcome = tOutcome.IsFaulted ? null : await tOutcome.ConfigureAwait(false);
                        if (outcome != null && outcome.Rcode == 3)
                        {
                            bool otherEncryptedPending = pending.Contains(dohPoolTask) || pending.Contains(wave1Task);
                            if (otherEncryptedPending && !IsPrimaryUnfilteredDohUrl(outcome.Provider))
                            {
                                deferredEncryptedNx = outcome;
                                continue;
                            }
                            authoritativeNxDomain = true;
                            resolvedTtl = outcome.TtlSeconds > 0 ? outcome.TtlSeconds : 15;
                            winnerProvider = outcome.Provider;
                            raceTimeout.Cancel();
                            break;
                        }
                        if (outcome != null && outcome.Addresses != null && outcome.Addresses.Length > 0)
                        {
                            resolved = outcome.Addresses;
                            resolvedTtl = outcome.TtlSeconds;
                            winnerProvider = outcome.Provider ?? _lastActiveProvider;
                            _lastActiveProvider = winnerProvider;
                            raceTimeout.Cancel();
                            break;
                        }
                    }
                    else if (winner == udpTask)
                    {
                        if (!udpTask.IsFaulted)
                        {
                            IPAddress[] fastAddrs = await udpTask.ConfigureAwait(false);
                            if (fastAddrs != null && fastAddrs.Length > 0)
                            {
                                resolved = fastAddrs;
                                winnerProvider = "Fast UDP / OS Cache";
                                _lastActiveProvider = winnerProvider;
                                raceTimeout.Cancel();
                                break;
                            }
                        }
                    }
                }
            }
            catch { }
            try { raceTimeout.Cancel(); } catch { }

            if ((resolved == null || resolved.Length == 0) && !authoritativeNxDomain && deferredEncryptedNx != null)
            {
                authoritativeNxDomain = true;
                resolvedTtl = deferredEncryptedNx.TtlSeconds > 0 ? deferredEncryptedNx.TtlSeconds : 15;
                winnerProvider = deferredEncryptedNx.Provider;
            }

            if (authoritativeNxDomain)
            {
                return new DohResolveOutcome
                {
                    Addresses = new IPAddress[0],
                    Rcode = 3,
                    TtlSeconds = resolvedTtl,
                    Provider = winnerProvider
                };
            }

            // Wave 2 backups if primary HTTP + Wave-1 pooled DoH/DoT providers failed (do NOT invalidate IPv6 cache!)
            if (resolved == null || resolved.Length == 0)
            {
                int remainingMs = Math.Max(500, timeoutMs - (int)sw.ElapsedMilliseconds);
                Endpoint[] liveFallbackSet = preferEcsHost
                    ? new Endpoint[] { Endpoints[1], Endpoints[6], Endpoints[4], Endpoints[0], Endpoints[5] }
                    : new Endpoint[] { Endpoints[0], Endpoints[5], Endpoints[4], Endpoints[1], Endpoints[6] };
                Endpoint[] backupTop = SelectHealthyBackupEndpoints(
                    new Endpoint[] { Endpoints[5], Endpoints[6], Endpoints[8], Endpoints[7] },
                    liveFallbackSet,
                    3);
                DohResolveOutcome wave2Outcome = await RaceEncryptedEndpointsAsync(clean,
                    backupTop, remainingMs, CancellationToken.None).ConfigureAwait(false);
                if (wave2Outcome != null)
                {
                    if (wave2Outcome.Rcode == 3)
                    {
                        return new DohResolveOutcome
                        {
                            Addresses = new IPAddress[0],
                            Rcode = 3,
                            TtlSeconds = Math.Max(5, Math.Min(30, wave2Outcome.TtlSeconds)),
                            Provider = wave2Outcome.Provider
                        };
                    }
                    resolved = wave2Outcome.Addresses;
                    if (wave2Outcome.TtlSeconds > 0) resolvedTtl = wave2Outcome.TtlSeconds;
                    if (!string.IsNullOrEmpty(wave2Outcome.Provider)) winnerProvider = wave2Outcome.Provider;
                }
            }

            if ((resolved == null || resolved.Length == 0) && deferredPlaintextIps != null &&
                deferredPlaintextIps.Addresses != null && deferredPlaintextIps.Addresses.Length > 0)
            {
                resolved = deferredPlaintextIps.Addresses;
                resolvedTtl = deferredPlaintextIps.TtlSeconds > 0 ? deferredPlaintextIps.TtlSeconds : resolvedTtl;
                winnerProvider = deferredPlaintextIps.Provider;
            }

            if ((resolved == null || resolved.Length == 0) && deferredPlaintextNx != null)
            {
                return new DohResolveOutcome
                {
                    Addresses = new IPAddress[0],
                    Rcode = 3,
                    TtlSeconds = Math.Max(5, Math.Min(15, deferredPlaintextNx.TtlSeconds)),
                    Provider = deferredPlaintextNx.Provider
                };
            }

            if ((resolved == null || resolved.Length == 0) && udpTask != null && !WintunHybridEngine.IsAnyInstanceRunning)
            {
                try
                {
                    Task sysGrace = Task.Delay(150);
                    if (await Task.WhenAny(udpTask, sysGrace).ConfigureAwait(false) == udpTask && !udpTask.IsFaulted)
                    {
                        IPAddress[] sysIps = await udpTask.ConfigureAwait(false);
                        if (sysIps != null && sysIps.Length > 0)
                        {
                            return new DohResolveOutcome
                            {
                                Addresses = sysIps,
                                Rcode = 0,
                                TtlSeconds = 90,
                                Provider = "System DNS Fallback"
                            };
                        }
                    }
                }
                catch { }
            }

            return new DohResolveOutcome
            {
                Addresses = resolved,
                Rcode = 0,
                TtlSeconds = resolvedTtl,
                Provider = winnerProvider ?? _lastActiveProvider
            };
        }

        public static bool IsGoogleOrYouTubeDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            return h == "youtube.com" || h.EndsWith(".youtube.com", StringComparison.Ordinal) ||
                   h == "youtube-nocookie.com" || h.EndsWith(".youtube-nocookie.com", StringComparison.Ordinal) ||
                   h == "googlevideo.com" || h.EndsWith(".googlevideo.com", StringComparison.Ordinal) ||
                   h == "ytimg.com" || h.EndsWith(".ytimg.com", StringComparison.Ordinal) ||
                   h == "ggpht.com" || h.EndsWith(".ggpht.com", StringComparison.Ordinal) ||
                   h == "youtu.be" || h.EndsWith(".youtu.be", StringComparison.Ordinal) ||
                   h == "googleapis.com" || h.EndsWith(".googleapis.com", StringComparison.Ordinal) ||
                   h == "googleusercontent.com" || h.EndsWith(".googleusercontent.com", StringComparison.Ordinal) ||
                   h == "gstatic.com" || h.EndsWith(".gstatic.com", StringComparison.Ordinal) ||
                   h == "google.com" || h.EndsWith(".google.com", StringComparison.Ordinal);
        }

        public static bool IsDiscordVoiceOrGatewayDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            return h == "discord.media" || h.EndsWith(".discord.media", StringComparison.Ordinal) ||
                   h == "discord.gg" || h.EndsWith(".discord.gg", StringComparison.Ordinal);
        }

        public static bool ShouldPreferGoogleEcs(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            if (PacketDesyncCodec.IsPureDomesticDomain(host) || PacketDesyncCodec.IsAntiCheatDomain(host))
                return false;
            if (IsGoogleOrYouTubeDomain(host) ||
                IsDiscordVoiceOrGatewayDomain(host) ||
                ShouldRescueGameDns(host) ||
                PacketDesyncCodec.IsPassthroughGameDomain(host))
                return true;

            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            return h == "twitch.tv" || h.EndsWith(".twitch.tv", StringComparison.Ordinal) ||
                   h == "ttvnw.net" || h.EndsWith(".ttvnw.net", StringComparison.Ordinal) ||
                   h == "jtvnw.net" || h.EndsWith(".jtvnw.net", StringComparison.Ordinal) ||
                   h == "steampowered.com" || h.EndsWith(".steampowered.com", StringComparison.Ordinal) ||
                   h == "steamstatic.com" || h.EndsWith(".steamstatic.com", StringComparison.Ordinal) ||
                   h == "steamserver.net" || h.EndsWith(".steamserver.net", StringComparison.Ordinal) ||
                   h == "riotgames.com" || h.EndsWith(".riotgames.com", StringComparison.Ordinal) ||
                   h == "pvp.net" || h.EndsWith(".pvp.net", StringComparison.Ordinal) ||
                   h == "epicgames.com" || h.EndsWith(".epicgames.com", StringComparison.Ordinal) ||
                   h == "unrealengine.com" || h.EndsWith(".unrealengine.com", StringComparison.Ordinal) ||
                   h == "faceit.com" || h.EndsWith(".faceit.com", StringComparison.Ordinal) ||
                   h == "battle.net" || h.EndsWith(".battle.net", StringComparison.Ordinal) ||
                   h == "blizzard.com" || h.EndsWith(".blizzard.com", StringComparison.Ordinal) ||
                   h == "ea.com" || h.EndsWith(".ea.com", StringComparison.Ordinal) ||
                   h == "amazonaws.com" || h.EndsWith(".amazonaws.com", StringComparison.Ordinal) ||
                   h == "cloudfront.net" || h.EndsWith(".cloudfront.net", StringComparison.Ordinal) ||
                   h == "akamaihd.net" || h.EndsWith(".akamaihd.net", StringComparison.Ordinal) ||
                   h == "fastly.net" || h.EndsWith(".fastly.net", StringComparison.Ordinal);
        }

        /// <summary>
        /// True for GeoDNS-critical steering hosts: Google/YouTube frontends, APIs &amp; rr*---sn-* GGCs
        /// (so Google ECS 8.8.8.8 can race independent no-ECS fallback resolvers and avoid dead/foreign nodes)
        /// plus discord.media voice servers.
        /// </summary>
        internal static bool IsTrueEcsDivergentHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            if (PacketDesyncCodec.IsPureDomesticDomain(host) || PacketDesyncCodec.IsAntiCheatDomain(host))
                return false;

            string h = FastNormalizeHost(host);
            if (IsGoogleOrYouTubeDomain(h))
                return true;

            return h == "discord.media" || h.EndsWith(".discord.media", StringComparison.Ordinal);
        }

        private static readonly string[] DohOverrideDomains = new string[]
        {
            "youtube.com",
            "youtube-nocookie.com",
            "youtu.be",
            "yt.be",
            "withyoutube.com",
            "youtubekids.com",
            "googlevideo.com",
            "gvt1.com",
            "gvt2.com",
            "gvt3.com",
            "ytimg.com",
            "ggpht.com",
            "googleapis.com",
            "youtubei.googleapis.com",
            "jnn-pa.googleapis.com",
            "googleusercontent.com",
            "yt3.googleusercontent.com",
            "lh3.googleusercontent.com",
            "suggestqueries.google.com",
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "googletagmanager.com",
            "discord.com",
            "discordapp.com",
            "discordapp.net",
            "discord.gg",
            "discord.media",
            "discord.co",
            "dis.gd",
            "discordcdn.com",
            "discordstatus.com",
            "instagram.com",
            "cdninstagram.com",
            "facebook.com",
            "fbcdn.net",
            "fb.com",
            "threads.net",
            "x.com",
            "twitter.com",
            "twimg.com",
            "t.co",
            "telegram.org",
            "t.me",
            "telegra.ph",
            "tdesktop.com",
            "telesco.pe",
            "rutracker.org",
            "ntc.party",
            "chatgpt.com",
            "openai.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "claude.ai",
            "anthropic.com",
            "gemini.google.com",
            "aistudio.google.com",
            "perplexity.ai",
            "grok.com",
            "x.ai",
            "deepseek.com",
            "huggingface.co",
            "midjourney.com",
            "civitai.com",
            "whatsapp.com",
            "whatsapp.net",
            "meta.com",
            "signal.org",
            "viber.com",
            "soundcloud.com",
            "sndcdn.com",
            "soundcloud.cloud",
            "sc-static.net",
            "soundcloud.app.goo.gl",
            "spotify.com",
            "scdn.co",
            "deezer.com",
            "bandcamp.com",
            "patreon.com",
            "medium.com",
            "substack.com",
            "linkedin.com",
            "licdn.com",
            "canva.com",
            "notion.so",
            "figma.com",
            "miro.com",
            "trello.com",
            "linear.app",
            "slack.com",
            "vimeo.com",
            "dailymotion.com",
            "quora.com",
            "bbc.com",
            "bbc.co.uk",
            "meduza.io",
            "dw.com",
            "archive.org",
            "flibusta.is",
            "rutor.info",
            "nnmclub.to",
            "rezka.ag",
            "hdrezka.ag",
            "hdrezka.co",
            "proton.me",
            "protonmail.com",
            "mullvad.net",
            "torproject.org",
            "chess.com",
            "nexusmods.com",
            "modrinth.com",
            "curseforge.com",
            "crunchyroll.com",
            "pornhub.com",
            "xvideos.com",
            "onlyfans.com",
            "google.com",
            "gstatic.com",
            "fonts.gstatic.com",
            "hcaptcha.com",
            "recaptcha.net",
            "challenges.cloudflare.com",
            "tenor.com",
            "giphy.com",
            "github.com",
            "githubusercontent.com",
            "reddit.com",
            "redd.it",
            "twitch.tv",
            "ttvnw.net",
            "jtvnw.net",
            "spotifycdn.com"
        };

        private sealed class EndpointHealthState
        {
            public int ConsecutiveFailures;
            public long CooldownUntilTicks;
            public int EmaRttMs;
            public long LastTouchedUtcTicks;
        }

        private static readonly ConcurrentDictionary<string, EndpointHealthState> EndpointHealth =
            new ConcurrentDictionary<string, EndpointHealthState>(StringComparer.OrdinalIgnoreCase);

        internal static bool IsEndpointHealthy(string key)
        {
            if (string.IsNullOrEmpty(key)) return true;
            EndpointHealthState st;
            if (!EndpointHealth.TryGetValue(key, out st)) return true;
            long until = Interlocked.Read(ref st.CooldownUntilTicks);
            if (until == 0) return true;
            if (DateTime.UtcNow.Ticks >= until)
            {
                Interlocked.Exchange(ref st.CooldownUntilTicks, 0);
                Interlocked.Exchange(ref st.ConsecutiveFailures, 0);
                return true;
            }
            return false;
        }

        internal static void RecordEndpointSuccess(string key, int rttMs)
        {
            if (string.IsNullOrEmpty(key)) return;
            EndpointHealthState st = EndpointHealth.GetOrAdd(key, _ => new EndpointHealthState());
            Interlocked.Exchange(ref st.ConsecutiveFailures, 0);
            Interlocked.Exchange(ref st.CooldownUntilTicks, 0);
            Volatile.Write(ref st.LastTouchedUtcTicks, DateTime.UtcNow.Ticks);
            int cur = Volatile.Read(ref st.EmaRttMs);
            int next = (cur <= 0) ? Math.Max(1, rttMs) : ((cur * 3 + Math.Max(1, rttMs)) / 4);
            Volatile.Write(ref st.EmaRttMs, next);
        }

        internal static void RecordEndpointFailure(string key)
        {
            if (string.IsNullOrEmpty(key)) return;
            EndpointHealthState st = EndpointHealth.GetOrAdd(key, _ => new EndpointHealthState());
            long nowTicks = DateTime.UtcNow.Ticks;
            Volatile.Write(ref st.LastTouchedUtcTicks, nowTicks);
            int fails = Interlocked.Increment(ref st.ConsecutiveFailures);
            if (fails >= 3)
            {
                long until = nowTicks + TimeSpan.FromSeconds(45).Ticks;
                Interlocked.Exchange(ref st.CooldownUntilTicks, until);
            }
        }

        internal static int GetEndpointEmaRttMs(string key, int defaultMs = 40)
        {
            if (string.IsNullOrEmpty(key)) return defaultMs;
            EndpointHealthState st;
            if (!EndpointHealth.TryGetValue(key, out st)) return defaultMs;
            int rtt = Volatile.Read(ref st.EmaRttMs);
            return rtt > 0 ? rtt : defaultMs;
        }

        internal static string[] SelectRankedUrls(string[] urls, int maxCount)
        {
            if (urls == null || urls.Length == 0 || maxCount <= 0) return new string[0];
            int take = Math.Min(maxCount, urls.Length);
            var list = new List<string>(urls);
            list.Sort((a, b) =>
            {
                bool ha = IsEndpointHealthy(a);
                bool hb = IsEndpointHealthy(b);
                if (ha != hb) return ha ? -1 : 1;
                return GetEndpointEmaRttMs(a).CompareTo(GetEndpointEmaRttMs(b));
            });
            var res = new string[take];
            for (int i = 0; i < take; i++) res[i] = list[i];
            return res;
        }

        internal static Endpoint[] SelectRankedEndpoints(Endpoint[] endpoints, int maxCount)
        {
            if (endpoints == null || endpoints.Length == 0 || maxCount <= 0) return new Endpoint[0];
            var list = new List<Endpoint>(endpoints.Length);
            for (int i = 0; i < endpoints.Length; i++)
            {
                if (endpoints[i] != null) list.Add(endpoints[i]);
            }
            if (list.Count == 0) return new Endpoint[0];
            int take = Math.Min(maxCount, list.Count);
            list.Sort((a, b) =>
            {
                string ka = "ep:" + a.Ip;
                string kb = "ep:" + b.Ip;
                bool ha = IsEndpointHealthy(ka);
                bool hb = IsEndpointHealthy(kb);
                if (ha != hb) return ha ? -1 : 1;
                return GetEndpointEmaRttMs(ka).CompareTo(GetEndpointEmaRttMs(kb));
            });
            var res = new Endpoint[take];
            for (int i = 0; i < take; i++) res[i] = list[i];
            return res;
        }

        internal static bool HasRecentEndpointFailure(string key)
        {
            if (string.IsNullOrEmpty(key)) return false;
            EndpointHealthState st;
            if (!EndpointHealth.TryGetValue(key, out st)) return false;
            if (Volatile.Read(ref st.ConsecutiveFailures) > 0) return true;
            long until = Interlocked.Read(ref st.CooldownUntilTicks);
            return until > 0 && DateTime.UtcNow.Ticks < until;
        }

        internal static bool ShouldDrainDohHttpKeepAlive(int availableGateSlots, bool hasRecentFailure)
        {
            return availableGateSlots >= DohKeepAliveDrainMinFreeSlots && !hasRecentFailure;
        }

        internal static Endpoint[] SelectHealthyBackupEndpoints(
            Endpoint[] freshBackups,
            Endpoint[] liveFallbackSet,
            int maxCount,
            Endpoint[] wave1Tried = null)
        {
            if (maxCount <= 0) return new Endpoint[0];

            // 1. Filter healthy fresh backups first so known-dead/cooled-down endpoints (e.g. 94.140.14.140 / 9.9.9.9) are excluded!
            var healthyFresh = new List<Endpoint>(freshBackups != null ? freshBackups.Length : 0);
            if (freshBackups != null)
            {
                for (int i = 0; i < freshBackups.Length; i++)
                {
                    Endpoint ep = freshBackups[i];
                    if (ep != null && IsEndpointHealthy("ep:" + ep.Ip))
                        healthyFresh.Add(ep);
                }
            }
            Endpoint[] rankedFresh = healthyFresh.Count > 0
                ? SelectRankedEndpoints(healthyFresh.ToArray(), healthyFresh.Count)
                : new Endpoint[0];

            // 2. Filter healthy live fallback endpoints (preferring untried live waveSet siblings first)
            var healthyUntriedFallback = new List<Endpoint>(liveFallbackSet != null ? liveFallbackSet.Length : 0);
            var healthyOtherFallback = new List<Endpoint>(liveFallbackSet != null ? liveFallbackSet.Length : 0);
            if (liveFallbackSet != null)
            {
                for (int i = 0; i < liveFallbackSet.Length; i++)
                {
                    Endpoint ep = liveFallbackSet[i];
                    if (ep == null || !IsEndpointHealthy("ep:" + ep.Ip)) continue;
                    bool inWave1 = false;
                    if (wave1Tried != null)
                    {
                        for (int j = 0; j < wave1Tried.Length; j++)
                        {
                            if (wave1Tried[j] != null && string.Equals(wave1Tried[j].Ip, ep.Ip, StringComparison.Ordinal))
                            {
                                inWave1 = true;
                                break;
                            }
                        }
                    }
                    if (!inWave1) healthyUntriedFallback.Add(ep);
                    else healthyOtherFallback.Add(ep);
                }
            }
            Endpoint[] rankedUntriedFallback = healthyUntriedFallback.Count > 0
                ? SelectRankedEndpoints(healthyUntriedFallback.ToArray(), healthyUntriedFallback.Count)
                : new Endpoint[0];
            Endpoint[] rankedOtherFallback = healthyOtherFallback.Count > 0
                ? SelectRankedEndpoints(healthyOtherFallback.ToArray(), healthyOtherFallback.Count)
                : new Endpoint[0];

            var healthyFallbacks = new List<Endpoint>(rankedUntriedFallback.Length + rankedOtherFallback.Length);
            for (int i = 0; i < rankedUntriedFallback.Length; i++) healthyFallbacks.Add(rankedUntriedFallback[i]);
            for (int i = 0; i < rankedOtherFallback.Length; i++) healthyFallbacks.Add(rankedOtherFallback[i]);

            // 3. Reserve at least 1 slot for a proven healthy live fallback endpoint whenever available so failed wave1
            //    never burns remMs solely on dead/filtered providers (even on cold start before cooldown triggers!).
            var picked = new List<Endpoint>(maxCount);
            var seenIps = new HashSet<string>(StringComparer.Ordinal);
            int freshCap = (healthyFallbacks.Count > 0 && maxCount > 1) ? (maxCount - 1) : maxCount;
            for (int i = 0; i < rankedFresh.Length && picked.Count < freshCap; i++)
            {
                if (seenIps.Add(rankedFresh[i].Ip))
                    picked.Add(rankedFresh[i]);
            }
            for (int i = 0; i < healthyFallbacks.Count && picked.Count < maxCount; i++)
            {
                if (seenIps.Add(healthyFallbacks[i].Ip))
                    picked.Add(healthyFallbacks[i]);
            }
            for (int i = 0; i < rankedFresh.Length && picked.Count < maxCount; i++)
            {
                if (seenIps.Add(rankedFresh[i].Ip))
                    picked.Add(rankedFresh[i]);
            }

            if (picked.Count == 0)
            {
                if (liveFallbackSet != null && liveFallbackSet.Length > 0)
                    return SelectRankedEndpoints(liveFallbackSet, maxCount);
                if (freshBackups != null && freshBackups.Length > 0)
                    return SelectRankedEndpoints(freshBackups, maxCount);
            }
            return picked.ToArray();
        }

        internal static void ResetEndpointHealth()
        {
            EndpointHealth.Clear();
        }

        private static readonly string[] GameDnsRescueDomains = new string[]
        {
            "bhvrdbd.com",
            "bhvrinteractive.com",
            "deadbydaylight.com",
            "epicgames.com",
            "epicgames.dev",
            "epic.gm",
            "fortnite.com",
            "roblox.com",
            "rbxcdn.com",
            "amazonaws.com",
            "playfabapi.com",
            "playfab.com",
            "steampowered.com",
            "steamserver.net",
            "steamcontent.com",
            "steamstatic.com",
            "steamgames.com",
            "valvesoftware.com",
            "riotgames.com",
            "valorant.com",
            "battle.net",
            "blizzard.com",
            "ea.com",
            "ubisoft.com",
            "ubi.com",
            "multiplay.com",
            "hathora.dev",
            "edgegap.com",
            "photonengine.com",
            "photoncloud.com"
        };

        /// <summary>
        /// Returns true for game/matchmaking domains whose DNS may be poisoned or routed suboptimally on throttling ISPs.
        /// Domestic .ru and kernel Anti-Cheat domains ALWAYS return false.
        /// </summary>
        public static bool ShouldRescueGameDns(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (PacketDesyncCodec.IsPureDomesticDomain(h) || PacketDesyncCodec.IsAntiCheatDomain(h))
                return false;

            for (int i = 0; i < GameDnsRescueDomains.Length; i++)
            {
                string d = GameDnsRescueDomains[i];
                if (h.Equals(d, StringComparison.Ordinal) ||
                    h.EndsWith("." + d, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Returns true only for ISP-blocked/poisoned/throttled domains that require encrypted DoH resolution
        /// + HTTPS/SVCB stripping. Domestic .ru and unblocked game/CDN domains (Fortnite, DBD, Roblox, Steam, AWS, CloudFront)
        /// stay on fast ~2ms local router DNS with optimal regional CDN steering.
        /// </summary>
        public static bool NeedsDohOverride(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (PacketDesyncCodec.IsDomesticDomain(h) || PacketDesyncCodec.IsPassthroughGameDomain(h))
                return false;
            if (IsDynamicPoisonedOrBlockedDomain(h))
                return true;

            for (int i = 0; i < DohOverrideDomains.Length; i++)
            {
                string d = DohOverrideDomains[i];
                if (h.Equals(d, StringComparison.Ordinal) ||
                    h.EndsWith("." + d, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool IsDiscordCacheHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return host.Equals("discord.com", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discord.com", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("discordapp.com", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discordapp.com", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("discordapp.net", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discordapp.net", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("discord.gg", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discord.gg", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("discord.media", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discord.media", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("discord.co", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discord.co", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("dis.gd", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".dis.gd", StringComparison.OrdinalIgnoreCase) ||
                   host.Equals("discordcdn.com", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discordcdn.com", StringComparison.OrdinalIgnoreCase);
        }

        private static int ClampTtlSeconds(string cleanHost, int rawTtlSeconds)
        {
            int ttl = rawTtlSeconds > 0 ? rawTtlSeconds : 120;
            if (IsDiscordCacheHost(cleanHost))
            {
                return Math.Max(30, Math.Min(120, ttl));
            }
            if (!string.IsNullOrEmpty(cleanHost) &&
                cleanHost.EndsWith("googlevideo.com", StringComparison.OrdinalIgnoreCase))
            {
                int maxGgcTtl = IsClusterPinnedGgcHost(cleanHost) ? GgcWireReplyMaxTtlSeconds : 180;
                return Math.Max(30, Math.Min(maxGgcTtl, ttl));
            }
            return Math.Max(60, Math.Min(300, ttl));
        }

        internal static void PruneAllCachesPeriodic()
        {
            if (DohTlsPool.IsEmpty && Cache.IsEmpty && AddressCache.IsEmpty &&
                DiscordAddressCache.IsEmpty && DiscordAddressExpiresAt.IsEmpty &&
                TcpReachableRttV4.IsEmpty && MetaEnrichedCache.IsEmpty &&
                MetaEnrichInFlight.IsEmpty && EndpointHealth.IsEmpty &&
                StrictTspuIpv4s.IsEmpty && StrictTspuIpv6s.IsEmpty &&
                BypassTargetIpv4s.IsEmpty && BypassTargetIpv6s.IsEmpty &&
                DynamicPoisonedDomains.IsEmpty && PreWarmedGgcClusters.IsEmpty &&
                GgcDeadSiblingsV4.IsEmpty && GgcAliveSiblingsV4.IsEmpty &&
                CachedDomesticOrAntiCheatIpv4s.IsEmpty && CachedDomesticOrAntiCheatIpv6s.IsEmpty &&
                CachedAntiCheatIpv4s.IsEmpty && CachedAntiCheatIpv6s.IsEmpty &&
                CachedPassthroughGameIpv4s.IsEmpty && CachedPassthroughGameIpv6s.IsEmpty &&
                WireCache.IsEmpty && InFlightWireQueries.IsEmpty)
            {
                return;
            }
            try { PruneDohTlsPool(); } catch { }
            try { PruneAddressCaches(NowUtcTicks(), forceDiscordTtlPrune: true); } catch { }
            if (!GgcDeadSiblingsV4.IsEmpty || !GgcAliveSiblingsV4.IsEmpty || !GgcSynTimeoutStrikesV4.IsEmpty)
            {
                try
                {
                    long livenessNow = NowUtcTicks();
                    PruneGgcLivenessMap(GgcDeadSiblingsV4, livenessNow);
                    PruneGgcLivenessMap(GgcAliveSiblingsV4, livenessNow);
                    PruneGgcTimeoutStrikesMap(livenessNow);
                }
                catch { }
            }
            if (!WireCache.IsEmpty)
            {
                try { PruneWireCache(NowUtcTicks()); } catch { }
            }
        }

        private static void PruneAddressCaches(long nowTicks, bool forceDiscordTtlPrune = false)
        {
            if (Interlocked.CompareExchange(ref _addressCachePruning, 1, 0) != 0)
                return;
            try
            {
                long wallNowTicks = DateTime.UtcNow.Ticks;
                foreach (var kv in Cache)
                {
                    if (kv.Value == null || kv.Value.ExpiresAtTicks <= wallNowTicks)
                    {
                        CacheEntry removed;
                        if (Cache.TryRemove(kv.Key, out removed))
                        {
                            IPAddress[] removedAddr;
                            long ignoredExp;
                            AddressCache.TryRemove(kv.Key, out removedAddr);
                            DiscordAddressCache.TryRemove(kv.Key, out removedAddr);
                            DiscordAddressExpiresAt.TryRemove(kv.Key, out ignoredExp);
                        }
                    }
                }

                // Periodically prune DiscordAddressCache by TTL regardless of Cache.Count
                if (forceDiscordTtlPrune || DiscordAddressCache.Count > MaxDiscordAddressEntries)
                {
                    foreach (var kv in DiscordAddressExpiresAt)
                    {
                        if (kv.Value <= wallNowTicks || !Cache.ContainsKey(kv.Key))
                        {
                            IPAddress[] removedAddr;
                            long ignoredExp;
                            DiscordAddressExpiresAt.TryRemove(kv.Key, out ignoredExp);
                            DiscordAddressCache.TryRemove(kv.Key, out removedAddr);
                        }
                    }
                    if (DiscordAddressCache.Count > MaxDiscordAddressEntries)
                    {
                        int dExcess = DiscordAddressCache.Count - (MaxDiscordAddressEntries / 2);
                        foreach (var k in DiscordAddressCache.Keys)
                        {
                            if (dExcess-- <= 0) break;
                            IPAddress[] removedAddr;
                            long ignoredExp;
                            DiscordAddressCache.TryRemove(k, out removedAddr);
                            DiscordAddressExpiresAt.TryRemove(k, out ignoredExp);
                        }
                    }
                }

                // Prune expired & excess TcpReachableRttV4 / TcpSubnetRttV4 / PopPenaltyCounts
                foreach (var kv in TcpReachableRttV4)
                {
                    if (kv.Value == null || kv.Value.ExpiresAtUtcTicks <= nowTicks)
                    {
                        RttCacheEntry ignoredRtt;
                        TcpReachableRttV4.TryRemove(kv.Key, out ignoredRtt);
                        int ignoredPen;
                        PopPenaltyCounts.TryRemove(kv.Key, out ignoredPen);
                    }
                }
                if (TcpReachableRttV4.Count > MaxTcpReachableEntries)
                {
                    EvictHalfEntries(TcpReachableRttV4);
                }
                foreach (var kv in TcpSubnetRttV4)
                {
                    if (kv.Value == null || kv.Value.ExpiresAtUtcTicks <= nowTicks)
                    {
                        RttCacheEntry ignoredSub;
                        TcpSubnetRttV4.TryRemove(kv.Key, out ignoredSub);
                    }
                }
                if (TcpSubnetRttV4.Count > MaxTcpReachableEntries)
                {
                    EvictHalfEntries(TcpSubnetRttV4);
                }
                if (PopPenaltyCounts.Count > MaxTcpReachableEntries)
                {
                    EvictHalfEntries(PopPenaltyCounts);
                }

                // Prune MetaEnrichedCache (TTL 30m + cap 1024) & stale MetaEnrichInFlight
                foreach (var kv in MetaEnrichedCache)
                {
                    if (kv.Value == null || kv.Value.ExpiresAtTicks <= wallNowTicks)
                    {
                        CacheEntry ignoredMeta;
                        MetaEnrichedCache.TryRemove(kv.Key, out ignoredMeta);
                    }
                }
                if (MetaEnrichedCache.Count > MaxMetaEnrichedEntries)
                {
                    EvictHalfEntries(MetaEnrichedCache);
                }
                foreach (var kv in MetaEnrichInFlight)
                {
                    if (kv.Value <= wallNowTicks)
                    {
                        long ignoredFly;
                        MetaEnrichInFlight.TryRemove(kv.Key, out ignoredFly);
                    }
                }

                // Prune expired EndpointHealth (30m stale), StrictTspu & BypassTarget IP maps
                if (!EndpointHealth.IsEmpty)
                {
                    long epCutoff = wallNowTicks - MetaEnrichedTtlTicks;
                    foreach (var kv in EndpointHealth)
                    {
                        long touched = Volatile.Read(ref kv.Value.LastTouchedUtcTicks);
                        long cd = Interlocked.Read(ref kv.Value.CooldownUntilTicks);
                        if (touched > 0 && touched < epCutoff && cd <= wallNowTicks)
                        {
                            EndpointHealthState ignoredEp;
                            EndpointHealth.TryRemove(kv.Key, out ignoredEp);
                        }
                    }
                    if (EndpointHealth.Count > 256) EvictHalfEntries(EndpointHealth);
                }

                PruneExpiredTicksMap(StrictTspuIpv4s, wallNowTicks, MaxBypassTargetIps);
                PruneExpiredTicksMap(StrictTspuIpv6s, wallNowTicks, MaxBypassTargetIps);
                PruneExpiredTicksMap(BypassTargetIpv4s, wallNowTicks, MaxBypassTargetIps);
                PruneExpiredTicksMap(BypassTargetIpv6s, wallNowTicks, MaxBypassTargetIps);
                PruneExpiredTicksMap(DynamicPoisonedDomains, nowTicks, MaxDynamicPoisonedDomains);
                PruneExpiredTicksMap(PreWarmedGgcClusters, nowTicks, MaxPreWarmedGgcClusters);

                PruneExpiredTicksMap(CachedDomesticOrAntiCheatIpv4s, wallNowTicks, MaxBypassTargetIps);
                PruneExpiredTicksMap(CachedDomesticOrAntiCheatIpv6s, wallNowTicks, MaxBypassTargetIps);
                PruneExpiredTicksMap(CachedAntiCheatIpv4s, wallNowTicks, MaxBypassTargetIps);
                PruneExpiredTicksMap(CachedAntiCheatIpv6s, wallNowTicks, MaxBypassTargetIps);
                PruneExpiredTicksMap(CachedPassthroughGameIpv4s, wallNowTicks, MaxBypassTargetIps);
                PruneExpiredTicksMap(CachedPassthroughGameIpv6s, wallNowTicks, MaxBypassTargetIps);
                if (InFlightBackgroundWireRefreshes.Count > 512) EvictHalfEntries(InFlightBackgroundWireRefreshes);
                if (TcpProbeInFlight.Count > 512) EvictHalfEntries(TcpProbeInFlight);

                if (Cache.Count > MaxAddressCacheEntries)
                {
                    var snapshot = new List<KeyValuePair<string, long>>(Cache.Count);
                    foreach (var kv in Cache)
                    {
                        snapshot.Add(new KeyValuePair<string, long>(kv.Key, kv.Value.ExpiresAtTicks));
                    }
                    snapshot.Sort((a, b) => a.Value.CompareTo(b.Value));
                    int toRemove = Math.Min(snapshot.Count, Math.Max(0, Cache.Count - PrunedAddressCacheTarget));
                    for (int i = 0; i < toRemove; i++)
                    {
                        CacheEntry removed;
                        if (Cache.TryRemove(snapshot[i].Key, out removed))
                        {
                            IPAddress[] removedAddr;
                            long ignoredExp;
                            AddressCache.TryRemove(snapshot[i].Key, out removedAddr);
                            DiscordAddressCache.TryRemove(snapshot[i].Key, out removedAddr);
                            DiscordAddressExpiresAt.TryRemove(snapshot[i].Key, out ignoredExp);
                        }
                    }
                }

                if (AddressCache.Count > MaxAddressCacheEntries)
                {
                    int excess = AddressCache.Count - PrunedAddressCacheTarget;
                    foreach (var k in AddressCache.Keys)
                    {
                        if (excess <= 0) break;
                        if (!Cache.ContainsKey(k))
                        {
                            IPAddress[] removedAddr;
                            if (AddressCache.TryRemove(k, out removedAddr))
                            {
                                long ignoredExp;
                                DiscordAddressCache.TryRemove(k, out removedAddr);
                                DiscordAddressExpiresAt.TryRemove(k, out ignoredExp);
                                excess--;
                            }
                        }
                    }
                }
            }
            finally
            {
                Interlocked.Exchange(ref _addressCachePruning, 0);
            }
        }

        private static void PruneExpiredTicksMap<TKey>(ConcurrentDictionary<TKey, long> map, long wallNowTicks, int maxEntries)
        {
            if (map == null || map.IsEmpty) return;
            foreach (var kv in map)
            {
                if (kv.Value <= wallNowTicks)
                {
                    long ignored;
                    map.TryRemove(kv.Key, out ignored);
                }
            }
            if (map.Count > maxEntries) EvictHalfEntries(map);
        }

        private static void StoreNegativeCache(string cleanHost, int ttlSeconds, long expectedEpoch = -1, bool isVerifiedNxDomain = true)
        {
            if (expectedEpoch >= 0 && Interlocked.Read(ref _networkEpoch) != expectedEpoch)
                return;
            long nowTicks = DateTime.UtcNow.Ticks;
            if (Cache.Count > MaxAddressCacheEntries) PruneAddressCaches(nowTicks);
            int clamped = isVerifiedNxDomain
                ? Math.Max(TransientNegativeCacheTtlSeconds, Math.Min(NxDomainNegativeCacheTtlSeconds, ttlSeconds > 0 ? ttlSeconds : NxDomainNegativeCacheTtlSeconds))
                : TransientNegativeCacheTtlSeconds;
            Cache[cleanHost] = new CacheEntry
            {
                Addresses = new IPAddress[0],
                CreatedAtTicks = nowTicks,
                ExpiresAtTicks = nowTicks + TimeSpan.FromSeconds(clamped).Ticks,
                Provider = isVerifiedNxDomain ? "NXDOMAIN / Negative Cache" : "SERVFAIL / Timeout (2s)",
                IsNegative = true,
                RefreshStarted = 0
            };
        }

        private static void StoreInCache(string cleanHost, IPAddress[] addresses, string provider, int latencyMs, int rawTtlSeconds = 120, long expectedEpoch = -1)
        {
            if (expectedEpoch >= 0 && Interlocked.Read(ref _networkEpoch) != expectedEpoch)
                return;
            if (!string.IsNullOrEmpty(provider))
            {
                _lastActiveProvider = provider;
            }

            long nowTicks = NowUtcTicks();
            if (Cache.Count > MaxAddressCacheEntries || AddressCache.Count > MaxAddressCacheEntries)
                PruneAddressCaches(nowTicks);

            int ttlSec = ClampTtlSeconds(cleanHost, rawTtlSeconds);
            long expires = nowTicks + TimeSpan.FromSeconds(ttlSec).Ticks;
            Cache[cleanHost] = new CacheEntry
            {
                Addresses = addresses,
                CreatedAtTicks = nowTicks,
                ExpiresAtTicks = expires,
                Provider = _lastActiveProvider,
                IsNegative = false,
                RefreshStarted = 0
            };
            AddressCache[cleanHost] = addresses;
            TrackBypassTargetIps(cleanHost, addresses);
            if (IsDiscordCacheHost(cleanHost))
            {
                DiscordAddressCache[cleanHost] = addresses;
                DiscordAddressExpiresAt[cleanHost] = nowTicks + DiscordAddressTtlTicks;
                Interlocked.Increment(ref _discordAddressVersion);
                try { OnDiscordAddressesResolved?.Invoke(cleanHost, addresses); } catch { }
            }
            if (ShouldRescueGameDns(cleanHost))
            {
                try { OnBlockedGameAddressesResolved?.Invoke(cleanHost, addresses); } catch { }
            }
            if (OnGgcIpResolved != null && addresses != null && addresses.Length > 0 && IsGgcEventHost(cleanHost))
            {
                string normGgcHost = FastNormalizeHost(cleanHost);
                for (int i = 0; i < addresses.Length; i++)
                {
                    IPAddress addr = addresses[i];
                    if (addr == null || addr.AddressFamily != AddressFamily.InterNetwork) continue;
                    if (!IsValidPublicUnicastIp(addr)) continue;
                    byte[] b = addr.GetAddressBytes();
                    if (b.Length != 4) continue;
                    NotifyGgcIpv4Resolved(normGgcHost, BytesToIpv4HostOrder(b[0], b[1], b[2], b[3]));
                }
            }
        }

        private static bool IsGgcEventHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            string h = FastNormalizeHost(host);
            return h.EndsWith(".googlevideo.com", StringComparison.Ordinal) ||
                   h.EndsWith(".c.youtube.com", StringComparison.Ordinal) ||
                   h == "youtubei.googleapis.com" ||
                   h == "jnn-pa.googleapis.com" ||
                   h == "yt3.ggpht.com" ||
                   h == "i.ytimg.com" ||
                   h == "discord.com" ||
                   h.EndsWith(".discord.com", StringComparison.Ordinal) ||
                   h == "soundcloud.com" ||
                   h.EndsWith(".soundcloud.com", StringComparison.Ordinal) ||
                   h == "sndcdn.com" ||
                   h.EndsWith(".sndcdn.com", StringComparison.Ordinal);
        }

        private static uint BytesToIpv4HostOrder(byte b0, byte b1, byte b2, byte b3)
        {
            return ((uint)b0 << 24) | ((uint)b1 << 16) | ((uint)b2 << 8) | (uint)b3;
        }

        private static bool IsValidPublicUnicastIpv4HostOrder(uint ipHostOrder)
        {
            if (ipHostOrder == 0u) return false;
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            if (b0 == 0u || b0 == 10u || b0 == 127u) return false;
            if (b0 == 100u && b1 >= 64u && b1 <= 127u) return false;
            if (b0 == 169u && b1 == 254u) return false;
            if (b0 == 172u && b1 >= 16u && b1 <= 31u) return false;
            if (b0 == 192u && b1 == 168u) return false;
            if (b0 == 198u && (b1 == 18u || b1 == 19u)) return false;
            if (b0 == 25u || b0 == 26u) return false;
            if (b0 >= 224u) return false;
            if (PacketDesyncCodec.IsKnownIspBlockpageIpv4(ipHostOrder)) return false;
            return true;
        }

        private static void NotifyGgcIpv4Resolved(string cleanHost, uint ipHostOrder)
        {
            Action<uint, string> handler = OnGgcIpResolved;
            if (handler == null || ipHostOrder == 0u) return;
            if (IsGgcSiblingKnownDead(ipHostOrder)) return;
            try
            {
                handler(ipHostOrder, cleanHost);
            }
            catch { }
        }

        private static List<uint> ExtractPublicIpv4sFromDnsWire(byte[] dnsWireReply)
        {
            if (dnsWireReply == null || dnsWireReply.Length < 28) return null;
            if ((dnsWireReply[2] & 0x80) == 0) return null;
            if ((dnsWireReply[3] & 0x0F) != 0) return null;
            int qdCount = ((dnsWireReply[4] & 0xFF) << 8) | (dnsWireReply[5] & 0xFF);
            int anCount = ((dnsWireReply[6] & 0xFF) << 8) | (dnsWireReply[7] & 0xFF);
            if (qdCount < 1 || anCount < 1 || anCount > 64) return null;

            int pos = 12;
            for (int q = 0; q < qdCount; q++)
            {
                pos = SkipDnsNameForRanker(dnsWireReply, pos);
                if (pos < 0 || pos + 4 > dnsWireReply.Length) return null;
                pos += 4;
            }

            List<uint> ips = null;
            for (int a = 0; a < anCount; a++)
            {
                pos = SkipDnsNameForRanker(dnsWireReply, pos);
                if (pos < 0 || pos + 10 > dnsWireReply.Length) break;
                int rrType = ((dnsWireReply[pos] & 0xFF) << 8) | (dnsWireReply[pos + 1] & 0xFF);
                int rrClass = ((dnsWireReply[pos + 2] & 0xFF) << 8) | (dnsWireReply[pos + 3] & 0xFF);
                int rdLen = ((dnsWireReply[pos + 8] & 0xFF) << 8) | (dnsWireReply[pos + 9] & 0xFF);
                pos += 10;
                if (pos + rdLen > dnsWireReply.Length) break;
                if (rrType == 1 && rrClass == 1 && rdLen == 4)
                {
                    uint ipV4 = BytesToIpv4HostOrder(
                        dnsWireReply[pos], dnsWireReply[pos + 1], dnsWireReply[pos + 2], dnsWireReply[pos + 3]);
                    if (IsValidPublicUnicastIpv4HostOrder(ipV4))
                    {
                        if (ips == null) ips = new List<uint>(Math.Min(anCount, 8));
                        ips.Add(ipV4);
                    }
                }
                pos += rdLen;
            }
            return ips;
        }

        public static List<KeyValuePair<uint, string>> GetCachedGgcIpv4Snapshot()
        {
            var result = new List<KeyValuePair<uint, string>>();
            var seen = new HashSet<uint>();
            long nowTicks = NowUtcTicks();

            foreach (var kv in Cache)
            {
                string host = kv.Key;
                CacheEntry entry = kv.Value;
                if (entry == null || entry.IsNegative || entry.ExpiresAtTicks <= nowTicks || entry.Addresses == null)
                    continue;
                if (!IsGgcEventHost(host)) continue;
                string normHost = FastNormalizeHost(host);
                for (int i = 0; i < entry.Addresses.Length; i++)
                {
                    IPAddress addr = entry.Addresses[i];
                    if (addr == null || addr.AddressFamily != AddressFamily.InterNetwork) continue;
                    if (!IsValidPublicUnicastIp(addr)) continue;
                    byte[] b = addr.GetAddressBytes();
                    if (b.Length != 4) continue;
                    uint ipHostOrder = BytesToIpv4HostOrder(b[0], b[1], b[2], b[3]);
                    if (IsGgcSiblingKnownDead(ipHostOrder)) continue;
                    if (seen.Add(ipHostOrder))
                    {
                        result.Add(new KeyValuePair<uint, string>(ipHostOrder, normHost));
                    }
                }
            }

            foreach (var kv in WireCache)
            {
                string key = kv.Key;
                WireCacheEntry entry = kv.Value;
                if (string.IsNullOrEmpty(key) || entry == null || entry.ExpiresAtTicks <= nowTicks || entry.WireResponse == null)
                    continue;
                if (!key.EndsWith("|1", StringComparison.Ordinal)) continue;
                string host = key.Substring(0, key.Length - 2);
                if (!IsGgcEventHost(host)) continue;
                List<uint> ips = ExtractPublicIpv4sFromDnsWire(entry.WireResponse);
                if (ips == null) continue;
                for (int i = 0; i < ips.Count; i++)
                {
                    uint ipHostOrder = ips[i];
                    if (IsGgcSiblingKnownDead(ipHostOrder)) continue;
                    if (seen.Add(ipHostOrder))
                    {
                        result.Add(new KeyValuePair<uint, string>(ipHostOrder, host));
                    }
                }
            }

            return result;
        }

        private static bool IsMetaDomain(string clean)
        {
            if (string.IsNullOrEmpty(clean)) return false;
            return clean.Equals("instagram.com", StringComparison.OrdinalIgnoreCase) ||
                   clean.EndsWith(".instagram.com", StringComparison.OrdinalIgnoreCase) ||
                   clean.Equals("cdninstagram.com", StringComparison.OrdinalIgnoreCase) ||
                   clean.EndsWith(".cdninstagram.com", StringComparison.OrdinalIgnoreCase) ||
                   clean.Equals("facebook.com", StringComparison.OrdinalIgnoreCase) ||
                   clean.EndsWith(".facebook.com", StringComparison.OrdinalIgnoreCase) ||
                   clean.Equals("fbcdn.net", StringComparison.OrdinalIgnoreCase) ||
                   clean.EndsWith(".fbcdn.net", StringComparison.OrdinalIgnoreCase);
        }

        [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool NativeDnsFlushResolverCache();

        /// <summary>
        /// Explicitly flushes the Windows DNS Client cache via native dnsapi.dll!DnsFlushResolverCache.
        /// Reserved strictly for explicit manual user cache-reset or clean uninstall — NEVER called on routine network/engine events.
        /// </summary>
        public static void FlushWindowsDnsCache()
        {
            Interlocked.Increment(ref _osDnsFlushCount);
            try
            {
                NativeDnsFlushResolverCache();
            }
            catch { }
        }

        public static int ClampWireReplyTtlSeconds(int rawTtlSeconds)
        {
            if (rawTtlSeconds <= 0) return WireReplyMaxTtlSeconds;
            if (rawTtlSeconds < WireReplyMinTtlSeconds) return WireReplyMinTtlSeconds;
            if (rawTtlSeconds > WireReplyMaxTtlSeconds) return WireReplyMaxTtlSeconds;
            return rawTtlSeconds;
        }

        private static bool SkipDnsWireNameForClamp(byte[] msg, ref int pos)
        {
            int safety = 0;
            while (pos < msg.Length && safety++ < 128)
            {
                byte len = msg[pos];
                if (len == 0)
                {
                    pos++;
                    return true;
                }
                if ((len & 0xC0) == 0xC0)
                {
                    pos += 2;
                    return pos <= msg.Length;
                }
                if ((len & 0xC0) != 0)
                    return false;
                pos += 1 + len;
            }
            return false;
        }

        /// <summary>
        /// Clamps RR TTLs inside a raw RFC 1035 DNS wire reply to [minTtlSeconds..maxTtlSeconds] (default 30..60s)
        /// while preserving EDNS0 OPT pseudo-RRs (TYPE 41) untouched so Windows Dnscache refreshes naturally without global flushes.
        /// </summary>
        public static byte[] ClampDnsWireResponseTtls(
            byte[] wireReply,
            int minTtlSeconds = WireReplyMinTtlSeconds,
            int maxTtlSeconds = WireReplyMaxTtlSeconds)
        {
            if (wireReply == null || wireReply.Length < 12) return wireReply;
            int minTtl = minTtlSeconds > 0 ? minTtlSeconds : WireReplyMinTtlSeconds;
            int maxTtl = maxTtlSeconds >= minTtl ? maxTtlSeconds : Math.Max(minTtl, WireReplyMaxTtlSeconds);

            int rcode = wireReply[3] & 0x0F;
            int qdCount = (wireReply[4] << 8) | wireReply[5];
            int anCount = (wireReply[6] << 8) | wireReply[7];
            int nsCount = (wireReply[8] << 8) | wireReply[9];
            int arCount = (wireReply[10] << 8) | wireReply[11];
            int totalRrs = anCount + nsCount + arCount;
            if (totalRrs <= 0) return wireReply;

            byte[] cloned = new byte[wireReply.Length];
            Buffer.BlockCopy(wireReply, 0, cloned, 0, wireReply.Length);

            int pos = 12;
            for (int q = 0; q < qdCount; q++)
            {
                if (!SkipDnsWireNameForClamp(cloned, ref pos)) return wireReply;
                pos += 4;
                if (pos > cloned.Length) return wireReply;
            }

            uint uMin = (uint)minTtl;
            uint uMax = (uint)maxTtl;
            for (int r = 0; r < totalRrs && pos < cloned.Length; r++)
            {
                if (!SkipDnsWireNameForClamp(cloned, ref pos)) break;
                if (pos + 10 > cloned.Length) break;
                int rrType = (cloned[pos] << 8) | cloned[pos + 1];
                int ttlOff = pos + 4;
                int rdLen = (cloned[pos + 8] << 8) | cloned[pos + 9];
                if (pos + 10 + rdLen > cloned.Length) break;

                if (rrType != 41) // Never alter EDNS0 OPT pseudo-RR flags/ext-RCODE
                {
                    uint rawTtl = ((uint)cloned[ttlOff] << 24) |
                                  ((uint)cloned[ttlOff + 1] << 16) |
                                  ((uint)cloned[ttlOff + 2] << 8) |
                                  (uint)cloned[ttlOff + 3];
                    uint clamped;
                    if (rcode == 0)
                    {
                        clamped = rawTtl < uMin ? uMin : (rawTtl > uMax ? uMax : rawTtl);
                    }
                    else
                    {
                        clamped = rawTtl > uMax ? uMax : rawTtl;
                    }
                    cloned[ttlOff] = (byte)((clamped >> 24) & 0xFF);
                    cloned[ttlOff + 1] = (byte)((clamped >> 16) & 0xFF);
                    cloned[ttlOff + 2] = (byte)((clamped >> 8) & 0xFF);
                    cloned[ttlOff + 3] = (byte)(clamped & 0xFF);
                }

                pos += 10 + rdLen;
            }

            return cloned;
        }

        private static bool IsTelegramWebDomain(string clean)
        {
            if (string.IsNullOrEmpty(clean)) return false;
            if (TelegramWssFront.IsNonEuWebDcHost(clean)) return false;
            return clean.Equals("api.telegram.org", StringComparison.OrdinalIgnoreCase) ||
                   clean.EndsWith(".web.telegram.org", StringComparison.OrdinalIgnoreCase) ||
                   clean.Equals("web.telegram.org", StringComparison.OrdinalIgnoreCase) ||
                   clean.Equals("telegram.org", StringComparison.OrdinalIgnoreCase) ||
                   clean.Equals("core.telegram.org", StringComparison.OrdinalIgnoreCase) ||
                   clean.Equals("t.me", StringComparison.OrdinalIgnoreCase) ||
                   clean.EndsWith(".t.me", StringComparison.OrdinalIgnoreCase);
        }

        private static IPAddress[] EnrichSpecialAnycastEdges(string clean, IPAddress[] resolved)
        {
            // For official Telegram web/API hosts, put verified reachable edges first via fast TCP reachability race
            if (IsTelegramWebDomain(clean))
            {
                var list = new List<IPAddress>();
                list.Add(IPAddress.Parse("149.154.167.220"));
                if (resolved != null)
                {
                    foreach (var ip in resolved)
                    {
                        if (ip == null || ip.ToString() == "149.154.167.99") continue;
                        if (!list.Contains(ip)) list.Add(ip);
                    }
                }
                return PrioritizeTcpReachableIpsAsyncNonBlocking(clean, list, 443, 350);
            }

            // Never append Cloudflare web anycast edges to cdn.discordapp.com, media.discordapp.net, or discord.media voice hosts
            if (clean.Equals("discord.com", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("discordapp.com", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("gateway.discord.gg", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("discordapp.net", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("discord.gg", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("discord.co", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("dis.gd", StringComparison.OrdinalIgnoreCase))
            {
                var list = new List<IPAddress>();
                if (resolved != null)
                {
                    foreach (var ip in resolved)
                    {
                        if (!list.Contains(ip)) list.Add(ip);
                    }
                }
                IPAddress[] dcEdges = new IPAddress[]
                {
                    IPAddress.Parse("162.159.135.232"),
                    IPAddress.Parse("162.159.136.232")
                };
                foreach (var edge in dcEdges)
                {
                    if (!list.Contains(edge)) list.Add(edge);
                }
                return PrioritizeTcpReachableIpsAsyncNonBlocking(clean, list, 443, 300);
            }

            // For Instagram / Meta domains, use already-warmed Yandex/OS candidates synchronously (0ms) and refresh Yandex DoT asynchronously
            // off the resolve path, returning immediately once the first reachable POP connects!
            if (IsMetaDomain(clean))
            {
                var candidates = new List<IPAddress>();
                CacheEntry cachedMeta;
                if (MetaEnrichedCache.TryGetValue(clean, out cachedMeta) && cachedMeta != null &&
                    cachedMeta.ExpiresAtTicks > DateTime.UtcNow.Ticks && cachedMeta.Addresses != null)
                {
                    foreach (var ip in cachedMeta.Addresses)
                        if (!candidates.Contains(ip)) candidates.Add(ip);
                }

                TriggerAsyncMetaEnrichment(clean);

                if (resolved != null)
                {
                    foreach (var ip in resolved)
                        if (!candidates.Contains(ip)) candidates.Add(ip);
                }

                if (clean.Equals("instagram.com", StringComparison.OrdinalIgnoreCase) ||
                    clean.Equals("www.instagram.com", StringComparison.OrdinalIgnoreCase))
                {
                    IPAddress[] knownGoodMeta = new IPAddress[]
                    {
                        IPAddress.Parse("57.145.4.34"),
                        IPAddress.Parse("57.144.244.34"),
                        IPAddress.Parse("163.70.151.174")
                    };
                    foreach (var ip in knownGoodMeta)
                        if (!candidates.Contains(ip)) candidates.Add(ip);
                }

                return PrioritizeTcpReachableIpsAsyncNonBlocking(clean, candidates, 443, 350);
            }

            // v6.7 Real-Time Edge / GGC POP RTT & Health Ranker:
            // For ALL multi-IP foreign/CDN/video/game hosts (YouTube, GGC, ytimg, Discord, AWS GameLift/DBD, Cloudflare),
            // immediately place lowest-RTT healthy IP first using cached RTT/health scores and probe asynchronously (0ms hot-path cost!).
            if (resolved != null && resolved.Length > 1 &&
                !PacketDesyncCodec.IsPureDomesticDomain(clean) &&
                !PacketDesyncCodec.IsAntiCheatDomain(clean))
            {
                return PrioritizeTcpReachableIpsAsyncNonBlocking(clean, new List<IPAddress>(resolved), 443, 320);
            }

            return resolved ?? new IPAddress[0];
        }

        private static void TriggerAsyncMetaEnrichment(string clean)
        {
            long now = DateTime.UtcNow.Ticks;
            long prev;
            if (MetaEnrichInFlight.TryGetValue(clean, out prev) && prev > now)
                return;
            if (MetaEnrichInFlight.Count >= 512) EvictHalfEntries(MetaEnrichInFlight);
            MetaEnrichInFlight[clean] = now + TimeSpan.FromSeconds(60).Ticks;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    var extras = new List<IPAddress>();
                    try
                    {
                        IPAddress[] yandexIps = QueryEndpoint(Endpoints[4], clean, false, 1000);
                        if (yandexIps != null)
                        {
                            foreach (var ip in FilterPublicUnicastIps(yandexIps))
                                if (!extras.Contains(ip)) extras.Add(ip);
                        }
                    }
                    catch { }
                    try
                    {
                        IPAddress[] sysIps = FilterPublicUnicastIps(Dns.GetHostAddresses(clean));
                        foreach (var ip in sysIps)
                            if (!extras.Contains(ip)) extras.Add(ip);
                    }
                    catch { }

                    if (extras.Count > 0)
                    {
                        long curNow = DateTime.UtcNow.Ticks;
                        if (MetaEnrichedCache.Count >= MaxMetaEnrichedEntries)
                        {
                            PruneAddressCaches(NowUtcTicks());
                            if (MetaEnrichedCache.Count >= MaxMetaEnrichedEntries)
                                EvictHalfEntries(MetaEnrichedCache);
                        }
                        MetaEnrichedCache[clean] = new CacheEntry
                        {
                            Addresses = extras.ToArray(),
                            CreatedAtTicks = curNow,
                            ExpiresAtTicks = curNow + MetaEnrichedTtlTicks,
                            Provider = "MetaEnrich",
                            IsNegative = false
                        };
                    }
                }
                catch { }
                finally
                {
                    long ignored;
                    MetaEnrichInFlight.TryRemove(clean, out ignored);
                }
            });
        }

        /// <summary>
        /// Live POP RTT &amp; health feedback (called from WinDivert RST observer, BypassProxy TCP connects, and background SYN probes).
        /// Healthy POPs update exact-IP + /24 subnet EMA RTT (15m TTL); RST/timeout/slow POPs receive a 60s penalty so
        /// browsers and games immediately steer to the fastest healthy edge IP.
        /// </summary>
        public static void RecordPopHealthFeedback(uint ipv4HostOrder, int rttMs, bool failedOrSlow)
        {
            if (ipv4HostOrder == 0) return;
            long now = NowUtcTicks();
            if (TcpReachableRttV4.Count >= MaxTcpReachableEntries) EvictHalfEntries(TcpReachableRttV4);
            if (failedOrSlow || rttMs <= 0)
            {
                int pen = PopPenaltyCounts.AddOrUpdate(ipv4HostOrder, 1, (_, prev) => Math.Min(10, prev + 1));
                TcpReachableRttV4[ipv4HostOrder] = new RttCacheEntry
                {
                    RttMs = -pen,
                    ExpiresAtUtcTicks = now + TcpReachableNegativeTtlTicks
                };
                // Severely degraded edge IP (e.g. 3/25 raw OK) gets quarantined cleanly so cluster selection routes around it.
                if (pen >= 3)
                {
                    int deadTtl = Math.Min(GgcSiblingMaxDeadTtlSeconds, 60 + (pen - 3) * 30);
                    MarkGgcSiblingDead(ipv4HostOrder, deadTtl);
                }
                return;
            }

            // Decay penalty by 1 instead of wiping on a single lucky connect (prevents 3/25 flaky IPs jumping to healthy rank!).
            int remainingPen = 0;
            while (true)
            {
                int curPen;
                if (!PopPenaltyCounts.TryGetValue(ipv4HostOrder, out curPen))
                    break;
                if (curPen <= 1)
                {
                    int removed;
                    if (PopPenaltyCounts.TryRemove(ipv4HostOrder, out removed))
                        break;
                    continue;
                }
                int nextPen = curPen - 1;
                if (PopPenaltyCounts.TryUpdate(ipv4HostOrder, nextPen, curPen))
                {
                    remainingPen = nextPen;
                    break;
                }
            }
            if (remainingPen > 0)
            {
                TcpReachableRttV4[ipv4HostOrder] = new RttCacheEntry
                {
                    RttMs = -remainingPen,
                    ExpiresAtUtcTicks = now + TcpReachableNegativeTtlTicks
                };
                return;
            }

            int clampedRtt = Math.Max(1, Math.Min(10000, rttMs));
            RttCacheEntry existing;
            int emaRtt = (TcpReachableRttV4.TryGetValue(ipv4HostOrder, out existing) && existing != null && existing.RttMs > 0 && existing.ExpiresAtUtcTicks > now)
                ? ((existing.RttMs * 3 + clampedRtt) / 4)
                : clampedRtt;
            TcpReachableRttV4[ipv4HostOrder] = new RttCacheEntry
            {
                RttMs = Math.Max(1, emaRtt),
                ExpiresAtUtcTicks = now + TcpReachablePositiveTtlTicks
            };

            uint subnet24 = ipv4HostOrder & 0xFFFFFF00u;
            if (TcpSubnetRttV4.Count >= MaxTcpReachableEntries) EvictHalfEntries(TcpSubnetRttV4);
            RttCacheEntry subEx;
            int subEma = (TcpSubnetRttV4.TryGetValue(subnet24, out subEx) && subEx != null && subEx.RttMs > 0 && subEx.ExpiresAtUtcTicks > now)
                ? ((subEx.RttMs * 3 + clampedRtt) / 4)
                : clampedRtt;
            TcpSubnetRttV4[subnet24] = new RttCacheEntry
            {
                RttMs = Math.Max(1, subEma),
                ExpiresAtUtcTicks = now + TcpReachablePositiveTtlTicks
            };
        }

        internal static void RecordTcpReachabilityForTest(IPAddress ip, int rttMs)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return;
            uint v4 = ReadBigEndianIpv4(ip.GetAddressBytes());
            RecordPopHealthFeedback(v4, rttMs, rttMs <= 0);
        }

        internal static int GetCachedReachabilityRankForTest(IPAddress ip) => GetCachedReachabilityRank(ip);
        internal static int GetTcpReachableCountForTest() => TcpReachableRttV4.Count;
        internal static int GetMetaEnrichedCountForTest() => MetaEnrichedCache.Count;

        internal static void SeedMetaEnrichedForTest(string cleanHost, IPAddress[] ips)
        {
            if (string.IsNullOrEmpty(cleanHost)) return;
            long now = DateTime.UtcNow.Ticks;
            if (MetaEnrichedCache.Count >= MaxMetaEnrichedEntries) EvictHalfEntries(MetaEnrichedCache);
            MetaEnrichedCache[cleanHost] = new CacheEntry
            {
                Addresses = ips ?? new IPAddress[0],
                CreatedAtTicks = now,
                ExpiresAtTicks = now + MetaEnrichedTtlTicks,
                Provider = "TestMeta"
            };
        }

        private static IPAddress[] SortCandidatesByReachabilityCache(List<IPAddress> candidates, string hostHint = null)
        {
            if (candidates == null || candidates.Count <= 1)
                return candidates == null ? new IPAddress[0] : candidates.ToArray();

            var ordered = new List<IPAddress>(candidates);
            ordered.Sort((a, b) =>
            {
                int sa = GetCachedReachabilityRank(a, hostHint);
                int sb = GetCachedReachabilityRank(b, hostHint);
                return sa.CompareTo(sb);
            });
            return ordered.ToArray();
        }

        private static int GetCachedReachabilityRankV4(uint v4, string hostHint = null)
        {
            // Deprioritize dead GGC siblings and TSPU TCP:443-blackholed CDN/edge IPs strictly behind healthy & penalized sibling A-records!
            if (IsGgcSiblingKnownDead(v4))
            {
                return 600000;
            }
            if (IspStrategyCore.IsBlackholedTcp443Ip(v4, hostHint, false))
            {
                return 500000;
            }
            long now = NowUtcTicks();
            RttCacheEntry entry;
            if (TcpReachableRttV4.TryGetValue(v4, out entry) && entry != null)
            {
                if (now < entry.ExpiresAtUtcTicks)
                {
                    if (entry.RttMs > 0) return entry.RttMs;
                    int pen = Math.Max(1, -entry.RttMs);
                    return 100000 + (pen - 1) * 10000;
                }
                RttCacheEntry ignored;
                TcpReachableRttV4.TryRemove(v4, out ignored);
                // Freshly un-quarantined IP returns neutral rank (5000) instead of inheriting a healthy /24 neighbor's prior
                if (entry.RttMs <= 0)
                {
                    int ignoredPen;
                    PopPenaltyCounts.TryRemove(v4, out ignoredPen);
                    return 5000;
                }
            }
            if (PopPenaltyCounts.ContainsKey(v4))
            {
                return 5000;
            }
            RttCacheEntry subEntry;
            uint subnet24 = v4 & 0xFFFFFF00u;
            if (TcpSubnetRttV4.TryGetValue(subnet24, out subEntry) && subEntry != null &&
                now < subEntry.ExpiresAtUtcTicks && subEntry.RttMs > 0)
            {
                return subEntry.RttMs + 10;
            }
            return 5000;
        }

        private static int GetCachedReachabilityRank(IPAddress ip, string hostHint = null)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return 5000;
            return GetCachedReachabilityRankV4(ReadBigEndianIpv4(ip.GetAddressBytes()), hostHint);
        }

        /// <summary>
        /// In-place safe RFC 1035 DNS wire A-record reorder: locates all TYPE=A (1) CLASS=IN (1) RDLENGTH=4
        /// answer RDATA offsets and sorts ONLY their 4-byte IPv4 values by lowest cached RTT / health rank
        /// (always demoting IspStrategyCore.IsBlackholedTcp443Ip entries behind healthy siblings),
        /// preserving every DNS compression pointer, TTL, and section byte intact (0ms hot-path cost!).
        /// </summary>
        internal static byte[] ReorderDnsWireARecordsByRtt(byte[] wireResp, string hostHint = null)
        {
            if (wireResp == null || wireResp.Length < 28) return wireResp;
            int rcode = wireResp[3] & 0x0F;
            if (rcode != 0) return wireResp;
            int qdCount = (wireResp[4] << 8) | wireResp[5];
            int anCount = (wireResp[6] << 8) | wireResp[7];
            if (anCount < 2 || anCount > 64) return wireResp;

            int p = 12;
            for (int i = 0; i < qdCount; i++)
            {
                p = SkipDnsNameForRanker(wireResp, p);
                if (p < 0 || p + 4 > wireResp.Length) return wireResp;
                p += 4;
            }

            var offsets = new List<int>(Math.Min(anCount, 16));
            var ips = new List<uint>(Math.Min(anCount, 16));
            var ranks = new List<int>(Math.Min(anCount, 16));

            for (int i = 0; i < anCount; i++)
            {
                p = SkipDnsNameForRanker(wireResp, p);
                if (p < 0 || p + 10 > wireResp.Length) break;
                int rtype = (wireResp[p] << 8) | wireResp[p + 1];
                int rclass = (wireResp[p + 2] << 8) | wireResp[p + 3];
                int rdlen = (wireResp[p + 8] << 8) | wireResp[p + 9];
                p += 10;
                if (p + rdlen > wireResp.Length) break;
                if (rtype == 1 && rclass == 1 && rdlen == 4)
                {
                    uint ipV4 = ((uint)wireResp[p] << 24) |
                                ((uint)wireResp[p + 1] << 16) |
                                ((uint)wireResp[p + 2] << 8) |
                                wireResp[p + 3];
                    offsets.Add(p);
                    ips.Add(ipV4);
                    ranks.Add(GetCachedReachabilityRankV4(ipV4, hostHint));
                }
                p += rdlen;
            }

            int n = ips.Count;
            if (n < 2) return wireResp;

            bool alreadySorted = true;
            for (int i = 1; i < n; i++)
            {
                if (ranks[i] < ranks[i - 1]) { alreadySorted = false; break; }
            }
            if (alreadySorted) return wireResp;

            int[] order = new int[n];
            for (int i = 0; i < n; i++) order[i] = i;
            Array.Sort(order, (a, b) =>
            {
                int cmp = ranks[a].CompareTo(ranks[b]);
                return cmp != 0 ? cmp : a.CompareTo(b);
            });

            byte[] reordered = new byte[wireResp.Length];
            Buffer.BlockCopy(wireResp, 0, reordered, 0, wireResp.Length);
            for (int i = 0; i < n; i++)
            {
                uint sortedIp = ips[order[i]];
                int dstOff = offsets[i];
                reordered[dstOff] = (byte)((sortedIp >> 24) & 0xFF);
                reordered[dstOff + 1] = (byte)((sortedIp >> 16) & 0xFF);
                reordered[dstOff + 2] = (byte)((sortedIp >> 8) & 0xFF);
                reordered[dstOff + 3] = (byte)(sortedIp & 0xFF);
            }
            return reordered;
        }

        private static int SkipDnsNameForRanker(byte[] msg, int offset)
        {
            if (msg == null || offset < 0) return -1;
            int p = offset;
            int hops = 0;
            while (p < msg.Length && hops++ < 128)
            {
                byte l = msg[p];
                if (l == 0) return p + 1;
                int labelType = l & 0xC0;
                if (labelType == 0xC0) return (p + 2 <= msg.Length) ? (p + 2) : -1;
                if (labelType != 0) return -1; // Reject reserved label bytes 0x40..0xBF
                p += 1 + l;
            }
            return -1;
        }

        private static void TriggerAsyncPopRttProbeForWire(string cleanHost, IPAddress[] parsedIps)
        {
            if (string.IsNullOrEmpty(cleanHost) || parsedIps == null || parsedIps.Length < 2) return;
            if (PacketDesyncCodec.IsPureDomesticDomain(cleanHost) || PacketDesyncCodec.IsAntiCheatDomain(cleanHost)) return;
            if (!TcpProbeInFlight.TryAdd("wire:" + cleanHost, 1)) return;

            // Universal v6.7 POP RTT probe: measure up to 8 candidate IPv4 POPs in parallel (Google/YouTube/ytimg/Discord/Games
            // commonly return 5-8 A records) so the true lowest-RTT healthy node is promoted to index 0 in Cache AND WireCache.
            var snapshot = new List<IPAddress>(Math.Min(parsedIps.Length, 8));
            for (int i = 0; i < parsedIps.Length && snapshot.Count < 8; i++)
            {
                if (parsedIps[i] != null && parsedIps[i].AddressFamily == AddressFamily.InterNetwork)
                    snapshot.Add(parsedIps[i]);
            }
            if (snapshot.Count < 2)
            {
                byte ign;
                TcpProbeInFlight.TryRemove("wire:" + cleanHost, out ign);
                return;
            }

            long probeEpoch = Interlocked.Read(ref _networkEpoch);
            Task.Run(async () =>
            {
                try
                {
                    await ProbeTcpReachableIpsAsync(snapshot, 443, 300, waitForAll: true).ConfigureAwait(false);
                    if (Interlocked.Read(ref _networkEpoch) != probeEpoch) return;
                    CacheEntry ce;
                    if (Cache.TryGetValue(cleanHost, out ce) && ce != null && ce.Addresses != null && ce.Addresses.Length > 1)
                    {
                        ce.Addresses = SortCandidatesByReachabilityCache(new List<IPAddress>(ce.Addresses), cleanHost);
                        AddressCache[cleanHost] = ce.Addresses;
                    }
                    WireCacheEntry wce;
                    if (WireCache.TryGetValue(cleanHost + "|1", out wce) && wce != null && wce.WireResponse != null)
                    {
                        wce.WireResponse = ReorderDnsWireARecordsByRtt(wce.WireResponse, cleanHost);
                        wce.StaleWireResponse = null;
                    }
                }
                catch { }
                finally
                {
                    byte ignored;
                    TcpProbeInFlight.TryRemove("wire:" + cleanHost, out ignored);
                }
            });
        }

        private static IPAddress[] PrioritizeTcpReachableIpsAsyncNonBlocking(string hostKey, List<IPAddress> candidates, int port, int timeoutMs)
        {
            if (candidates == null || candidates.Count <= 1)
                return candidates == null ? new IPAddress[0] : candidates.ToArray();

            IPAddress[] immediate = SortCandidatesByReachabilityCache(candidates, hostKey);
            if (!string.IsNullOrEmpty(hostKey) && TcpProbeInFlight.TryAdd(hostKey, 1))
            {
                var snapshot = new List<IPAddress>(immediate);
                int boundedBudgetMs = Math.Min(Math.Max(150, timeoutMs), 300);
                long probeEpoch = Interlocked.Read(ref _networkEpoch);
                Task.Run(async () =>
                {
                    try
                    {
                        await ProbeTcpReachableIpsAsync(snapshot, port, boundedBudgetMs, waitForAll: true).ConfigureAwait(false);
                        if (Interlocked.Read(ref _networkEpoch) != probeEpoch) return;
                        CacheEntry ce;
                        if (Cache.TryGetValue(hostKey, out ce) && ce != null && ce.Addresses != null && ce.Addresses.Length > 1)
                        {
                            ce.Addresses = SortCandidatesByReachabilityCache(new List<IPAddress>(ce.Addresses), hostKey);
                            AddressCache[hostKey] = ce.Addresses;
                        }
                        WireCacheEntry wce;
                        if (WireCache.TryGetValue(hostKey + "|1", out wce) && wce != null && wce.WireResponse != null)
                        {
                            wce.WireResponse = ReorderDnsWireARecordsByRtt(wce.WireResponse, hostKey);
                            wce.StaleWireResponse = null;
                        }
                    }
                    catch { }
                    finally
                    {
                        byte ignored;
                        TcpProbeInFlight.TryRemove(hostKey, out ignored);
                    }
                });
            }
            return immediate;
        }

        private static async Task ProbeTcpReachableIpsAsync(List<IPAddress> candidates, int port, int timeoutMs, bool waitForAll = false)
        {
            if (candidates == null || candidates.Count == 0) return;
            if (TcpReachableRttV4.Count >= MaxTcpReachableEntries) EvictHalfEntries(TcpReachableRttV4);

            int checkCount = Math.Min(candidates.Count, 8);
            var cts = new CancellationTokenSource(timeoutMs);
            var tasks = new List<Task<bool>>(checkCount);
            for (int i = 0; i < checkCount; i++)
            {
                IPAddress ip = candidates[i];
                tasks.Add(ProbeSingleTcpIpAsync(ip, port, timeoutMs, cts.Token));
            }
            DisposeCtsWhenDone(cts, tasks.ToArray());
            while (tasks.Count > 0)
            {
                Task<bool> done = await Task.WhenAny(tasks).ConfigureAwait(false);
                tasks.Remove(done);
                try
                {
                    if (await done.ConfigureAwait(false) && !waitForAll)
                    {
                        try { cts.Cancel(); } catch { }
                        break;
                    }
                }
                catch { }
            }
        }

        private static async Task<bool> ProbeSingleTcpIpAsync(IPAddress ip, int port, int timeoutMs, CancellationToken ct)
        {
            Socket s = null;
            ushort trackedPort = 0;
            var sw = Stopwatch.StartNew();
            try
            {
                if (ct.IsCancellationRequested) return false;
                await PopProbeGate.WaitAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                return false;
            }

            try
            {
                s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                if (ip.AddressFamily == AddressFamily.InterNetwork || ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    uint rIp = PolymorphicStealthCodec.Ipv4AddressToUint(ip);
                    PolymorphicStealthCodec.BindAndTrackBypassPort(s, rIp, (ushort)port, out trackedPort);
                }
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, ip);

                using (ct.Register(() => { try { s?.Close(); } catch { } }))
                {
                    Task connTask = Task.Factory.FromAsync(
                        s.BeginConnect(ip, port, null, null),
                        s.EndConnect);
                    Task delayTask = Task.Delay(timeoutMs, ct);
                    Task winner = await Task.WhenAny(connTask, delayTask).ConfigureAwait(false);
                    if (winner == connTask && !ct.IsCancellationRequested)
                    {
                        await connTask.ConfigureAwait(false);
                        if (ip.AddressFamily == AddressFamily.InterNetwork)
                        {
                            RecordPopHealthFeedback(ReadBigEndianIpv4(ip.GetAddressBytes()), Math.Max(1, (int)sw.ElapsedMilliseconds), false);
                        }
                        return true;
                    }
                    else if (!ct.IsCancellationRequested && ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        RecordPopHealthFeedback(ReadBigEndianIpv4(ip.GetAddressBytes()), -1, true);
                    }
                }
            }
            catch
            {
                if (!ct.IsCancellationRequested && ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    RecordPopHealthFeedback(ReadBigEndianIpv4(ip.GetAddressBytes()), -1, true);
                }
            }
            finally
            {
                PopProbeGate.Release();
                try { s?.Close(); } catch { }
                if (trackedPort != 0)
                {
                    PolymorphicStealthCodec.ReleaseBypassOwnedPortMs(trackedPort, 800,
                        PolymorphicStealthCodec.Ipv4AddressToUint(ip), (ushort)port);
                }
            }
            return false;
        }

        private static string GetDohPoolLabel(string u)
        {
            if (u.Contains("8.8.4.4")) return "Google DoH ECS (8.8.4.4)";
            if (u.Contains("8.8.8.8")) return "Google DoH ECS (8.8.8.8)";
            if (u.Contains("1.0.0.1")) return "Cloudflare DoH Pool (1.0.0.1)";
            if (u.Contains("149.112.112.112")) return "Quad9 DoH Pool (149.112.112.112)";
            if (u.Contains("94.140.14.140")) return "AdGuard DoH Pool (94.140.14.140)";
            if (u.Contains("94.140.14.14")) return "AdGuard DoH Pool (94.140.14.14)";
            if (u.Contains("9.9.9.9")) return "Quad9 DoH Pool (9.9.9.9)";
            return "Cloudflare DoH Pool (1.1.1.1)";
        }

        private static async Task<DohResolveOutcome> QueryPersistentDohPoolDetailedAsync(string domain, int timeoutMs, CancellationToken outerCt)
        {
            byte[] wireQuery = BuildDnsQueryWire(domain, 1); // A record
            var timerCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
            timerCts.CancelAfter(timeoutMs);
            var allSpawned = new List<Task>(4);
            try
            {
                Task deadlineTask = Task.Delay(timeoutMs, timerCts.Token);
                if (IsTrueEcsDivergentHost(domain))
                {
                    string[] gRanked = SelectRankedUrls(GoogleEcsDohUrls, 2);
                    string[] fRanked = SelectRankedUrls(FallbackDohUrls, 3);
                    if (gRanked.Length == 0) return null;

                    string primaryGoogle = gRanked[0];
                    string hedgedGoogle = gRanked.Length > 1 ? gRanked[1] : null;
                    string fallbackUrl = null;
                    for (int i = 0; i < fRanked.Length; i++)
                    {
                        if (!string.Equals(fRanked[i], primaryGoogle, StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(fRanked[i], hedgedGoogle, StringComparison.OrdinalIgnoreCase))
                        {
                            fallbackUrl = fRanked[i];
                            break;
                        }
                    }

                    // Single-primary Google ECS + adaptive hedge (never cancels in-flight HTTP keep-alive sockets!)
                    Task<DohResolveOutcome> g1 = QuerySingleDohUrlDetailedAsync(primaryGoogle, GetDohPoolLabel(primaryGoogle), wireQuery, timerCts.Token);
                    var googleTasks = new HashSet<Task<DohResolveOutcome>> { g1 };
                    var pending = new List<Task>(4) { g1 };
                    allSpawned.Add(g1);

                    bool hedgeLaunched = (hedgedGoogle == null && fallbackUrl == null);
                    int hedgeMs = ComputeAdaptiveDohHedgeDelayMs(primaryGoogle, domain);
                    Task hedgeDeadline = !hedgeLaunched ? Task.Delay(hedgeMs, timerCts.Token) : null;
                    DohResolveOutcome fallbackWinner = null;
                    Task graceDeadline = null;

                    while (pending.Count > 0)
                    {
                        var waitList = new List<Task>(pending.Count + 3);
                        waitList.AddRange(pending);
                        if (hedgeDeadline != null) waitList.Add(hedgeDeadline);
                        if (graceDeadline != null) waitList.Add(graceDeadline);
                        waitList.Add(deadlineTask);

                        Task finished = await Task.WhenAny(waitList).ConfigureAwait(false);
                        if (finished == deadlineTask)
                        {
                            return fallbackWinner;
                        }
                        if (hedgeDeadline != null && finished == hedgeDeadline)
                        {
                            hedgeDeadline = null;
                            if (!hedgeLaunched)
                            {
                                hedgeLaunched = true;
                                if (hedgedGoogle != null)
                                {
                                    Task<DohResolveOutcome> g2 = QuerySingleDohUrlDetailedAsync(hedgedGoogle, GetDohPoolLabel(hedgedGoogle), wireQuery, timerCts.Token);
                                    googleTasks.Add(g2);
                                    pending.Add(g2);
                                    allSpawned.Add(g2);
                                }
                                if (fallbackUrl != null)
                                {
                                    Task<DohResolveOutcome> f1 = QuerySingleDohUrlDetailedAsync(fallbackUrl, GetDohPoolLabel(fallbackUrl), wireQuery, timerCts.Token);
                                    pending.Add(f1);
                                    allSpawned.Add(f1);
                                }
                            }
                            continue;
                        }
                        if (graceDeadline != null && finished == graceDeadline)
                        {
                            try { timerCts.Cancel(); } catch { }
                            return fallbackWinner;
                        }

                        pending.Remove(finished);
                        var doneTask = (Task<DohResolveOutcome>)finished;
                        bool isGoogle = googleTasks.Remove(doneTask);

                        DohResolveOutcome outcome = null;
                        try { outcome = await doneTask.ConfigureAwait(false); } catch { }

                        if (outcome != null && (outcome.Rcode == 3 || (outcome.Addresses != null && outcome.Addresses.Length > 0)))
                        {
                            if (isGoogle || googleTasks.Count == 0)
                            {
                                if (isGoogle && outcome.Rcode == 0 && fallbackWinner != null && fallbackWinner.Rcode == 0 &&
                                    outcome.Addresses != null && fallbackWinner.Addresses != null && fallbackWinner.Addresses.Length > 0)
                                {
                                    outcome = MergeDohCandidateOutcomes(outcome, fallbackWinner);
                                }
                                try { timerCts.Cancel(); } catch { }
                                return outcome;
                            }
                            if (fallbackWinner == null)
                            {
                                fallbackWinner = outcome;
                                int graceMs = Math.Min(40, Math.Max(25, timeoutMs / 5));
                                graceDeadline = Task.Delay(graceMs, timerCts.Token);
                            }
                        }
                        else if (!hedgeLaunched && googleTasks.Count == 0)
                        {
                            // Primary Google ECS failed early -> launch backup Google + fallback immediately without waiting for hedge timer!
                            hedgeLaunched = true;
                            hedgeDeadline = null;
                            if (hedgedGoogle != null)
                            {
                                Task<DohResolveOutcome> g2 = QuerySingleDohUrlDetailedAsync(hedgedGoogle, GetDohPoolLabel(hedgedGoogle), wireQuery, timerCts.Token);
                                googleTasks.Add(g2);
                                pending.Add(g2);
                                allSpawned.Add(g2);
                            }
                            if (fallbackUrl != null)
                            {
                                Task<DohResolveOutcome> f1 = QuerySingleDohUrlDetailedAsync(fallbackUrl, GetDohPoolLabel(fallbackUrl), wireQuery, timerCts.Token);
                                pending.Add(f1);
                                allSpawned.Add(f1);
                            }
                        }
                        else if (fallbackWinner != null && googleTasks.Count == 0 && hedgeLaunched)
                        {
                            try { timerCts.Cancel(); } catch { }
                            return fallbackWinner;
                        }
                    }
                    return fallbackWinner;
                }

                // Single-primary + adaptive hedged backup on live HTTP/1.1 keep-alive endpoints (1.1.1.1/1.0.0.1/8.8.8.8/8.8.4.4)
                string[] ranked = SelectRankedUrls(KnownDohUrls, 3);
                if (ranked.Length == 0) return null;

                var active = new List<Task>(3);
                string primaryInFlightUrl = ranked[0];
                Task<DohResolveOutcome> firstTask = QuerySingleDohUrlDetailedAsync(ranked[0], GetDohPoolLabel(ranked[0]), wireQuery, timerCts.Token);
                active.Add(firstTask);
                allSpawned.Add(firstTask);
                int nextIdx = 1;
                Task backupHedge = nextIdx < ranked.Length
                    ? Task.Delay(ComputeAdaptiveDohHedgeDelayMs(primaryInFlightUrl, domain), timerCts.Token)
                    : null;

                while (active.Count > 0)
                {
                    var waitList = new List<Task>(active.Count + 2);
                    waitList.AddRange(active);
                    if (backupHedge != null) waitList.Add(backupHedge);
                    waitList.Add(deadlineTask);

                    Task finished = await Task.WhenAny(waitList).ConfigureAwait(false);
                    if (finished == deadlineTask)
                    {
                        break;
                    }
                    if (backupHedge != null && finished == backupHedge)
                    {
                        backupHedge = null;
                        if (nextIdx < ranked.Length)
                        {
                            string hedgeUrl = ranked[nextIdx++];
                            Task<DohResolveOutcome> ht = QuerySingleDohUrlDetailedAsync(hedgeUrl, GetDohPoolLabel(hedgeUrl), wireQuery, timerCts.Token);
                            active.Add(ht);
                            allSpawned.Add(ht);
                            if (nextIdx < ranked.Length)
                            {
                                backupHedge = Task.Delay(ComputeAdaptiveDohHedgeDelayMs(primaryInFlightUrl, domain), timerCts.Token);
                            }
                        }
                        continue;
                    }
                    active.Remove(finished);
                    try
                    {
                        DohResolveOutcome outcome = await ((Task<DohResolveOutcome>)finished).ConfigureAwait(false);
                        if (outcome != null && (outcome.Rcode == 3 || (outcome.Addresses != null && outcome.Addresses.Length > 0)))
                        {
                            try { timerCts.Cancel(); } catch { }
                            return outcome;
                        }
                    }
                    catch { }

                    if (active.Count == 0 && nextIdx < ranked.Length)
                    {
                        backupHedge = null;
                        string nextUrl = ranked[nextIdx++];
                        primaryInFlightUrl = nextUrl;
                        Task<DohResolveOutcome> nt = QuerySingleDohUrlDetailedAsync(nextUrl, GetDohPoolLabel(nextUrl), wireQuery, timerCts.Token);
                        active.Add(nt);
                        allSpawned.Add(nt);
                        if (nextIdx < ranked.Length)
                        {
                            backupHedge = Task.Delay(ComputeAdaptiveDohHedgeDelayMs(primaryInFlightUrl, domain), timerCts.Token);
                        }
                    }
                }
            }
            finally
            {
                if (allSpawned.Count > 0)
                {
                    DisposeCtsWhenDone(timerCts, allSpawned.ToArray());
                }
                else
                {
                    try { timerCts.Dispose(); } catch { }
                }
            }
            return null;
        }

        private static void InvalidateIpv6ConnectivityCache()
        {
            Volatile.Write(ref _ipv6CheckedExpiresAtTicks, 0);
            RefreshIpv6ConnectivityAsync();
        }

        internal static bool IsUsableGlobalIpv6Address(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetworkV6) return false;
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6Teredo) return false;
            byte[] b = ip.GetAddressBytes();
            // Public IPv6 global unicast starts with 2000::/3 (first nibble 2 or 3)
            if ((b[0] & 0xE0) != 0x20) return false;
            // Reject Teredo (2001:0000::/32) and 6to4 (2002::/16) tunnel prefixes
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) return false;
            if (b[0] == 0x20 && b[1] == 0x02) return false;
            return true;
        }

        /// <summary>
        /// Lock-free hot-path reader (&lt;10 ns). Never calls GetAllNetworkInterfaces() or blocks packet threads.
        /// Refresh runs strictly in the background via RefreshIpv6ConnectivityAsync().
        /// </summary>
        public static bool HasGlobalIpv6Connectivity()
        {
            int state = Volatile.Read(ref _ipv6ConnectivityState);
            long expiresAt = Volatile.Read(ref _ipv6CheckedExpiresAtTicks);
            long nowTicks = DateTime.UtcNow.Ticks;
            if (state < 0 || nowTicks >= expiresAt)
            {
                RefreshIpv6ConnectivityAsync();
            }
            return state == 1;
        }

        /// <summary>
        /// Returns true ONLY when the background probe confirmed no global IPv6 connectivity
        /// (_ipv6ConnectivityState == 0), never while unprobed (-1) or available (1).
        /// </summary>
        public static bool HasConfirmedNoGlobalIpv6()
        {
            return Volatile.Read(ref _ipv6ConnectivityState) == 0;
        }

        /// <summary>
        /// Synchronous &lt;2ms IPv6 capability pre-seed (zero network I/O):
        /// scans active non-tunnel NICs for any usable global unicast IPv6 address.
        /// If none exist, immediately sets _ipv6ConnectivityState = 0 so cold-start AAAA queries never leak.
        /// </summary>
        public static void SeedIpv6ConnectivityFast()
        {
            try
            {
                bool hasGlobalV6 = false;
                foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    try
                    {
                        if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                        if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback ||
                            ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Tunnel) continue;
                        string desc = ni.Description ?? "";
                        if (desc.IndexOf("Teredo", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            desc.IndexOf("6to4", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            desc.IndexOf("ISATAP", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                        var props = ni.GetIPProperties();
                        if (props == null || props.UnicastAddresses == null) continue;
                        foreach (var ua in props.UnicastAddresses)
                        {
                            if (ua != null && IsUsableGlobalIpv6Address(ua.Address))
                            {
                                hasGlobalV6 = true;
                                break;
                            }
                        }
                        if (hasGlobalV6) break;
                    }
                    catch { }
                }
                if (!hasGlobalV6)
                {
                    Volatile.Write(ref _ipv6ConnectivityState, 0);
                    Volatile.Write(ref _ipv6CheckedExpiresAtTicks, DateTime.UtcNow.Ticks + TimeSpan.FromSeconds(60).Ticks);
                }
            }
            catch { }
        }

        public static Task<bool> RefreshIpv6ConnectivityAsync()
        {
            if (Interlocked.CompareExchange(ref _ipv6RefreshInFlight, 1, 0) != 0)
            {
                return Task.FromResult(Volatile.Read(ref _ipv6ConnectivityState) == 1);
            }

            return Task.Run(async () =>
            {
                try
                {
                    Interlocked.Increment(ref _ipv6OsProbeCount);
                    int detected = 0;
                    try
                    {
                        foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                        {
                            if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                            if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback ||
                                ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Tunnel) continue;
                            string desc = ni.Description ?? "";
                            if (desc.IndexOf("Teredo", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                desc.IndexOf("6to4", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                desc.IndexOf("ISATAP", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                            var props = ni.GetIPProperties();
                            if (props.GatewayAddresses == null || props.GatewayAddresses.Count == 0) continue;
                            foreach (var ua in props.UnicastAddresses)
                            {
                                if (IsUsableGlobalIpv6Address(ua.Address))
                                {
                                    detected = 1;
                                    break;
                                }
                            }
                            if (detected == 1) break;
                        }
                    }
                    catch { }

                    if (detected == 1 && !(await ProbeRealIpv6ConnectivityAsync(250).ConfigureAwait(false)))
                    {
                        detected = 0;
                    }

                    Volatile.Write(ref _ipv6ConnectivityState, detected);
                    Volatile.Write(ref _ipv6CheckedExpiresAtTicks, DateTime.UtcNow.Ticks + TimeSpan.FromSeconds(60).Ticks);
                    return detected == 1;
                }
                finally
                {
                    Interlocked.Exchange(ref _ipv6RefreshInFlight, 0);
                }
            });
        }

        private static async Task<bool> ProbeRealIpv6ConnectivityAsync(int timeoutMs)
        {
            string[] probes = new string[] { "2606:4700:4700::1111", "2001:4860:4860::8888" };
            using (var cts = new CancellationTokenSource(timeoutMs))
            {
                var tasks = new List<Task<bool>>(probes.Length);
                for (int i = 0; i < probes.Length; i++)
                {
                    tasks.Add(ProbeSingleIpv6TargetAsync(probes[i], timeoutMs, cts.Token));
                }
                while (tasks.Count > 0)
                {
                    Task<bool> done = await Task.WhenAny(tasks).ConfigureAwait(false);
                    tasks.Remove(done);
                    try
                    {
                        if (await done.ConfigureAwait(false))
                        {
                            cts.Cancel();
                            return true;
                        }
                    }
                    catch { }
                }
            }
            return false;
        }

        private static async Task<bool> ProbeSingleIpv6TargetAsync(string ipStr, int timeoutMs, CancellationToken ct)
        {
            Socket s = null;
            ushort trackedPort = 0;
            try
            {
                if (ct.IsCancellationRequested) return false;
                IPAddress probeIp = IPAddress.Parse(ipStr);
                s = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
                if (WinDivertEngine.IsAnyInstanceRunning)
                {
                    PolymorphicStealthCodec.BindAndTrackBypassPort(s, out trackedPort);
                }
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, probeIp);
                using (ct.Register(() => { try { s?.Close(); } catch { } }))
                {
                    Task connTask = Task.Factory.FromAsync(
                        s.BeginConnect(probeIp, 443, null, null),
                        s.EndConnect);
                    Task delayTask = Task.Delay(timeoutMs, ct);
                    Task winner = await Task.WhenAny(connTask, delayTask).ConfigureAwait(false);
                    if (winner == connTask && !ct.IsCancellationRequested)
                    {
                        await connTask.ConfigureAwait(false);
                        return true;
                    }
                }
            }
            catch { }
            finally
            {
                try { s?.Close(); } catch { }
                if (trackedPort != 0) PolymorphicStealthCodec.ReleaseBypassOwnedPortMs(trackedPort, 800, 0u, 0);
            }
            return false;
        }

        internal static IPAddress[] MergeUniqueCandidateIps(IPAddress[] primary, IPAddress[] secondary, int maxCount = 8)
        {
            int cap = Math.Max(1, Math.Min(maxCount, 16));
            var merged = new List<IPAddress>(cap);
            if (primary != null)
            {
                for (int i = 0; i < primary.Length && merged.Count < cap; i++)
                {
                    if (primary[i] != null && !merged.Contains(primary[i]))
                        merged.Add(primary[i]);
                }
            }
            if (secondary != null)
            {
                for (int i = 0; i < secondary.Length && merged.Count < cap; i++)
                {
                    if (secondary[i] != null && !merged.Contains(secondary[i]))
                        merged.Add(secondary[i]);
                }
            }
            return merged.ToArray();
        }

        private static DohResolveOutcome MergeDohCandidateOutcomes(DohResolveOutcome primary, DohResolveOutcome secondary)
        {
            if (primary == null) return secondary;
            if (secondary == null || secondary.Addresses == null || secondary.Addresses.Length == 0) return primary;
            IPAddress[] merged = MergeUniqueCandidateIps(primary.Addresses, secondary.Addresses, 8);
            if (merged.Length <= (primary.Addresses != null ? primary.Addresses.Length : 0))
                return primary;
            return new DohResolveOutcome
            {
                Addresses = merged,
                Rcode = primary.Rcode,
                TtlSeconds = primary.TtlSeconds,
                Provider = primary.Provider
            };
        }

        private static bool IsNodataAResponse(byte[] wire, ushort qtype)
        {
            if (qtype != 1 || wire == null || wire.Length < 12) return false;
            if ((wire[3] & 0x0F) != 0) return false;
            int anCount = ((wire[6] & 0xFF) << 8) | (wire[7] & 0xFF);
            if (anCount == 0) return true;

            int qdCount = ((wire[4] & 0xFF) << 8) | (wire[5] & 0xFF);
            int pos = 12;
            for (int q = 0; q < qdCount; q++)
            {
                pos = SkipDnsNameForRanker(wire, pos);
                if (pos < 0 || pos + 4 > wire.Length) return false;
                pos += 4;
            }
            for (int a = 0; a < anCount; a++)
            {
                pos = SkipDnsNameForRanker(wire, pos);
                if (pos < 0 || pos + 10 > wire.Length) break;
                int rrType = ((wire[pos] & 0xFF) << 8) | (wire[pos + 1] & 0xFF);
                int rrClass = ((wire[pos + 2] & 0xFF) << 8) | (wire[pos + 3] & 0xFF);
                int rdLen = ((wire[pos + 8] & 0xFF) << 8) | (wire[pos + 9] & 0xFF);
                pos += 10;
                if (pos + rdLen > wire.Length) break;
                if (rrType == 1 && rrClass == 1 && rdLen == 4)
                    return false;
                pos += rdLen;
            }
            return true;
        }

        private static bool TrySynthesizeWireFromAddressCache(string clean, ushort qtype, WireCacheEntry expiredEntry, long nowTicks, out byte[] wireResponse)
        {
            wireResponse = null;
            if (qtype != 1 || string.IsNullOrEmpty(clean)) return false;
            IPAddress[] cachedIps;
            if (!AddressCache.TryGetValue(clean, out cachedIps) || cachedIps == null || cachedIps.Length == 0)
                return false;
            CacheEntry ce;
            if (!Cache.TryGetValue(clean, out ce) || ce == null || ce.IsNegative)
                return false;
            long wallNow = DateTime.UtcNow.Ticks;
            if ((wallNow - ce.ExpiresAtTicks) >= TimeSpan.FromSeconds(StaleGraceSeconds).Ticks)
                return false;

            byte[] qA = BuildDnsQueryWire(clean, 1);
            byte[] synth = BuildDnsARecordWire(qA, clean, cachedIps, (uint)StaleReplyWireTtlSeconds);
            if (synth == null) return false;
            synth = ReorderDnsWireARecordsByRtt(synth, clean);
            wireResponse = synth;
            Interlocked.Increment(ref _serveStaleHits);

            bool shouldRefresh = true;
            if (expiredEntry != null)
            {
                long prevAttempt = Interlocked.Read(ref expiredEntry.LastStaleRefreshAttemptTicks);
                if (prevAttempt != 0 && (nowTicks - prevAttempt) < TimeSpan.FromSeconds(10).Ticks)
                {
                    shouldRefresh = false;
                }
                else if (Interlocked.CompareExchange(ref expiredEntry.LastStaleRefreshAttemptTicks, nowTicks, prevAttempt) != prevAttempt)
                {
                    shouldRefresh = false;
                }
            }
            if (shouldRefresh)
            {
                long curEpoch = Interlocked.Read(ref _networkEpoch);
                string dedupKey = curEpoch + "|" + clean + "|1";
                if (InFlightBackgroundWireRefreshes.TryAdd(dedupKey, 1))
                {
                    TriggerBackgroundWireRefresh(clean, 1, qA, curEpoch, dedupKey);
                }
            }
            return true;
        }

        public static bool TryGetCachedDnsWire(string qname, ushort qtype, out byte[] wireResponse)
        {
            wireResponse = null;
            if (string.IsNullOrEmpty(qname)) return false;
            MarkDnsActivity();
            string clean = FastNormalizeHost(qname);
            string key = qtype == 1 ? (clean + "|1") : (clean + "|" + qtype);
            long nowTicks = NowUtcTicks();
            WireCacheEntry entry;
            if (!WireCache.TryGetValue(key, out entry) || entry == null)
            {
                return TrySynthesizeWireFromAddressCache(clean, qtype, null, nowTicks, out wireResponse);
            }

            byte[] cachedWire = entry.WireResponse;
            if (cachedWire == null || cachedWire.Length < 12)
            {
                return TrySynthesizeWireFromAddressCache(clean, qtype, entry, nowTicks, out wireResponse);
            }

            int rcode = cachedWire[3] & 0x0F;
            int anCount = ((cachedWire[6] & 0xFF) << 8) | (cachedWire[7] & 0xFF);
            bool isNodata = IsNodataAResponse(cachedWire, qtype);
            if (entry.ExpiresAtTicks > nowTicks)
            {
                wireResponse = cachedWire;
                if (rcode == 0 && qtype == 1 && anCount > 0)
                {
                    // Live zero-allocation re-rank if a newer POP RTT or RST/blackhole penalty arrived since caching (<5 us!)
                    byte[] ranked = ReorderDnsWireARecordsByRtt(wireResponse, clean);
                    if (!ReferenceEquals(ranked, wireResponse))
                    {
                        entry.WireResponse = ranked;
                        entry.StaleWireResponse = null;
                        wireResponse = ranked;
                    }
                }
                if (rcode == 0 && !isNodata && qtype != 64 && qtype != 65 &&
                    ShouldTriggerSwr(entry.CreatedAtTicks, entry.ExpiresAtTicks, nowTicks) &&
                    Interlocked.CompareExchange(ref entry.RefreshStarted, 1, 0) == 0)
                {
                    long curEpoch = Interlocked.Read(ref _networkEpoch);
                    string dedupKey = curEpoch + "|" + key;
                    if (InFlightBackgroundWireRefreshes.TryAdd(dedupKey, 1))
                    {
                        byte[] templateQ = BuildDnsQueryWire(clean, qtype);
                        TriggerBackgroundWireRefresh(clean, qtype, templateQ, curEpoch, dedupKey);
                    }
                }
                return true;
            }

            // Serve-Stale-While-Revalidate (StaleGraceSeconds = 300):
            // If a positive NOERROR entry expired < 300s ago, return cached wire packet immediately (<1ms)
            // with short 15s TTL clamped on wire while kicking off a deduplicated single-flight background refresh.
            long staleAgeTicks = nowTicks - entry.ExpiresAtTicks;
            if (rcode == 0 && !isNodata && qtype != 64 && qtype != 65 &&
                staleAgeTicks >= 0 && staleAgeTicks < TimeSpan.FromSeconds(StaleGraceSeconds).Ticks)
            {
                byte[] baseWire = cachedWire;
                if (qtype == 1)
                {
                    byte[] ranked = ReorderDnsWireARecordsByRtt(baseWire, clean);
                    if (!ReferenceEquals(ranked, baseWire))
                    {
                        entry.WireResponse = ranked;
                        entry.StaleWireResponse = null;
                        baseWire = ranked;
                    }
                }

                byte[] staleReply = entry.StaleWireResponse;
                if (staleReply == null)
                {
                    staleReply = ClampDnsWireResponseTtls(baseWire, StaleReplyWireTtlSeconds, StaleReplyWireTtlSeconds);
                    entry.StaleWireResponse = staleReply;
                }

                wireResponse = staleReply;
                Interlocked.Increment(ref _serveStaleHits);
                long curEpochStale = Interlocked.Read(ref _networkEpoch);
                if (qtype == 1 && IsClusterPinnedGgcHost(clean))
                {
                    TriggerGgcSiblingPreWarm(clean, curEpochStale);
                }

                long prevAttempt = Interlocked.Read(ref entry.LastStaleRefreshAttemptTicks);
                if ((prevAttempt == 0 || (nowTicks - prevAttempt) >= TimeSpan.FromSeconds(10).Ticks) &&
                    Interlocked.CompareExchange(ref entry.LastStaleRefreshAttemptTicks, nowTicks, prevAttempt) == prevAttempt)
                {
                    string dedupKey = curEpochStale + "|" + key;
                    if (InFlightBackgroundWireRefreshes.TryAdd(dedupKey, 1))
                    {
                        byte[] templateQ = BuildDnsQueryWire(clean, qtype);
                        TriggerBackgroundWireRefresh(clean, qtype, templateQ, curEpochStale, dedupKey);
                    }
                }
                return true;
            }

            if (rcode == 0 && !isNodata)
            {
                return TrySynthesizeWireFromAddressCache(clean, qtype, entry, nowTicks, out wireResponse);
            }
            return false;
        }

        private static int _wireCachePruning;

        private static void PruneWireCache(long nowTicks)
        {
            if (Interlocked.CompareExchange(ref _wireCachePruning, 1, 0) != 0)
                return;
            try
            {
                long staleGraceTicks = TimeSpan.FromSeconds(StaleGraceSeconds).Ticks;
                foreach (var kv in WireCache)
                {
                    WireCacheEntry e = kv.Value;
                    if (e == null)
                    {
                        WireCacheEntry removed;
                        WireCache.TryRemove(kv.Key, out removed);
                        continue;
                    }
                    bool allowStale = e.WireResponse != null && e.WireResponse.Length >= 12 &&
                        (e.WireResponse[3] & 0x0F) == 0 &&
                        !(kv.Key.EndsWith("|1", StringComparison.Ordinal) &&
                          IsNodataAResponse(e.WireResponse, 1));
                    long hardExpiryTicks = allowStale ? (e.ExpiresAtTicks + staleGraceTicks) : e.ExpiresAtTicks;
                    if (hardExpiryTicks <= nowTicks)
                    {
                        WireCacheEntry removed;
                        WireCache.TryRemove(kv.Key, out removed);
                    }
                }

                if (WireCache.Count > MaxWireCacheEntries)
                {
                    var snapshot = new List<KeyValuePair<string, long>>(WireCache.Count);
                    foreach (var kv in WireCache)
                    {
                        snapshot.Add(new KeyValuePair<string, long>(kv.Key, kv.Value.ExpiresAtTicks));
                    }
                    snapshot.Sort((a, b) => a.Value.CompareTo(b.Value));
                    int toRemove = Math.Min(snapshot.Count, Math.Max(0, WireCache.Count - PrunedWireCacheTarget));
                    for (int i = 0; i < toRemove; i++)
                    {
                        WireCacheEntry removed;
                        WireCache.TryRemove(snapshot[i].Key, out removed);
                    }
                }
            }
            finally
            {
                Interlocked.Exchange(ref _wireCachePruning, 0);
            }
        }

        private static void StoreWireCache(string qname, ushort qtype, byte[] wireResponse, int rawTtlSeconds = 120, long expectedEpoch = -1)
        {
            StoreWireCacheWithAuth(qname, qtype, wireResponse, rawTtlSeconds, expectedEpoch, false);
        }

        private static void StoreWireCacheWithAuth(string qname, ushort qtype, byte[] wireResponse, int rawTtlSeconds, long expectedEpoch, bool isAuthenticatedDoh)
        {
            if (expectedEpoch >= 0 && Interlocked.Read(ref _networkEpoch) != expectedEpoch) return;
            if (string.IsNullOrEmpty(qname) || wireResponse == null || wireResponse.Length < 12) return;
            string clean = FastNormalizeHost(qname);
            string key = qtype == 1 ? (clean + "|1") : (clean + "|" + qtype);
            long nowTicks = NowUtcTicks();
            if (WireCache.Count > MaxWireCacheEntries) PruneWireCache(nowTicks);

            int rcode = wireResponse[3] & 0x0F;
            bool isNodata = IsNodataAResponse(wireResponse, qtype);
            int ttlSec;
            if (rcode == 3)
            {
                int nxCap = isAuthenticatedDoh ? AuthenticatedNegativeCacheTtlSeconds : NxDomainNegativeCacheTtlSeconds;
                ttlSec = Math.Max(TransientNegativeCacheTtlSeconds, Math.Min(nxCap, rawTtlSeconds > 0 ? rawTtlSeconds : nxCap));
            }
            else if (isNodata)
            {
                ttlSec = EmptyANodataCacheTtlSeconds;
            }
            else if (rcode != 0)
            {
                ttlSec = TransientNegativeCacheTtlSeconds;
            }
            else
            {
                ttlSec = ClampTtlSeconds(clean, rawTtlSeconds);
            }
            WireCache[key] = new WireCacheEntry
            {
                WireResponse = wireResponse,
                StaleWireResponse = null,
                CreatedAtTicks = nowTicks,
                ExpiresAtTicks = nowTicks + TimeSpan.FromSeconds(ttlSec).Ticks,
                RefreshStarted = 0,
                LastStaleRefreshAttemptTicks = 0
            };
            if (rcode == 0 && qtype == 1 && !isNodata)
            {
                TriggerGgcSiblingPreWarm(clean, expectedEpoch);
                if (OnGgcIpResolved != null && IsGgcEventHost(clean))
                {
                    List<uint> ggcIps = ExtractPublicIpv4sFromDnsWire(wireResponse);
                    if (ggcIps != null)
                    {
                        for (int i = 0; i < ggcIps.Count; i++)
                        {
                            NotifyGgcIpv4Resolved(clean, ggcIps[i]);
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Resolves a raw RFC 1035 DNS wire query via parallel persistent keep-alive DoH + pooled DoH/DoT fallback
        /// (Comss/AdGuard/Cloudflare/Google/Yandex) with Stale-While-Revalidate cache hits.
        /// </summary>
        public static byte[] ResolveDnsPacketWire(byte[] queryWire, string qname, ushort qtype, int timeoutMs = 2000)
        {
            return ResolveDnsPacketWireAsync(queryWire, qname, qtype, timeoutMs).GetAwaiter().GetResult();
        }

        public static async Task<byte[]> ResolveDnsPacketWireAsync(byte[] queryWire, string qname, ushort qtype, int timeoutMs = 2000)
        {
            if (queryWire == null || queryWire.Length < 17 || string.IsNullOrEmpty(qname)) return null;
            MarkDnsActivity();

            long reqEpoch = Interlocked.Read(ref _networkEpoch);
            byte[] cached;
            if (TryGetCachedDnsWire(qname, qtype, out cached))
            {
                if (qtype == 1 && IsClusterPinnedGgcHost(qname))
                {
                    uint repDead, repHealthy;
                    byte[] rewritten = TryRewriteDeadGgcWireResponse(qname, cached, out repDead, out repHealthy);
                    if (rewritten != null) return rewritten;
                }
                return cached;
            }

            // Prevent IPv6 AAAA stalls on IPv4-only networks (ONLY after probe confirms IPv6 == 0, never during cold-start -1!)
            // AND suppress HTTPS (QTYPE 65) & SVCB (QTYPE 64) strictly for TSPU-throttled/blocked domains.
            if (qtype == 28)
            {
                if (Volatile.Read(ref _ipv6ConnectivityState) == -1)
                {
                    SeedIpv6ConnectivityFast();
                }
                bool hasV6 = HasGlobalIpv6Connectivity();
                if (!hasV6 && Volatile.Read(ref _ipv6ConnectivityState) == 0)
                {
                    byte[] emptyNoErr = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(queryWire, 0, queryWire.Length);
                    if (emptyNoErr != null)
                    {
                        StoreWireCache(qname, qtype, emptyNoErr, 60, reqEpoch);
                        return emptyNoErr;
                    }
                }
            }
            else if ((qtype == 65 || qtype == 64) && ShouldStripSvcbHttpsRecord(qname))
            {
                byte[] emptyNoErr = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(queryWire, 0, queryWire.Length);
                if (emptyNoErr != null)
                {
                    StoreWireCache(qname, qtype, emptyNoErr, 180, reqEpoch);
                    return emptyNoErr;
                }
            }

            // For A records on Meta or Telegram web/API domains, synthesize DNS wire from TCP-reachability-verified ResolveAsync()
            bool isTelegramWeb = IsTelegramWebDomain(qname);
            if (qtype == 1 && (IsMetaDomain(qname) || isTelegramWeb))
            {
                IPAddress[] ips = await ResolveAsync(qname, timeoutMs).ConfigureAwait(false);
                if (ips != null && ips.Length > 0)
                {
                    int wireTtl = ClampWireReplyTtlSeconds(WireReplyMaxTtlSeconds);
                    byte[] synth = BuildDnsARecordWire(queryWire, qname, ips, (uint)wireTtl);
                    if (synth != null)
                    {
                        StoreWireCache(qname, qtype, synth, ClampTtlSeconds(qname, 120), reqEpoch);
                        return synth;
                    }
                }
            }

            byte[] resolvedWire = await ResolveWireUncachedCoalescedAsync(queryWire, qname, qtype, timeoutMs, reqEpoch).ConfigureAwait(false);
            if (resolvedWire != null && qtype == 1 && IsClusterPinnedGgcHost(qname))
            {
                uint repDead, repHealthy;
                byte[] rewritten = TryRewriteDeadGgcWireResponse(qname, resolvedWire, out repDead, out repHealthy);
                if (rewritten != null) return rewritten;
            }
            return resolvedWire;
        }

        private static async Task<IPAddress[]> ResolveAsync(string hostname, int timeoutMs = 2500)
        {
            if (string.IsNullOrWhiteSpace(hostname)) return new IPAddress[0];
            MarkDnsActivity();
            string clean = hostname.Trim().TrimEnd('.');
            if (clean.StartsWith("[") && clean.EndsWith("]") && clean.Length > 2)
                clean = clean.Substring(1, clean.Length - 2);
            if (string.Equals(clean, "localhost", StringComparison.OrdinalIgnoreCase))
                return new IPAddress[] { IPAddress.Loopback };
            IPAddress literal;
            if (IPAddress.TryParse(clean, out literal))
                return new IPAddress[] { literal };

            long reqEpoch = Interlocked.Read(ref _networkEpoch);
            long nowTicks = DateTime.UtcNow.Ticks;
            IPAddress[] staleFallback = null;
            CacheEntry cached;
            if (Cache.TryGetValue(clean, out cached))
            {
                if (cached.ExpiresAtTicks > nowTicks)
                {
                    if (cached.IsNegative) return new IPAddress[0];
                    if (cached.Addresses != null && cached.Addresses.Length > 0)
                    {
                        if (ShouldTriggerSwr(cached.CreatedAtTicks, cached.ExpiresAtTicks, nowTicks) &&
                            Interlocked.CompareExchange(ref cached.RefreshStarted, 1, 0) == 0)
                        {
                            TriggerBackgroundHostRefresh(clean, reqEpoch);
                        }
                        return cached.Addresses;
                    }
                }
                else if (!cached.IsNegative && cached.Addresses != null && cached.Addresses.Length > 0)
                {
                    staleFallback = cached.Addresses;
                }
            }

            var sw = Stopwatch.StartNew();
            DohResolveOutcome resolveOutcome = await ResolveHostUncachedAsync(clean, timeoutMs, true).ConfigureAwait(false);
            sw.Stop();

            if (resolveOutcome != null && resolveOutcome.Rcode == 3)
            {
                StoreNegativeCache(clean, Math.Max(TransientNegativeCacheTtlSeconds, Math.Min(NxDomainNegativeCacheTtlSeconds, resolveOutcome.TtlSeconds > 0 ? resolveOutcome.TtlSeconds : NxDomainNegativeCacheTtlSeconds)), reqEpoch, true);
                return new IPAddress[0];
            }
            if (resolveOutcome != null && resolveOutcome.Addresses != null && resolveOutcome.Addresses.Length > 0)
            {
                IPAddress[] resolved = EnrichSpecialAnycastEdges(clean, resolveOutcome.Addresses);
                StoreInCache(clean, resolved, resolveOutcome.Provider ?? _lastActiveProvider, (int)sw.ElapsedMilliseconds, resolveOutcome.TtlSeconds, reqEpoch);
                return resolved;
            }
            IPAddress[] emergency = EnrichSpecialAnycastEdges(clean, new IPAddress[0]);
            if (emergency.Length > 0) return emergency;
            return staleFallback ?? new IPAddress[0];
        }

        private static async Task<byte[]> ResolveWireUncachedCoalescedAsync(byte[] queryWire, string qname, ushort qtype, int timeoutMs, long reqEpoch)
        {
            string clean = qname.Trim().TrimEnd('.').ToLowerInvariant();
            string flightKey = reqEpoch + "|" + clean + "|" + qtype;
            byte[] templateQuery = new byte[queryWire.Length];
            Buffer.BlockCopy(queryWire, 0, templateQuery, 0, queryWire.Length);
            templateQuery[0] = 0;
            templateQuery[1] = 0;
            int sharedBudgetMs = Math.Max(timeoutMs, 1800);

            var lazyTask = new Lazy<Task<byte[]>>(() => ResolveWireUncachedCoalescedInnerAsync(templateQuery, clean, qtype, sharedBudgetMs, reqEpoch, flightKey));
            Lazy<Task<byte[]>> existing = InFlightWireQueries.GetOrAdd(flightKey, lazyTask);
            try
            {
                Task<byte[]> t = existing.Value;
                Task waitCap = Task.Delay(timeoutMs);
                if (await Task.WhenAny(t, waitCap).ConfigureAwait(false) == t && !t.IsFaulted)
                {
                    return await t.ConfigureAwait(false);
                }
            }
            catch { }
            return null;
        }

        private static async Task<byte[]> ResolveWireUncachedCoalescedInnerAsync(
            byte[] templateQuery, string clean, ushort qtype, int sharedBudgetMs, long reqEpoch, string flightKey)
        {
            try
            {
                return await ResolveWireUncachedAsync(templateQuery, clean, qtype, sharedBudgetMs, reqEpoch).ConfigureAwait(false);
            }
            finally
            {
                Lazy<Task<byte[]>> removed;
                InFlightWireQueries.TryRemove(flightKey, out removed);
            }
        }

        private struct WireQueryResult
        {
            public byte[] Wire;
            public string Provider;
        }

        private static async Task<byte[]> ResolveWireUncachedAsync(byte[] queryWire, string qname, ushort qtype, int timeoutMs, long reqEpoch)
        {
            byte[] normalizedQuery = new byte[queryWire.Length];
            Buffer.BlockCopy(queryWire, 0, normalizedQuery, 0, queryWire.Length);
            normalizedQuery[0] = 0;
            normalizedQuery[1] = 0;

            bool preferGoogleEcs = ShouldPreferGoogleEcs(qname);
            bool clusterPinnedGgc = IsClusterPinnedGgcHost(qname);
            bool ecsSensitive = IsTrueEcsDivergentHost(qname);
            IspTopologyProfile wireProf = IspStrategyCore.ActiveProfile;
            bool isWirePoisonProne = (wireProf != null && wireProf.HasDnsPoisoning &&
                    !PacketDesyncCodec.IsPureDomesticDomain(qname) && !PacketDesyncCodec.IsLocalOnlyHostname(qname)) ||
                IsKnownPoisonedDomain(qname) ||
                IsDynamicPoisonedOrBlockedDomain(qname) ||
                NeedsDohOverride(qname);
            var sw = Stopwatch.StartNew();
            int raceBudgetMs = Math.Min(timeoutMs, 1300);
            byte[] rawReply = null;
            string winningProvider = null;
            bool replyIsAuthenticated = false;
            WireQueryResult deferredPlaintextWireOk = default(WireQueryResult);
            WireQueryResult deferredPlaintextWireNx = default(WireQueryResult);

            var raceCts = new CancellationTokenSource(raceBudgetMs);
            CancellationToken ct = raceCts.Token;
            Endpoint[] wave1Tried = null;
            Task<WireQueryResult> poolTask = QueryRawWireDohPoolAsync(normalizedQuery, qname, qtype, preferGoogleEcs, clusterPinnedGgc, raceBudgetMs, ct);
            int rawTlsDelayMs = ComputeRawTlsFallbackDelayMs(ecsSensitive);
            Task<WireQueryResult> wave1Task = Task.Run(async () =>
            {
                if (rawTlsDelayMs > 0)
                {
                    try
                    {
                        Task delay = Task.Delay(rawTlsDelayMs, ct);
                        await Task.WhenAny(delay, poolTask).ConfigureAwait(false);
                    }
                    catch { return default(WireQueryResult); }
                }
                if (ct.IsCancellationRequested) return default(WireQueryResult);
                if (poolTask.IsCompleted && !poolTask.IsFaulted && !poolTask.IsCanceled)
                {
                    byte[] pr = poolTask.Result.Wire;
                    if (IsAcceptableDnsWireReply(pr, qname, qtype, true) && (pr[3] & 0x0F) == 0 &&
                        !IsEmptyAReplyWire(pr, qtype))
                    {
                        return default(WireQueryResult);
                    }
                }
                // Live healthy endpoints only (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, Yandex DoT 77.88.8.8); dead 94.140.14.140 / 9.9.9.9 stay in backupTop
                Endpoint[] waveCandidates = ecsSensitive
                    ? new Endpoint[] { Endpoints[1], Endpoints[6], Endpoints[4], Endpoints[0], Endpoints[5] }
                    : new Endpoint[] { Endpoints[0], Endpoints[5], Endpoints[4], Endpoints[1], Endpoints[6] };
                Endpoint[] primaryTop = SelectRankedEndpoints(waveCandidates, 3);
                Volatile.Write(ref wave1Tried, primaryTop);
                return await RaceEncryptedWireEndpointsAsync(normalizedQuery, qname, qtype,
                    primaryTop,
                    Math.Max(450, raceBudgetMs - rawTlsDelayMs), ct).ConfigureAwait(false);
            });

            Task<WireQueryResult> publicUdpTask = Task.Run(async () =>
            {
                try { await Task.Delay(180, ct).ConfigureAwait(false); }
                catch { return default(WireQueryResult); }
                if (ct.IsCancellationRequested) return default(WireQueryResult);
                byte[] udpWire = await QueryPublicUdpDnsWireAsync(normalizedQuery, Math.Max(400, raceBudgetMs - 180), ct, ecsSensitive).ConfigureAwait(false);
                return new WireQueryResult { Wire = udpWire, Provider = udpWire != null ? "Public UDP:53 DNS" : null };
            });

            var tasks = new List<Task<WireQueryResult>>(3) { poolTask, wave1Task, publicUdpTask };
            DisposeCtsWhenDone(raceCts, tasks.ToArray());
            WireQueryResult deferredEncryptedWireNx = default(WireQueryResult);
            WireQueryResult deferredEmptyWireA = default(WireQueryResult);
            while (tasks.Count > 0)
            {
                Task<WireQueryResult> done = await Task.WhenAny(tasks).ConfigureAwait(false);
                tasks.Remove(done);
                try
                {
                    WireQueryResult res = await done.ConfigureAwait(false);
                    byte[] candidate = res.Wire;
                    bool isAuthTask = (done == poolTask || done == wave1Task) && IsPrimaryUnfilteredDohUrl(res.Provider);
                    if (!IsAcceptableDnsWireReply(candidate, qname, qtype, isAuthTask)) continue;

                    int candRcode = candidate[3] & 0x0F;
                    bool encryptedStillPending = tasks.Contains(poolTask) || tasks.Contains(wave1Task);
                    bool candEmptyA = (candRcode == 0 && IsEmptyAReplyWire(candidate, qtype));
                    if (done == publicUdpTask)
                    {
                        if (candRcode == 3)
                        {
                            // NEVER let plaintext UDP:53 NXDOMAIN cancel in-flight encrypted DoH!
                            deferredPlaintextWireNx = res;
                            continue;
                        }
                        if (candEmptyA)
                        {
                            if (deferredEmptyWireA.Wire == null) deferredEmptyWireA = res;
                            if (tasks.Count > 0) continue;
                            // All primary tasks finished with only empty-A -> fall through to non-ECS backup rescue!
                            break;
                        }
                        if (encryptedStillPending && isWirePoisonProne)
                        {
                            deferredPlaintextWireOk = res;
                            continue;
                        }
                    }
                    else if (candEmptyA)
                    {
                        // Defer empty-A (CNAME-only or AN=0 NODATA) behind ALL remaining tasks (encrypted + 1.1.1.1 UDP)
                        // AND retain for non-ECS backup rescue instead of returning immediately!
                        if (deferredEmptyWireA.Wire == null || isAuthTask)
                            deferredEmptyWireA = res;
                        if (tasks.Count > 0) continue;
                        // All primary tasks finished with only empty-A -> fall through to non-ECS backup rescue!
                        break;
                    }
                    else if (candRcode == 3 && encryptedStillPending)
                    {
                        // Defer NXDOMAIN behind clean unfiltered DoH answers still in flight
                        deferredEncryptedWireNx = res;
                        continue;
                    }

                    rawReply = candidate;
                    winningProvider = res.Provider;
                    replyIsAuthenticated = isAuthTask;
                    try { raceCts.Cancel(); } catch { }
                    break;
                }
                catch { }
            }
            try { raceCts.Cancel(); } catch { }

            if (rawReply == null || rawReply.Length < 12)
            {
                int remMs = Math.Max(450, timeoutMs - (int)sw.ElapsedMilliseconds);
                Endpoint[] backupTop;
                if (deferredEmptyWireA.Wire != null && qtype == 1)
                {
                    // Primary race returned only empty-A (e.g. Google ECS for tr.rbxcdn.com / trns1.rbxcdn.com):
                    // guarantee non-ECS Cloudflare endpoints (1.1.1.1 / 1.0.0.1) are explicitly probed in backup!
                    Endpoint[] nonEcsRescue = new Endpoint[] { Endpoints[0], Endpoints[5], Endpoints[4] };
                    backupTop = SelectRankedEndpoints(nonEcsRescue, nonEcsRescue.Length);
                    remMs = Math.Max(remMs, 950);
                }
                else
                {
                    Endpoint[] waveSet = ecsSensitive
                        ? new Endpoint[] { Endpoints[1], Endpoints[6], Endpoints[4], Endpoints[0], Endpoints[5] }
                        : new Endpoint[] { Endpoints[0], Endpoints[5], Endpoints[4], Endpoints[1], Endpoints[6] };
                    // Filter healthy fresh backups first (excluding cooled-down 94.140.14.140 / 9.9.9.9) and always mix in >=1 healthy live waveSet fallback!
                    Endpoint[] freshBackups = new Endpoint[] { Endpoints[8], Endpoints[2], Endpoints[3], Endpoints[7] };
                    backupTop = SelectHealthyBackupEndpoints(freshBackups, waveSet, 3, Volatile.Read(ref wave1Tried));
                }
                WireQueryResult backupRes = await RaceEncryptedWireEndpointsAsync(normalizedQuery, qname, qtype,
                    backupTop, remMs, CancellationToken.None).ConfigureAwait(false);
                if (backupRes.Wire != null && backupRes.Wire.Length >= 12 && !IsEmptyAReplyWire(backupRes.Wire, qtype))
                {
                    rawReply = backupRes.Wire;
                    winningProvider = backupRes.Provider;
                    replyIsAuthenticated = IsPrimaryUnfilteredDohUrl(backupRes.Provider);
                }
                else if (backupRes.Wire != null && backupRes.Wire.Length >= 12 && deferredEmptyWireA.Wire == null)
                {
                    rawReply = backupRes.Wire;
                    winningProvider = backupRes.Provider;
                    replyIsAuthenticated = IsPrimaryUnfilteredDohUrl(backupRes.Provider);
                }
            }

            if ((rawReply == null || rawReply.Length < 12) && deferredPlaintextWireOk.Wire != null &&
                !IsEmptyAReplyWire(deferredPlaintextWireOk.Wire, qtype))
            {
                rawReply = deferredPlaintextWireOk.Wire;
                winningProvider = deferredPlaintextWireOk.Provider;
                replyIsAuthenticated = false;
            }
            else if ((rawReply == null || rawReply.Length < 12) && deferredEmptyWireA.Wire != null)
            {
                rawReply = deferredEmptyWireA.Wire;
                winningProvider = deferredEmptyWireA.Provider;
                replyIsAuthenticated = IsPrimaryUnfilteredDohUrl(deferredEmptyWireA.Provider);
            }
            else if ((rawReply == null || rawReply.Length < 12) && deferredEncryptedWireNx.Wire != null)
            {
                rawReply = deferredEncryptedWireNx.Wire;
                winningProvider = deferredEncryptedWireNx.Provider;
                replyIsAuthenticated = IsPrimaryUnfilteredDohUrl(deferredEncryptedWireNx.Provider);
            }
            else if ((rawReply == null || rawReply.Length < 12) && deferredPlaintextWireNx.Wire != null)
            {
                rawReply = deferredPlaintextWireNx.Wire;
                winningProvider = deferredPlaintextWireNx.Provider;
                replyIsAuthenticated = false;
            }

            if (rawReply != null && rawReply.Length >= 12)
            {
                if (!IsAcceptableDnsWireReply(rawReply, qname, qtype, replyIsAuthenticated))
                    return null;

                IPAddress[] wireIps;
                int rcode;
                int recordTtl;
                TryParseDnsResponseWire(rawReply, out wireIps, out rcode, out recordTtl);

                if (rcode == 3)
                {
                    if (replyIsAuthenticated)
                    {
                        int negTtl = AuthenticatedNegativeCacheTtlSeconds;
                        rawReply = ClampDnsWireResponseTtls(rawReply, WireReplyMinTtlSeconds, negTtl);
                        StoreWireCacheWithAuth(qname, qtype, rawReply, negTtl, reqEpoch, true);
                    }
                    // NEVER cache poisoned unauthenticated UDP/53 or filtered NXDOMAIN!
                    return rawReply;
                }

                if (rcode == 0)
                {
                    string cleanNorm = FastNormalizeHost(qname);
                    if (qtype == 1)
                    {
                        rawReply = ReorderDnsWireARecordsByRtt(rawReply, cleanNorm);
                    }
                    IPAddress[] parsed = FilterPublicUnicastIps(wireIps);
                    if (qtype == 1 && parsed.Length == 0)
                    {
                        if (replyIsAuthenticated && wireIps.Length == 0)
                        {
                            int emptyTtl = EmptyANodataCacheTtlSeconds;
                            rawReply = ClampDnsWireResponseTtls(rawReply, emptyTtl, emptyTtl);
                            StoreWireCacheWithAuth(qname, qtype, rawReply, emptyTtl, reqEpoch, true);
                            return rawReply;
                        }
                        return null;
                    }
                    if (parsed.Length > 0)
                    {
                        if (qtype == 1)
                        {
                            IPAddress[] rankedIps = SortCandidatesByReachabilityCache(new List<IPAddress>(parsed), cleanNorm);
                            string resolvedProvider = !string.IsNullOrEmpty(winningProvider)
                                ? winningProvider
                                : (ecsSensitive ? "Google DoH ECS (8.8.8.8)" : _lastActiveProvider);
                            if (!string.IsNullOrEmpty(resolvedProvider))
                            {
                                _lastActiveProvider = resolvedProvider;
                            }
                            StoreInCache(cleanNorm, rankedIps,
                                resolvedProvider, (int)sw.ElapsedMilliseconds, recordTtl, reqEpoch);
                            if (parsed.Length > 1)
                            {
                                TriggerAsyncPopRttProbeForWire(cleanNorm, parsed);
                            }
                        }
                        else if (qtype == 28)
                        {
                            TrackBypassTargetIps(cleanNorm, parsed);
                        }
                    }
                }
                int wireMaxTtl = IsClusterPinnedGgcHost(qname) ? GgcWireReplyMaxTtlSeconds : WireReplyMaxTtlSeconds;
                rawReply = ClampDnsWireResponseTtls(rawReply, WireReplyMinTtlSeconds, wireMaxTtl);
                StoreWireCacheWithAuth(qname, qtype, rawReply, recordTtl, reqEpoch, replyIsAuthenticated);
                return rawReply;
            }

            return null;
        }

        private static bool IsAcceptableDnsWireReply(byte[] body, string qname = null, ushort qtype = 0)
        {
            return IsAcceptableDnsWireReply(body, qname, qtype, false);
        }

        private static bool IsAcceptableDnsWireReply(byte[] body, string qname, ushort qtype, bool allowAuthenticatedNodata)
        {
            if (body == null || body.Length < 12) return false;
            int rcode = body[3] & 0x0F;
            if (rcode != 0 && rcode != 3) return false;
            if (rcode == 0 && !string.IsNullOrEmpty(qname))
            {
                if (PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(body, 0, body.Length, qname))
                {
                    MarkDynamicPoisonedDomain(qname);
                    return false;
                }
                if (qtype == 1)
                {
                    int anCount = ((body[6] & 0xFF) << 8) | (body[7] & 0xFF);
                    if (anCount == 0)
                    {
                        return allowAuthenticatedNodata;
                    }
                    IPAddress[] ips;
                    int parsedRcode;
                    int ttl;
                    TryParseDnsResponseWire(body, out ips, out parsedRcode, out ttl);
                    if (parsedRcode != 0) return false;
                    IPAddress[] valid = FilterPublicUnicastIps(ips);
                    if (valid.Length == 0)
                    {
                        // Accept CNAME-only / zero-address NODATA from authenticated unfiltered DoH; reject private/bogon IPs!
                        return allowAuthenticatedNodata && ips.Length == 0;
                    }
                }
            }
            return true;
        }

        private static bool IsPrimaryUnfilteredDohUrl(string url)
        {
            return !string.IsNullOrEmpty(url) &&
                   (url.IndexOf("1.1.1.1", StringComparison.Ordinal) >= 0 ||
                    url.IndexOf("8.8.8.8", StringComparison.Ordinal) >= 0 ||
                    url.IndexOf("8.8.4.4", StringComparison.Ordinal) >= 0 ||
                    url.IndexOf("1.0.0.1", StringComparison.Ordinal) >= 0);
        }

        private static bool IsNonEcsCloudflareDohUrl(string url)
        {
            return !string.IsNullOrEmpty(url) &&
                   (url.IndexOf("1.1.1.1", StringComparison.Ordinal) >= 0 ||
                    url.IndexOf("1.0.0.1", StringComparison.Ordinal) >= 0);
        }

        internal static bool IsEmptyAReplyWire(byte[] wire, ushort qtype)
        {
            if (qtype != 1 || wire == null || wire.Length < 12) return false;
            if ((wire[3] & 0x0F) != 0) return false;
            int anCount = ((wire[6] & 0xFF) << 8) | (wire[7] & 0xFF);
            if (anCount <= 0) return true;
            List<uint> ips = ExtractPublicIpv4sFromDnsWire(wire);
            return ips == null || ips.Count == 0;
        }

        private static bool IsEmptyACnameOnlyReply(byte[] wire, ushort qtype)
        {
            return IsEmptyAReplyWire(wire, qtype);
        }

        private static bool AreAllWireIpv4sDeadOrBlackholed(byte[] wire, string qname)
        {
            if (wire == null || wire.Length < 12) return false;
            List<uint> ips = ExtractPublicIpv4sFromDnsWire(wire);
            if (ips == null || ips.Count == 0) return false;
            for (int i = 0; i < ips.Count; i++)
            {
                uint v4 = ips[i];
                if (!IsGgcSiblingKnownDead(v4) && !IspStrategyCore.IsBlackholedTcp443Ip(v4, qname, false))
                    return false;
            }
            return true;
        }

        private static async Task<WireQueryResult> QueryRawWireDohPoolAsync(byte[] normalizedQuery, string qname, ushort qtype, bool preferGoogleEcs, bool clusterPinnedGgc, int timeoutMs, CancellationToken outerCt)
        {
            try
            {
                var timerCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
                timerCts.CancelAfter(timeoutMs);
                var allSpawned = new List<Task>(4);
                try
                {
                    Task deadlineTask = Task.Delay(timeoutMs, timerCts.Token);
                    bool trueEcsHost = preferGoogleEcs && IsTrueEcsDivergentHost(qname);
                    if (trueEcsHost)
                    {
                        string[] gRanked = SelectRankedUrls(GoogleEcsDohUrls, 2);
                        string[] fRanked = SelectRankedUrls(FallbackDohUrls, 3);
                        if (gRanked.Length == 0) return default(WireQueryResult);

                        string primaryGoogle = gRanked[0];
                        string hedgedGoogle = gRanked.Length > 1 ? gRanked[1] : null;
                        string fallbackUrl = null;
                        for (int i = 0; i < fRanked.Length; i++)
                        {
                            if (!string.Equals(fRanked[i], primaryGoogle, StringComparison.OrdinalIgnoreCase) &&
                                !string.Equals(fRanked[i], hedgedGoogle, StringComparison.OrdinalIgnoreCase))
                            {
                                fallbackUrl = fRanked[i];
                                break;
                            }
                        }

                        // Single-primary Google ECS + adaptive hedge (never aborts in-flight HTTP keep-alive sockets!)
                        Task<WireQueryResult> g1 = QuerySingleDohRawWireAsync(primaryGoogle, normalizedQuery, timerCts.Token, qname, qtype);
                        var googleTasks = new HashSet<Task<WireQueryResult>> { g1 };
                        var pending = new List<Task>(4) { g1 };
                        allSpawned.Add(g1);

                        bool hedgeLaunched = (hedgedGoogle == null && fallbackUrl == null);
                        Task hedgeDeadline = !hedgeLaunched
                            ? Task.Delay(ComputeAdaptiveDohHedgeDelayMs(primaryGoogle, qname), timerCts.Token)
                            : null;
                        WireQueryResult fallbackReply = default(WireQueryResult);
                        WireQueryResult deferredNx = default(WireQueryResult);
                        Task graceDeadline = null;

                        while (pending.Count > 0)
                        {
                            var waitList = new List<Task>(pending.Count + 3);
                            waitList.AddRange(pending);
                            if (hedgeDeadline != null) waitList.Add(hedgeDeadline);
                            if (graceDeadline != null) waitList.Add(graceDeadline);
                            waitList.Add(deadlineTask);

                            Task done = await Task.WhenAny(waitList).ConfigureAwait(false);
                            if (done == deadlineTask)
                            {
                                return fallbackReply.Wire != null ? fallbackReply : deferredNx;
                            }
                            if (hedgeDeadline != null && done == hedgeDeadline)
                            {
                                hedgeDeadline = null;
                                if (!hedgeLaunched)
                                {
                                    hedgeLaunched = true;
                                    if (hedgedGoogle != null)
                                    {
                                        Task<WireQueryResult> g2 = QuerySingleDohRawWireAsync(hedgedGoogle, normalizedQuery, timerCts.Token, qname, qtype);
                                        googleTasks.Add(g2);
                                        pending.Add(g2);
                                        allSpawned.Add(g2);
                                    }
                                    if (fallbackUrl != null)
                                    {
                                        Task<WireQueryResult> f1 = QuerySingleDohRawWireAsync(fallbackUrl, normalizedQuery, timerCts.Token, qname, qtype);
                                        pending.Add(f1);
                                        allSpawned.Add(f1);
                                    }
                                }
                                continue;
                            }
                            if (graceDeadline != null && done == graceDeadline)
                            {
                                try { timerCts.Cancel(); } catch { }
                                return fallbackReply.Wire != null ? fallbackReply : deferredNx;
                            }

                            pending.Remove(done);
                            var wireTask = (Task<WireQueryResult>)done;
                            bool isGoogle = googleTasks.Remove(wireTask);
                            WireQueryResult res = default(WireQueryResult);
                            try { res = await wireTask.ConfigureAwait(false); } catch { }

                            if (IsAcceptableDnsWireReply(res.Wire, qname, qtype, true))
                            {
                                int bRcode = res.Wire[3] & 0x0F;
                                bool emptyCnameA = (bRcode == 0 && IsEmptyACnameOnlyReply(res.Wire, qtype));
                                if (emptyCnameA)
                                {
                                    // Geo-DNS empty A reply (CNAME-only or AN=0 NODATA, e.g. tr.rbxcdn.com / trns1.rbxcdn.com from Google ECS):
                                    // defer it and immediately launch non-ECS Cloudflare fallback(s) in parallel!
                                    if (deferredNx.Wire == null) deferredNx = res;
                                    if (!hedgeLaunched)
                                    {
                                        hedgeLaunched = true;
                                        hedgeDeadline = null;
                                        var launchedUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                                        if (fallbackUrl != null && launchedUrls.Add(fallbackUrl))
                                        {
                                            Task<WireQueryResult> fCname = QuerySingleDohRawWireAsync(fallbackUrl, normalizedQuery, timerCts.Token, qname, qtype);
                                            pending.Add(fCname);
                                            allSpawned.Add(fCname);
                                        }
                                        for (int fi = 0; fi < fRanked.Length; fi++)
                                        {
                                            string cfUrl = fRanked[fi];
                                            if (IsNonEcsCloudflareDohUrl(cfUrl) && launchedUrls.Add(cfUrl))
                                            {
                                                Task<WireQueryResult> fCf = QuerySingleDohRawWireAsync(cfUrl, normalizedQuery, timerCts.Token, qname, qtype);
                                                pending.Add(fCf);
                                                allSpawned.Add(fCf);
                                            }
                                        }
                                        if (hedgedGoogle != null && launchedUrls.Add(hedgedGoogle))
                                        {
                                            Task<WireQueryResult> gCname = QuerySingleDohRawWireAsync(hedgedGoogle, normalizedQuery, timerCts.Token, qname, qtype);
                                            googleTasks.Add(gCname);
                                            pending.Add(gCname);
                                            allSpawned.Add(gCname);
                                        }
                                    }
                                    if (fallbackReply.Wire != null && !IsEmptyAReplyWire(fallbackReply.Wire, qtype))
                                    {
                                        try { timerCts.Cancel(); } catch { }
                                        return fallbackReply;
                                    }
                                    if (pending.Count > 0)
                                    {
                                        continue;
                                    }
                                    break;
                                }
                                if (bRcode == 3 && !isGoogle && (googleTasks.Count > 0 || !hedgeLaunched))
                                {
                                    deferredNx = res;
                                    continue;
                                }
                                if (isGoogle || googleTasks.Count == 0)
                                {
                                    if (bRcode == 3 && !isGoogle && pending.Count > 0)
                                    {
                                        deferredNx = res;
                                        continue;
                                    }
                                    // For cluster-pinned rr*---sn-* GGCs, if Google ECS returned only dead/blackholed IPs,
                                    // prefer a healthy no-ECS fallback reply (or wait for in-flight fallback) instead of locking onto a dead node.
                                    if (clusterPinnedGgc && bRcode == 0 && qtype == 1 &&
                                        AreAllWireIpv4sDeadOrBlackholed(res.Wire, qname))
                                    {
                                        if (fallbackReply.Wire != null && !AreAllWireIpv4sDeadOrBlackholed(fallbackReply.Wire, qname))
                                        {
                                            try { timerCts.Cancel(); } catch { }
                                            return fallbackReply;
                                        }
                                        if (fallbackReply.Wire == null)
                                        {
                                            fallbackReply = res;
                                        }
                                        if (pending.Count > 0 || !hedgeLaunched)
                                        {
                                            continue;
                                        }
                                    }
                                    try { timerCts.Cancel(); } catch { }
                                    return res;
                                }
                                if (fallbackReply.Wire == null)
                                {
                                    fallbackReply = res;
                                    int graceMs = Math.Min(40, Math.Max(25, timeoutMs / 5));
                                    graceDeadline = Task.Delay(graceMs, timerCts.Token);
                                }
                            }
                            else if (!hedgeLaunched && googleTasks.Count == 0)
                            {
                                // Primary Google ECS failed early -> launch backup Google + fallback immediately!
                                hedgeLaunched = true;
                                hedgeDeadline = null;
                                if (hedgedGoogle != null)
                                {
                                    Task<WireQueryResult> g2 = QuerySingleDohRawWireAsync(hedgedGoogle, normalizedQuery, timerCts.Token, qname, qtype);
                                    googleTasks.Add(g2);
                                    pending.Add(g2);
                                    allSpawned.Add(g2);
                                }
                                if (fallbackUrl != null)
                                {
                                    Task<WireQueryResult> f1 = QuerySingleDohRawWireAsync(fallbackUrl, normalizedQuery, timerCts.Token, qname, qtype);
                                    pending.Add(f1);
                                    allSpawned.Add(f1);
                                }
                            }
                            else if (fallbackReply.Wire != null && googleTasks.Count == 0 && hedgeLaunched)
                            {
                                try { timerCts.Cancel(); } catch { }
                                return fallbackReply;
                            }
                        }
                        return fallbackReply.Wire != null ? fallbackReply : deferredNx;
                    }

                    // Single-primary + adaptive hedged backup across ALL live HTTP/1.1 keep-alive endpoints (1.1.1.1/1.0.0.1/8.8.8.8/8.8.4.4)
                    string[] ranked = SelectRankedUrls(KnownDohUrls, KnownDohUrls.Length);
                    if (ranked.Length == 0) return default(WireQueryResult);
                    var tasks = new List<Task>(4);
                    var urlByTask = new Dictionary<Task, string>(4);
                    var launchedPoolUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    string primaryInFlightUrl = ranked[0];
                    launchedPoolUrls.Add(ranked[0]);
                    Task<WireQueryResult> t0 = QuerySingleDohRawWireAsync(ranked[0], normalizedQuery, timerCts.Token, qname, qtype);
                    tasks.Add(t0);
                    allSpawned.Add(t0);
                    urlByTask[t0] = ranked[0];
                    int nextIdx = 1;
                    Task backupHedge = nextIdx < ranked.Length
                        ? Task.Delay(ComputeAdaptiveDohHedgeDelayMs(primaryInFlightUrl, qname), timerCts.Token)
                        : null;
                    WireQueryResult deferredPoolNx = default(WireQueryResult);

                    while (tasks.Count > 0)
                    {
                        var waitList = new List<Task>(tasks.Count + 2);
                        waitList.AddRange(tasks);
                        if (backupHedge != null) waitList.Add(backupHedge);
                        waitList.Add(deadlineTask);
                        Task done = await Task.WhenAny(waitList).ConfigureAwait(false);
                        if (done == deadlineTask)
                        {
                            break;
                        }
                        if (backupHedge != null && done == backupHedge)
                        {
                            backupHedge = null;
                            while (nextIdx < ranked.Length && !launchedPoolUrls.Add(ranked[nextIdx]))
                            {
                                nextIdx++;
                            }
                            if (nextIdx < ranked.Length)
                            {
                                string hedgeUrl = ranked[nextIdx++];
                                Task<WireQueryResult> th = QuerySingleDohRawWireAsync(hedgeUrl, normalizedQuery, timerCts.Token, qname, qtype);
                                tasks.Add(th);
                                allSpawned.Add(th);
                                urlByTask[th] = hedgeUrl;
                                if (nextIdx < ranked.Length)
                                {
                                    backupHedge = Task.Delay(ComputeAdaptiveDohHedgeDelayMs(primaryInFlightUrl, qname), timerCts.Token);
                                }
                            }
                            continue;
                        }
                        tasks.Remove(done);
                        string doneUrl;
                        urlByTask.TryGetValue(done, out doneUrl);
                        try
                        {
                            WireQueryResult res = await ((Task<WireQueryResult>)done).ConfigureAwait(false);
                            if (IsAcceptableDnsWireReply(res.Wire, qname, qtype, true))
                            {
                                int bRcode = res.Wire[3] & 0x0F;
                                if (bRcode == 0 && IsEmptyAReplyWire(res.Wire, qtype))
                                {
                                    if (deferredPoolNx.Wire == null) deferredPoolNx = res;
                                    // Immediately fan out ALL unlaunched non-ECS Cloudflare URLs (1.1.1.1 / 1.0.0.1) in parallel
                                    // so an empty ECS answer from 8.8.8.8 never chains sequentially into 8.8.4.4 and burns raceBudgetMs!
                                    backupHedge = null;
                                    bool launchedAnyNonEcs = false;
                                    for (int ri = 0; ri < ranked.Length; ri++)
                                    {
                                        string candUrl = ranked[ri];
                                        if (IsNonEcsCloudflareDohUrl(candUrl) && launchedPoolUrls.Add(candUrl))
                                        {
                                            Task<WireQueryResult> te = QuerySingleDohRawWireAsync(candUrl, normalizedQuery, timerCts.Token, qname, qtype);
                                            tasks.Add(te);
                                            allSpawned.Add(te);
                                            urlByTask[te] = candUrl;
                                            launchedAnyNonEcs = true;
                                        }
                                    }
                                    if (!launchedAnyNonEcs)
                                    {
                                        while (nextIdx < ranked.Length && !launchedPoolUrls.Add(ranked[nextIdx]))
                                        {
                                            nextIdx++;
                                        }
                                        if (nextIdx < ranked.Length)
                                        {
                                            string nextUrlEmpty = ranked[nextIdx++];
                                            Task<WireQueryResult> te = QuerySingleDohRawWireAsync(nextUrlEmpty, normalizedQuery, timerCts.Token, qname, qtype);
                                            tasks.Add(te);
                                            allSpawned.Add(te);
                                            urlByTask[te] = nextUrlEmpty;
                                        }
                                    }
                                    if (tasks.Count > 0)
                                    {
                                        continue;
                                    }
                                    break;
                                }
                                if (bRcode == 3 && !IsPrimaryUnfilteredDohUrl(doneUrl) && tasks.Count > 0)
                                {
                                    deferredPoolNx = res;
                                    continue;
                                }
                                try { timerCts.Cancel(); } catch { }
                                return res;
                            }
                        }
                        catch { }

                        if (tasks.Count == 0)
                        {
                            backupHedge = null;
                            while (nextIdx < ranked.Length && !launchedPoolUrls.Add(ranked[nextIdx]))
                            {
                                nextIdx++;
                            }
                            if (nextIdx < ranked.Length)
                            {
                                string nextUrl = ranked[nextIdx++];
                                primaryInFlightUrl = nextUrl;
                                Task<WireQueryResult> tn = QuerySingleDohRawWireAsync(nextUrl, normalizedQuery, timerCts.Token, qname, qtype);
                                tasks.Add(tn);
                                allSpawned.Add(tn);
                                urlByTask[tn] = nextUrl;
                                if (nextIdx < ranked.Length)
                                {
                                    backupHedge = Task.Delay(ComputeAdaptiveDohHedgeDelayMs(primaryInFlightUrl, qname), timerCts.Token);
                                }
                            }
                        }
                    }
                    return deferredPoolNx;
                }
                finally
                {
                    if (allSpawned.Count > 0)
                    {
                        DisposeCtsWhenDone(timerCts, allSpawned.ToArray());
                    }
                    else
                    {
                        try { timerCts.Dispose(); } catch { }
                    }
                }
            }
            catch { }
            return default(WireQueryResult);
        }

        private static bool HasAnyHealthyDohUrl()
        {
            for (int i = 0; i < KnownDohUrls.Length; i++)
            {
                if (IsEndpointHealthy(KnownDohUrls[i])) return true;
            }
            return false;
        }

        private static async Task<WireQueryResult> QuerySingleDohRawWireAsync(string url, byte[] wireQuery, CancellationToken waitCt, string qname = null, ushort qtype = 0)
        {
            if (string.IsNullOrEmpty(url)) return default(WireQueryResult);
            if (!IsEndpointHealthy(url) && HasAnyHealthyDohUrl())
            {
                return default(WireQueryResult);
            }
            ConfigureDohServicePoint(url);
            SemaphoreSlim endpointGate = GetDohEndpointHttpGate(url);
            bool gateEntered = false;
            Stopwatch sw = null;
            HttpClient client = _sharedDohHttpClient;
            try
            {
                await endpointGate.WaitAsync(waitCt).ConfigureAwait(false);
                gateEntered = true;
                sw = Stopwatch.StartNew();
                using (var req = new HttpRequestMessage(HttpMethod.Post, url))
                {
                    req.Content = new ByteArrayContent(wireQuery);
                    req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
                    // Drain losing hedged requests cleanly (CancellationToken.None) ONLY when endpointGate has >= 6 free slots
                    // AND the endpoint has no recent failures; otherwise pass waitCt so blackholes cannot pin all 12/12 slots for 1150ms!
                    CancellationToken sendCt = ShouldDrainDohHttpKeepAlive(endpointGate.CurrentCount, HasRecentEndpointFailure(url))
                        ? CancellationToken.None
                        : waitCt;
                    using (HttpResponseMessage resp = await client.SendAsync(req, HttpCompletionOption.ResponseContentRead, sendCt).ConfigureAwait(false))
                    {
                        if (!resp.IsSuccessStatusCode)
                        {
                            RecordEndpointFailure(url);
                            RecordHttpPoolFailure(url);
                            return default(WireQueryResult);
                        }
                        byte[] body = await resp.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                        sw.Stop();
                        if (!IsAcceptableDnsWireReply(body, qname, qtype, IsPrimaryUnfilteredDohUrl(url)))
                        {
                            RecordEndpointFailure(url);
                            return default(WireQueryResult);
                        }
                        if (ReferenceEquals(client, _sharedDohHttpClient))
                        {
                            // HTTP transport succeeded (keep pool-health healthy), but NEVER reward empty-A replies
                            // (e.g. Google ECS CNAME+SOA / AN=0 NODATA for tr.rbxcdn.com) with RecordEndpointSuccess
                            // or fast empty ECS replies will outrank Cloudflare in SelectRankedUrls!
                            RecordHttpPoolSuccess();
                            if (!IsEmptyAReplyWire(body, qtype))
                            {
                                RecordEndpointSuccess(url, (int)sw.ElapsedMilliseconds);
                            }
                        }
                        string label = GetDohPoolLabel(url);
                        _lastActiveProvider = label;
                        return new WireQueryResult { Wire = body, Provider = label };
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Gate wait cancellation has sw == null (never penalize); penalize HttpClient.Timeout (!waitCt.IsCancellationRequested)
                // or sustained stalls >= 900ms, never early hedged-loser cancels!
                if (sw != null && (!waitCt.IsCancellationRequested || sw.ElapsedMilliseconds >= 900) && ReferenceEquals(client, _sharedDohHttpClient))
                {
                    RecordEndpointFailure(url);
                    RecordHttpPoolFailure(url);
                }
                return default(WireQueryResult);
            }
            catch
            {
                if (sw != null && ReferenceEquals(client, _sharedDohHttpClient))
                {
                    RecordEndpointFailure(url);
                    RecordHttpPoolFailure(url);
                }
                return default(WireQueryResult);
            }
            finally
            {
                if (gateEntered)
                {
                    try { endpointGate.Release(); } catch { }
                }
            }
        }

        public static byte[] BuildDnsARecordWire(byte[] queryWire, string domain, IPAddress[] ips, uint ttlSeconds)
        {
            if (queryWire == null || queryWire.Length < 17 || ips == null || ips.Length == 0) return null;

            int qEnd = 12;
            while (qEnd < queryWire.Length)
            {
                int l = queryWire[qEnd++] & 0xFF;
                if (l == 0) break;
                if (l > 63 || qEnd + l > queryWire.Length) return null;
                qEnd += l;
            }
            if (qEnd + 4 > queryWire.Length) return null;
            int questionEnd = qEnd + 4;

            // Deprioritize TSPU TCP:443-blackholed CDN IPs strictly behind healthy siblings while preserving order within each group
            var healthyV4 = new List<byte[]>(4);
            List<byte[]> blackholedV4 = null;
            for (int i = 0; i < ips.Length; i++)
            {
                IPAddress ip = ips[i];
                if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) continue;
                byte[] ipBytes = ip.GetAddressBytes();
                uint v4HostOrder = ReadBigEndianIpv4(ipBytes);
                if (ips.Length >= 2 && IspStrategyCore.IsBlackholedTcp443Ip(v4HostOrder, domain, false))
                {
                    if (blackholedV4 == null) blackholedV4 = new List<byte[]>(4);
                    if (blackholedV4.Count < 4) blackholedV4.Add(ipBytes);
                }
                else if (healthyV4.Count < 4)
                {
                    healthyV4.Add(ipBytes);
                }
            }
            var v4List = healthyV4;
            if (blackholedV4 != null && v4List.Count < 4)
            {
                for (int i = 0; i < blackholedV4.Count && v4List.Count < 4; i++)
                    v4List.Add(blackholedV4[i]);
            }
            if (v4List.Count == 0) return null;

            using (var ms = new MemoryStream(questionEnd + v4List.Count * 16))
            {
                ms.Write(queryWire, 0, questionEnd);
                byte[] buf = ms.GetBuffer();
                buf[2] = 0x81; // QR=1, RD=1
                buf[3] = 0x80; // RA=1, RCODE=0
                buf[4] = 0x00; buf[5] = 0x01; // QDCOUNT=1
                buf[6] = (byte)((v4List.Count >> 8) & 0xFF);
                buf[7] = (byte)(v4List.Count & 0xFF);
                buf[8] = 0x00; buf[9] = 0x00;
                buf[10] = 0x00; buf[11] = 0x00;

                ms.Position = questionEnd;
                foreach (byte[] ip4 in v4List)
                {
                    ms.WriteByte(0xC0); ms.WriteByte(0x0C); // Name pointer to offset 12
                    ms.WriteByte(0x00); ms.WriteByte(0x01); // TYPE A
                    ms.WriteByte(0x00); ms.WriteByte(0x01); // CLASS IN
                    ms.WriteByte((byte)((ttlSeconds >> 24) & 0xFF));
                    ms.WriteByte((byte)((ttlSeconds >> 16) & 0xFF));
                    ms.WriteByte((byte)((ttlSeconds >> 8) & 0xFF));
                    ms.WriteByte((byte)(ttlSeconds & 0xFF));
                    ms.WriteByte(0x00); ms.WriteByte(0x04); // RDLENGTH = 4
                    ms.Write(ip4, 0, 4);
                }
                return ms.ToArray();
            }
        }

        private static async Task<DohResolveOutcome> QuerySingleDohUrlDetailedAsync(string url, string providerLabel, byte[] wireQuery, CancellationToken waitCt)
        {
            if (string.IsNullOrEmpty(url)) return null;
            if (!IsEndpointHealthy(url) && HasAnyHealthyDohUrl())
            {
                return null;
            }
            ConfigureDohServicePoint(url);
            SemaphoreSlim endpointGate = GetDohEndpointHttpGate(url);
            bool gateEntered = false;
            Stopwatch sw = null;
            HttpClient client = _sharedDohHttpClient;
            try
            {
                await endpointGate.WaitAsync(waitCt).ConfigureAwait(false);
                gateEntered = true;
                sw = Stopwatch.StartNew();
                using (var req = new HttpRequestMessage(HttpMethod.Post, url))
                {
                    req.Content = new ByteArrayContent(wireQuery);
                    req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
                    // Drain losing hedged requests cleanly (CancellationToken.None) ONLY when endpointGate has >= 6 free slots
                    // AND the endpoint has no recent failures; otherwise pass waitCt so blackholes cannot pin all 12/12 slots for 1150ms!
                    CancellationToken sendCt = ShouldDrainDohHttpKeepAlive(endpointGate.CurrentCount, HasRecentEndpointFailure(url))
                        ? CancellationToken.None
                        : waitCt;
                    using (HttpResponseMessage resp = await client.SendAsync(req, HttpCompletionOption.ResponseContentRead, sendCt).ConfigureAwait(false))
                    {
                        if (!resp.IsSuccessStatusCode)
                        {
                            RecordEndpointFailure(url);
                            RecordHttpPoolFailure(url);
                            return null;
                        }
                        byte[] body = await resp.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                        sw.Stop();
                        IPAddress[] rawIps;
                        int rcode;
                        int ttlSec;
                        TryParseDnsResponseWire(body, out rawIps, out rcode, out ttlSec);
                        if (rcode == 3)
                        {
                            if (ReferenceEquals(client, _sharedDohHttpClient))
                            {
                                RecordEndpointSuccess(url, (int)sw.ElapsedMilliseconds);
                                RecordHttpPoolSuccess();
                            }
                            return new DohResolveOutcome
                            {
                                Addresses = new IPAddress[0],
                                Rcode = 3,
                                TtlSeconds = ttlSec > 0 ? ttlSec : 15,
                                Provider = providerLabel
                            };
                        }
                        if (rcode != 0)
                        {
                            RecordEndpointFailure(url);
                            return null;
                        }

                        IPAddress[] parsed = FilterPublicUnicastIps(rawIps);
                        if (parsed.Length == 0)
                        {
                            // HTTP transport succeeded (keep pool-health healthy), do not reward empty-A replies
                            // and return null so QueryPersistentDohPoolDetailedAsync hedges to non-ECS Cloudflare.
                            if (ReferenceEquals(client, _sharedDohHttpClient))
                            {
                                RecordHttpPoolSuccess();
                            }
                            return null;
                        }
                        if (ReferenceEquals(client, _sharedDohHttpClient))
                        {
                            RecordEndpointSuccess(url, (int)sw.ElapsedMilliseconds);
                            RecordHttpPoolSuccess();
                        }
                        _lastActiveProvider = providerLabel;
                        return new DohResolveOutcome
                        {
                            Addresses = parsed,
                            Rcode = 0,
                            TtlSeconds = ttlSec,
                            Provider = providerLabel
                        };
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Gate wait cancellation has sw == null (never penalize); penalize HttpClient.Timeout (!waitCt.IsCancellationRequested)
                // or sustained stalls >= 900ms, never early hedged-loser cancels!
                if (sw != null && (!waitCt.IsCancellationRequested || sw.ElapsedMilliseconds >= 900) && ReferenceEquals(client, _sharedDohHttpClient))
                {
                    RecordEndpointFailure(url);
                    RecordHttpPoolFailure(url);
                }
                return null;
            }
            catch
            {
                if (sw != null && ReferenceEquals(client, _sharedDohHttpClient))
                {
                    RecordEndpointFailure(url);
                    RecordHttpPoolFailure(url);
                }
                return null;
            }
            finally
            {
                if (gateEntered)
                {
                    try { endpointGate.Release(); } catch { }
                }
            }
        }

        public static IPAddress ResolvePreferredIPv4(string hostname, int timeoutMs = 2800)
        {
            IPAddress[] all = Resolve(hostname, timeoutMs);
            IPAddress anyV6 = null;
            for (int i = 0; i < all.Length; i++)
            {
                if (all[i].AddressFamily == AddressFamily.InterNetwork)
                    return all[i];
                if (anyV6 == null && all[i].AddressFamily == AddressFamily.InterNetworkV6)
                    anyV6 = all[i];
            }
            return anyV6;
        }

        private static void PruneDohTlsPool()
        {
            if (DohTlsPool.IsEmpty) return;
            long nowTicks = DateTime.UtcNow.Ticks;
            long epoch = Interlocked.Read(ref _networkEpoch);
            foreach (var kv in DohTlsPool)
            {
                DohTlsIpBucket bucket = kv.Value;
                if (bucket == null) continue;
                List<PooledDohTlsConn> toDispose = null;
                lock (bucket.Sync)
                {
                    int keptCount = 0;
                    for (int i = bucket.Conns.Count - 1; i >= 0; i--)
                    {
                        PooledDohTlsConn conn = bucket.Conns[i];
                        if (conn != null && conn.IsUsable(nowTicks, epoch) && keptCount < MaxPooledTlsPerEndpoint)
                        {
                            keptCount++;
                        }
                        else
                        {
                            bucket.Conns.RemoveAt(i);
                            if (conn != null)
                            {
                                if (toDispose == null) toDispose = new List<PooledDohTlsConn>(2);
                                toDispose.Add(conn);
                            }
                        }
                    }
                }
                if (toDispose != null)
                {
                    for (int i = 0; i < toDispose.Count; i++)
                    {
                        try { toDispose[i].Dispose(); } catch { }
                    }
                }
            }
        }

        private static void ClearDohTlsPool()
        {
            foreach (var kv in DohTlsPool)
            {
                DohTlsIpBucket bucket = kv.Value;
                if (bucket == null) continue;
                PooledDohTlsConn[] toDispose = null;
                lock (bucket.Sync)
                {
                    if (bucket.Conns.Count > 0)
                    {
                        toDispose = bucket.Conns.ToArray();
                        bucket.Conns.Clear();
                    }
                }
                if (toDispose != null)
                {
                    for (int i = 0; i < toDispose.Length; i++)
                    {
                        try { toDispose[i]?.Dispose(); } catch { }
                    }
                }
            }
            DohTlsPool.Clear();
        }

        private static PooledDohTlsConn TakePooledDohConn(string endpointIp, string poolKey)
        {
            if (string.IsNullOrEmpty(endpointIp)) return null;
            DohTlsIpBucket bucket;
            if (!DohTlsPool.TryGetValue(endpointIp, out bucket) || bucket == null) return null;
            long nowTicks = DateTime.UtcNow.Ticks;
            long epoch = Interlocked.Read(ref _networkEpoch);
            PooledDohTlsConn chosen = null;
            List<PooledDohTlsConn> stale = null;
            lock (bucket.Sync)
            {
                for (int i = bucket.Conns.Count - 1; i >= 0; i--)
                {
                    PooledDohTlsConn conn = bucket.Conns[i];
                    if (conn == null)
                    {
                        bucket.Conns.RemoveAt(i);
                        continue;
                    }
                    if (!string.Equals(conn.PoolKey, poolKey, StringComparison.Ordinal))
                        continue;
                    bucket.Conns.RemoveAt(i);
                    if (conn.IsUsable(nowTicks, epoch))
                    {
                        chosen = conn;
                        break;
                    }
                    if (stale == null) stale = new List<PooledDohTlsConn>(2);
                    stale.Add(conn);
                }
            }
            if (stale != null)
            {
                for (int i = 0; i < stale.Count; i++)
                {
                    try { stale[i].Dispose(); } catch { }
                }
            }
            if (chosen != null)
            {
                Interlocked.Increment(ref _tlsPoolHits);
            }
            return chosen;
        }

        private static void ReturnPooledDohConn(PooledDohTlsConn conn)
        {
            if (conn == null) return;
            long nowTicks = DateTime.UtcNow.Ticks;
            long epoch = Interlocked.Read(ref _networkEpoch);
            if (!conn.IsUsable(nowTicks, epoch))
            {
                conn.Dispose();
                return;
            }
            conn.LastUsedTicks = nowTicks;
            string ipKey = !string.IsNullOrEmpty(conn.EndpointIp) ? conn.EndpointIp : conn.PoolKey;
            DohTlsIpBucket bucket = DohTlsPool.GetOrAdd(ipKey, _ => new DohTlsIpBucket());
            bool stored = false;
            List<PooledDohTlsConn> stale = null;
            lock (bucket.Sync)
            {
                for (int i = bucket.Conns.Count - 1; i >= 0; i--)
                {
                    PooledDohTlsConn existing = bucket.Conns[i];
                    if (existing == null || !existing.IsUsable(nowTicks, epoch))
                    {
                        bucket.Conns.RemoveAt(i);
                        if (existing != null)
                        {
                            if (stale == null) stale = new List<PooledDohTlsConn>(2);
                            stale.Add(existing);
                        }
                    }
                }
                // Atomic shared per-IP cap (<= MaxPooledTlsPerEndpoint across both real & spoof SNI keys)
                if (bucket.Conns.Count < MaxPooledTlsPerEndpoint)
                {
                    bucket.Conns.Add(conn);
                    stored = true;
                }
            }
            if (stale != null)
            {
                for (int i = 0; i < stale.Count; i++)
                {
                    try { stale[i].Dispose(); } catch { }
                }
            }
            if (!stored)
            {
                conn.Dispose();
            }
        }

        private static async Task<byte[]> QueryEndpointWireGatedAsync(
            Endpoint ep, string domainForSni, byte[] dnsQuery, bool spoofSni, int timeoutMs, int delayMs, CancellationToken ct)
        {
            if (delayMs > 0)
            {
                try { await Task.Delay(delayMs, ct).ConfigureAwait(false); }
                catch { return null; }
            }
            if (ct.IsCancellationRequested) return null;
            try
            {
                await DnsQueryGate.WaitAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                return null;
            }
            try
            {
                return await Task.Run(() => QueryEndpointWire(ep, domainForSni, dnsQuery, spoofSni, timeoutMs, ct), ct).ConfigureAwait(false);
            }
            catch { return null; }
            finally
            {
                DnsQueryGate.Release();
            }
        }

        private static async Task<WireQueryResult> RaceEncryptedWireEndpointsAsync(
            byte[] normalizedQuery, string domain, ushort qtype, Endpoint[] wave, int timeoutMs, CancellationToken outerCt)
        {
            if (outerCt.IsCancellationRequested || wave == null || wave.Length == 0) return default(WireQueryResult);
            var cts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
            cts.CancelAfter(timeoutMs);
            int primaryCount = Math.Min(2, wave.Length);
            var tasks = new List<Task<Tuple<Endpoint, byte[]>>>(wave.Length * 2);

            for (int i = 0; i < wave.Length; i++)
            {
                Endpoint ep = wave[i];
                bool delayAsBackup = i >= primaryCount;
                int realSniCap = ep.SupportsSpoofedSni ? Math.Min(timeoutMs, 650) : timeoutMs;
                int d1 = delayAsBackup ? 35 : 0;
                tasks.Add(RunWireCandidateAsync(ep, domain, normalizedQuery, false, realSniCap, d1, cts.Token));

                if (ep.SupportsSpoofedSni)
                {
                    int d2 = delayAsBackup ? 90 : 35;
                    tasks.Add(RunWireCandidateAsync(ep, domain, normalizedQuery, true, timeoutMs, d2, cts.Token));
                }
            }
            DisposeCtsWhenDone(cts, tasks.ToArray());
            WireQueryResult deferredNx = default(WireQueryResult);

            while (tasks.Count > 0)
            {
                Task<Tuple<Endpoint, byte[]>> done = await Task.WhenAny(tasks).ConfigureAwait(false);
                tasks.Remove(done);
                try
                {
                    var pair = await done.ConfigureAwait(false);
                    if (pair != null && IsAcceptableDnsWireReply(pair.Item2, domain, qtype, IsPrimaryUnfilteredDohUrl(pair.Item1.Ip)))
                    {
                        string epLabel = pair.Item1.Name + " (" + pair.Item1.Ip + ")";
                        int rcode = pair.Item2[3] & 0x0F;
                        if (rcode == 0 && IsEmptyAReplyWire(pair.Item2, qtype) && tasks.Count > 0)
                        {
                            if (deferredNx.Wire == null || IsPrimaryUnfilteredDohUrl(pair.Item1.Ip))
                                deferredNx = new WireQueryResult { Wire = pair.Item2, Provider = epLabel };
                            continue;
                        }
                        if (rcode == 3 && tasks.Count > 0 &&
                            pair.Item1.Ip != "1.1.1.1" && pair.Item1.Ip != "8.8.8.8" &&
                            pair.Item1.Ip != "1.0.0.1" && pair.Item1.Ip != "8.8.4.4")
                        {
                            deferredNx = new WireQueryResult { Wire = pair.Item2, Provider = epLabel };
                            continue;
                        }
                        _lastActiveProvider = epLabel;
                        try { cts.Cancel(); } catch { }
                        return new WireQueryResult { Wire = pair.Item2, Provider = epLabel };
                    }
                }
                catch { }
            }
            try { cts.Cancel(); } catch { }
            return deferredNx;
        }

        private static async Task<Tuple<Endpoint, byte[]>> RunWireCandidateAsync(
            Endpoint ep, string domain, byte[] wireQuery, bool spoofSni, int timeoutMs, int delayMs, CancellationToken ct)
        {
            byte[] wire = await QueryEndpointWireGatedAsync(ep, domain, wireQuery, spoofSni, timeoutMs, delayMs, ct).ConfigureAwait(false);
            return Tuple.Create(ep, wire);
        }

        private static async Task<DohResolveOutcome> RaceEncryptedEndpointsAsync(
            string domain, Endpoint[] wave, int timeoutMs, CancellationToken outerCt)
        {
            if (outerCt.IsCancellationRequested || wave == null || wave.Length == 0) return null;
            byte[] wireQuery = BuildDnsQueryWire(domain, 1);

            var cts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
            cts.CancelAfter(timeoutMs);
            int primaryCount = Math.Min(2, wave.Length);
            var tasks = new List<Task<Tuple<Endpoint, byte[]>>>(wave.Length * 2);

            for (int i = 0; i < wave.Length; i++)
            {
                Endpoint ep = wave[i];
                bool delayAsBackup = i >= primaryCount;
                int realSniCap = ep.SupportsSpoofedSni ? Math.Min(timeoutMs, 650) : timeoutMs;
                int d1 = delayAsBackup ? 35 : 0;
                tasks.Add(RunWireCandidateAsync(ep, domain, wireQuery, false, realSniCap, d1, cts.Token));

                if (ep.SupportsSpoofedSni)
                {
                    int d2 = delayAsBackup ? 90 : 35;
                    tasks.Add(RunWireCandidateAsync(ep, domain, wireQuery, true, timeoutMs, d2, cts.Token));
                }
            }
            DisposeCtsWhenDone(cts, tasks.ToArray());
            DohResolveOutcome deferredNx = null;

            while (tasks.Count > 0)
            {
                Task<Tuple<Endpoint, byte[]>> done = await Task.WhenAny(tasks).ConfigureAwait(false);
                tasks.Remove(done);
                try
                {
                    var pair = await done.ConfigureAwait(false);
                    if (pair == null || pair.Item2 == null || pair.Item2.Length < 12) continue;
                    if (!IsAcceptableDnsWireReply(pair.Item2, domain, 1)) continue;
                    IPAddress[] rawIps;
                    int rcode;
                    int ttl;
                    TryParseDnsResponseWire(pair.Item2, out rawIps, out rcode, out ttl);
                    if (rcode == 3)
                    {
                        var nxOutcome = new DohResolveOutcome
                        {
                            Addresses = new IPAddress[0],
                            Rcode = 3,
                            TtlSeconds = ttl > 0 ? ttl : 15,
                            Provider = pair.Item1.Name + " (" + pair.Item1.Ip + ")"
                        };
                        if (tasks.Count > 0 &&
                            pair.Item1.Ip != "1.1.1.1" && pair.Item1.Ip != "8.8.8.8" &&
                            pair.Item1.Ip != "1.0.0.1" && pair.Item1.Ip != "8.8.4.4")
                        {
                            deferredNx = nxOutcome;
                            continue;
                        }
                        _lastActiveProvider = nxOutcome.Provider;
                        try { cts.Cancel(); } catch { }
                        return nxOutcome;
                    }
                    if (rcode == 0)
                    {
                        IPAddress[] valid = FilterPublicUnicastIps(rawIps);
                        if (valid.Length > 0)
                        {
                            string prov = pair.Item1.Name + " (" + pair.Item1.Ip + ")";
                            _lastActiveProvider = prov;
                            try { cts.Cancel(); } catch { }
                            return new DohResolveOutcome
                            {
                                Addresses = valid,
                                Rcode = 0,
                                TtlSeconds = ttl,
                                Provider = prov
                            };
                        }
                    }
                }
                catch { }
            }
            try { cts.Cancel(); } catch { }
            return deferredNx;
        }

        public static IPAddress[] QueryEndpoint(Endpoint ep, string domain, bool spoofSni, int timeoutMs = 2500)
        {
            byte[] dnsQuery = BuildDnsQueryWire(domain, 1); // Type A (1)
            byte[] wire = QueryEndpointWire(ep, domain, dnsQuery, spoofSni, timeoutMs, CancellationToken.None);
            return (wire != null && wire.Length >= 12) ? FilterPublicUnicastIps(ParseDnsResponseWire(wire)) : new IPAddress[0];
        }

        private static byte[] QueryEndpointWire(Endpoint ep, string domainForSni, byte[] dnsQuery, bool spoofSni, int timeoutMs, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return null;
            string poolKey = ep.Ip + ":" + ep.Port + ":" + (spoofSni ? "spoof" : "real");

            // Fast path: reuse persistent keep-alive TLS socket (0 TCP RTT + 0 TLS RTT, capped at 350ms so zombie NAT drops fail fast)
            PooledDohTlsConn pooled = TakePooledDohConn(ep.Ip, poolKey);
            if (pooled != null)
            {
                try
                {
                    int poolTryMs = Math.Min(timeoutMs, 350);
                    pooled.RawSocket.ReceiveTimeout = poolTryMs;
                    pooled.RawSocket.SendTimeout = poolTryMs;
                    using (var poolCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                    {
                        poolCts.CancelAfter(poolTryMs);
                        using (poolCts.Token.Register(() => { try { pooled.RawSocket?.Close(); } catch { } }))
                        {
                            bool serverClose;
                            byte[] resp = ExecuteQueryOnConnectedTls(ep, pooled, dnsQuery, out serverClose);
                            if (resp != null)
                            {
                                if (!serverClose) ReturnPooledDohConn(pooled);
                                else pooled.Dispose();
                                return resp;
                            }
                        }
                    }
                    pooled.Dispose();
                }
                catch
                {
                    pooled.Dispose();
                }
            }

            if (ct.IsCancellationRequested) return null;
            string tlsTargetHost = spoofSni ? PolymorphicStealthCodec.PickBenignSni() : ep.Sni;
            long epoch = Interlocked.Read(ref _networkEpoch);

            Socket socket = null;
            SslStream ssl = null;
            ushort trackedPort = 0;
            bool ownedByConn = false;
            try
            {
                IPAddress epIp = IPAddress.Parse(ep.Ip);
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                socket.NoDelay = true;
                if (WinDivertEngine.IsAnyInstanceRunning)
                {
                    PolymorphicStealthCodec.BindAndTrackBypassPort(socket, out trackedPort);
                }
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(socket, epIp);
                socket.ReceiveTimeout = timeoutMs;
                socket.SendTimeout = timeoutMs;

                using (ct.Register(() => { try { socket?.Close(); } catch { } }))
                {
                    IAsyncResult ar = socket.BeginConnect(epIp, ep.Port, null, null);
                    bool connSignaled;
                    using (WaitHandle wh = ar.AsyncWaitHandle)
                    {
                        connSignaled = wh.WaitOne(timeoutMs);
                    }
                    if (!connSignaled || ct.IsCancellationRequested)
                    {
                        try { socket.Close(); } catch { }
                        RecordEndpointFailure("ep:" + ep.Ip);
                        return null;
                    }
                    socket.EndConnect(ar);

                    var epSw = Stopwatch.StartNew();
                    var netStream = new NetworkStream(socket, false);
                    var desyncStream = new DesyncStream(socket, netStream, BypassProfile.SmartMultiSplit, 0);
                    ssl = new SslStream(desyncStream, false,
                        (sender, cert, chain, errors) => VerifyResolverCertificate(cert, chain, errors, ep.VerifyHost));
                    ssl.AuthenticateAsClient(tlsTargetHost, null, SafeClientSslProtocols, false);

                    var conn = new PooledDohTlsConn
                    {
                        EndpointIp = ep.Ip,
                        PoolKey = poolKey,
                        RawSocket = socket,
                        TrackedLocalPort = trackedPort,
                        Ssl = ssl,
                        Reader = ep.IsDot ? null : new BufferedHttpReader(ssl),
                        IsDot = ep.IsDot,
                        CreatedAtTicks = DateTime.UtcNow.Ticks,
                        LastUsedTicks = DateTime.UtcNow.Ticks,
                        Epoch = epoch
                    };
                    ownedByConn = true;

                    bool serverClose;
                    byte[] resp = ExecuteQueryOnConnectedTls(ep, conn, dnsQuery, out serverClose);
                    if (resp != null)
                        RecordEndpointSuccess("ep:" + ep.Ip, (int)epSw.ElapsedMilliseconds);
                    else
                        RecordEndpointFailure("ep:" + ep.Ip);
                    if (resp != null && !serverClose && !ct.IsCancellationRequested)
                    {
                        ReturnPooledDohConn(conn);
                    }
                    else
                    {
                        conn.Dispose();
                    }
                    return resp;
                }
            }
            catch
            {
                if (!ct.IsCancellationRequested)
                {
                    RecordEndpointFailure("ep:" + ep.Ip);
                }
                try { ssl?.Dispose(); } catch { }
                try { socket?.Close(); } catch { }
                return null;
            }
            finally
            {
                if (!ownedByConn && trackedPort != 0)
                {
                    PolymorphicStealthCodec.ReleaseBypassOwnedPortMs(trackedPort, 800, 0u, 0);
                }
            }
        }

        private static byte[] ExecuteQueryOnConnectedTls(Endpoint ep, PooledDohTlsConn conn, byte[] dnsQuery, out bool serverClose)
        {
            serverClose = true;
            if (ep.IsDot)
            {
                // RFC 7858 DNS-over-TLS: 2-byte big-endian length prefix + DNS message (persistent over TLS!)
                byte[] frame = new byte[2 + dnsQuery.Length];
                frame[0] = (byte)((dnsQuery.Length >> 8) & 0xFF);
                frame[1] = (byte)(dnsQuery.Length & 0xFF);
                Buffer.BlockCopy(dnsQuery, 0, frame, 2, dnsQuery.Length);
                conn.Ssl.Write(frame, 0, frame.Length);
                conn.Ssl.Flush();

                byte[] lenHdr = ReadExact(conn.Ssl, 2);
                int respLen = ((lenHdr[0] & 0xFF) << 8) | (lenHdr[1] & 0xFF);
                if (respLen < 12 || respLen > 65535) return null;

                byte[] body = ReadExact(conn.Ssl, respLen);
                serverClose = false;
                return body;
            }
            else
            {
                // RFC 8484 HTTP/1.1 POST /dns-query with persistent Connection: keep-alive
                string reqHeader =
                    "POST /dns-query HTTP/1.1\r\n" +
                    "Host: " + ep.Sni + "\r\n" +
                    "Accept: application/dns-message\r\n" +
                    "Content-Type: application/dns-message\r\n" +
                    "Content-Length: " + dnsQuery.Length + "\r\n" +
                    "Connection: keep-alive\r\n\r\n";

                byte[] hdrBytes = Encoding.ASCII.GetBytes(reqHeader);
                byte[] fullReq = new byte[hdrBytes.Length + dnsQuery.Length];
                Buffer.BlockCopy(hdrBytes, 0, fullReq, 0, hdrBytes.Length);
                Buffer.BlockCopy(dnsQuery, 0, fullReq, hdrBytes.Length, dnsQuery.Length);

                conn.Ssl.Write(fullReq, 0, fullReq.Length);
                conn.Ssl.Flush();

                return ReadHttpResponseBody(conn.Reader, out serverClose);
            }
        }

        private static bool VerifyResolverCertificate(X509Certificate cert, X509Chain chain, SslPolicyErrors errors, string expectedDomainSuffix)
        {
            if (cert == null) return false;
            if (errors == SslPolicyErrors.None) return true;

            // If we spoofed SNI (e.g. vk.com), SChannel reports RemoteCertificateNameMismatch,
            // so we require zero chain errors and verify the certificate Subject/SAN matches expectedDomainSuffix.
            if ((errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) != SslPolicyErrors.None)
                return false;

            bool ownsCert2 = !(cert is X509Certificate2);
            X509Certificate2 cert2 = null;
            try
            {
                string exp = (expectedDomainSuffix ?? "").Trim().TrimEnd('.').ToLowerInvariant();
                if (exp.Length == 0) return false;

                cert2 = cert as X509Certificate2 ?? new X509Certificate2(cert);
                bool hasSanExt = false;
                foreach (X509Extension ext in cert2.Extensions)
                {
                    if (ext.Oid != null && ext.Oid.Value == "2.5.29.17") // Subject Alternative Name
                    {
                        hasSanExt = true;
                        byte[] raw = ext.RawData;
                        if (raw != null && raw.Length >= 2)
                        {
                            List<string> sanNames = ParseAsn1SanDnsNames(raw);
                            for (int i = 0; i < sanNames.Count; i++)
                            {
                                if (MatchesDnsSuffixExactOrLabel(sanNames[i], exp))
                                    return true;
                            }
                        }
                    }
                }

                if (!hasSanExt)
                {
                    string dnsName = cert2.GetNameInfo(X509NameType.DnsName, false) ?? "";
                    if (MatchesDnsSuffixExactOrLabel(dnsName, exp))
                        return true;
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

        private static bool MatchesDnsSuffixExactOrLabel(string certDnsName, string expectedDomainSuffix)
        {
            if (string.IsNullOrWhiteSpace(certDnsName) || string.IsNullOrWhiteSpace(expectedDomainSuffix))
                return false;
            string name = certDnsName.Trim().TrimEnd('.').ToLowerInvariant();
            if (name.StartsWith("*.", StringComparison.Ordinal))
                name = name.Substring(2);
            if (name.Length == 0) return false;
            return string.Equals(name, expectedDomainSuffix, StringComparison.Ordinal) ||
                   name.EndsWith("." + expectedDomainSuffix, StringComparison.Ordinal);
        }

        private static List<string> ParseAsn1SanDnsNames(byte[] der)
        {
            var names = new List<string>(4);
            try
            {
                int pos = 0;
                if (pos >= der.Length || der[pos++] != 0x30) return names; // SEQUENCE
                int seqLen;
                if (!TryReadAsn1Length(der, ref pos, out seqLen)) return names;
                int end = Math.Min(der.Length, pos + seqLen);
                while (pos < end)
                {
                    byte tag = der[pos++];
                    int itemLen;
                    if (!TryReadAsn1Length(der, ref pos, out itemLen)) break;
                    if (itemLen < 0 || pos + itemLen > end) break;
                    if (tag == 0x82 && itemLen > 0) // context-specific [2] dNSName
                    {
                        names.Add(Encoding.ASCII.GetString(der, pos, itemLen));
                    }
                    pos += itemLen;
                }
            }
            catch { }
            return names;
        }

        private static bool TryReadAsn1Length(byte[] buf, ref int pos, out int len)
        {
            len = 0;
            if (pos >= buf.Length) return false;
            byte b = buf[pos++];
            if ((b & 0x80) == 0)
            {
                len = b;
                return true;
            }
            int numBytes = b & 0x7F;
            if (numBytes <= 0 || numBytes > 4 || pos + numBytes > buf.Length) return false;
            int val = 0;
            for (int i = 0; i < numBytes; i++)
            {
                val = (val << 8) | buf[pos++];
            }
            len = val;
            return true;
        }

        private sealed class BufferedHttpReader
        {
            private readonly Stream _stream;
            private readonly byte[] _buf = new byte[4096];
            private int _pos;
            private int _len;

            internal int BufferedCount => _len - _pos;

            public BufferedHttpReader(Stream stream)
            {
                _stream = stream;
            }

            public string ReadLine()
            {
                var sb = new StringBuilder(64);
                while (true)
                {
                    if (_pos >= _len)
                    {
                        _pos = 0;
                        _len = _stream.Read(_buf, 0, _buf.Length);
                        if (_len <= 0)
                        {
                            return sb.Length > 0 ? sb.ToString() : null;
                        }
                    }

                    int start = _pos;
                    while (_pos < _len)
                    {
                        byte c = _buf[_pos++];
                        if (c == '\n')
                        {
                            int count = _pos - 1 - start;
                            if (count > 0)
                            {
                                AppendAscii(sb, _buf, start, count);
                            }
                            if (sb.Length > 0 && sb[sb.Length - 1] == '\r')
                            {
                                sb.Length--;
                            }
                            return sb.ToString();
                        }
                    }

                    if (_len > start)
                    {
                        AppendAscii(sb, _buf, start, _len - start);
                    }
                }
            }

            private static void AppendAscii(StringBuilder sb, byte[] buf, int offset, int count)
            {
                int remainingCap = 4096 - sb.Length;
                int take = Math.Min(count, remainingCap);
                for (int i = 0; i < take; i++)
                {
                    sb.Append((char)buf[offset + i]);
                }
            }

            public byte[] ReadExactBytes(int count)
            {
                byte[] res = new byte[count];
                int off = 0;
                while (off < count)
                {
                    if (_pos < _len)
                    {
                        int avail = Math.Min(_len - _pos, count - off);
                        Buffer.BlockCopy(_buf, _pos, res, off, avail);
                        _pos += avail;
                        off += avail;
                    }
                    else
                    {
                        int r = _stream.Read(res, off, count - off);
                        if (r <= 0) throw new EndOfStreamException("Unexpected EOF reading DoH response");
                        off += r;
                    }
                }
                return res;
            }

            public byte[] ReadToEndLimited(int maxBytes)
            {
                using (var ms = new MemoryStream())
                {
                    if (_pos < _len)
                    {
                        int avail = Math.Min(_len - _pos, maxBytes);
                        ms.Write(_buf, _pos, avail);
                        _pos += avail;
                    }
                    byte[] tmp = new byte[4096];
                    while (ms.Length < maxBytes)
                    {
                        int n = _stream.Read(tmp, 0, Math.Min(tmp.Length, maxBytes - (int)ms.Length));
                        if (n <= 0) break;
                        ms.Write(tmp, 0, n);
                    }
                    return ms.ToArray();
                }
            }
        }

        private static byte[] ReadHttpResponseBody(BufferedHttpReader reader, out bool serverClose)
        {
            serverClose = true;
            string statusLine = reader.ReadLine();
            if (string.IsNullOrEmpty(statusLine))
                return null;
            int sp1 = statusLine.IndexOf(' ');
            if (sp1 < 0 || sp1 + 4 > statusLine.Length)
                return null;
            string codeStr = statusLine.Substring(sp1 + 1, 3);
            bool codeOk = string.Equals(codeStr, "200", StringComparison.Ordinal) &&
                          (sp1 + 4 == statusLine.Length || statusLine[sp1 + 4] == ' ');
            if (!codeOk)
                return null;

            bool isHttp11 = statusLine.StartsWith("HTTP/1.1", StringComparison.OrdinalIgnoreCase);
            int contentLength = -1;
            bool chunked = false;
            string connHdr = null;
            for (int i = 0; i < 64; i++)
            {
                string line = reader.ReadLine();
                if (line == null) return null;
                if (line.Length == 0) break;

                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    int parsedCl;
                    if (int.TryParse(line.Substring(15).Trim(), out parsedCl) && parsedCl >= 0)
                        contentLength = parsedCl;
                }
                else if (line.StartsWith("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase) &&
                         line.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    chunked = true;
                }
                else if (line.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
                {
                    connHdr = line.Substring(11).Trim();
                }
            }

            bool keepAlive = isHttp11
                ? !string.Equals(connHdr, "close", StringComparison.OrdinalIgnoreCase)
                : string.Equals(connHdr, "keep-alive", StringComparison.OrdinalIgnoreCase);

            if (contentLength == 0)
            {
                serverClose = !keepAlive;
                return new byte[0];
            }

            if (contentLength > 0 && contentLength <= 65535)
            {
                serverClose = !keepAlive;
                return reader.ReadExactBytes(contentLength);
            }

            if (chunked)
            {
                using (var ms = new MemoryStream())
                {
                    while (true)
                    {
                        string lenLine = reader.ReadLine();
                        if (string.IsNullOrEmpty(lenLine)) break;
                        int semi = lenLine.IndexOf(';');
                        if (semi >= 0) lenLine = lenLine.Substring(0, semi);
                        int chunkLen = Convert.ToInt32(lenLine.Trim(), 16);
                        if (chunkLen < 0 || chunkLen > 65535 || ms.Length + chunkLen > 65535)
                        {
                            serverClose = true;
                            return null;
                        }
                        if (chunkLen == 0)
                        {
                            // Consume trailing CRLF after last-chunk 0\r\n so persistent keep-alive framing stays clean
                            while (true)
                            {
                                string trailer = reader.ReadLine();
                                if (trailer == null || trailer.Length == 0) break;
                            }
                            serverClose = !keepAlive;
                            break;
                        }
                        byte[] chunk = reader.ReadExactBytes(chunkLen);
                        ms.Write(chunk, 0, chunk.Length);
                        reader.ReadLine(); // trailing CRLF
                    }
                    return ms.ToArray();
                }
            }

            serverClose = true;
            return reader.ReadToEndLimited(65535);
        }

        private static byte[] ReadExact(Stream s, int count)
        {
            byte[] buf = new byte[count];
            int off = 0;
            while (off < count)
            {
                int r = s.Read(buf, off, count - off);
                if (r <= 0) throw new EndOfStreamException("Unexpected EOF reading DoH/DoT response");
                off += r;
            }
            return buf;
        }

        /// <summary>
        /// Builds a standard RFC 1035 DNS wire query for qtype (1 = A, 28 = AAAA).
        /// </summary>
        public static byte[] BuildDnsQueryWire(string domain, int qtype)
        {
            using (var ms = new MemoryStream(64))
            {
                // Transaction ID (0x0000 per RFC 8484)
                ms.WriteByte(0x00);
                ms.WriteByte(0x00);
                // Flags: Standard query with Recursion Desired (0x0100)
                ms.WriteByte(0x01);
                ms.WriteByte(0x00);
                // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
                ms.WriteByte(0x00); ms.WriteByte(0x01);
                ms.WriteByte(0x00); ms.WriteByte(0x00);
                ms.WriteByte(0x00); ms.WriteByte(0x00);
                ms.WriteByte(0x00); ms.WriteByte(0x00);

                string[] labels = domain.Trim('.').Split('.');
                foreach (string label in labels)
                {
                    byte[] bytes = Encoding.ASCII.GetBytes(label);
                    ms.WriteByte((byte)bytes.Length);
                    ms.Write(bytes, 0, bytes.Length);
                }
                ms.WriteByte(0x00); // root label

                // QTYPE
                ms.WriteByte((byte)((qtype >> 8) & 0xFF));
                ms.WriteByte((byte)(qtype & 0xFF));
                // QCLASS = IN (1)
                ms.WriteByte(0x00);
                ms.WriteByte(0x01);

                return ms.ToArray();
            }
        }

        /// <summary>
        /// Parses an RFC 1035 DNS wire response and extracts A (IPv4) and AAAA (IPv6) records.
        /// </summary>
        public static IPAddress[] ParseDnsResponseWire(byte[] msg)
        {
            IPAddress[] ips;
            int rcode;
            int ttl;
            TryParseDnsResponseWire(msg, out ips, out rcode, out ttl);
            return ips;
        }

        private static void TryParseDnsResponseWire(byte[] msg, out IPAddress[] ips, out int rcode, out int minTtlSeconds)
        {
            ips = new IPAddress[0];
            rcode = -1;
            minTtlSeconds = 120;
            if (msg == null || msg.Length < 12) return;

            int flags = ((msg[2] & 0xFF) << 8) | (msg[3] & 0xFF);
            rcode = flags & 0x0F;
            if (rcode == 3)
            {
                minTtlSeconds = 15;
                return;
            }
            if (rcode != 0) return;

            int qdCount = ((msg[4] & 0xFF) << 8) | (msg[5] & 0xFF);
            int anCount = ((msg[6] & 0xFF) << 8) | (msg[7] & 0xFF);
            int pos = 12;

            for (int q = 0; q < qdCount; q++)
            {
                pos = SkipDnsName(msg, pos);
                if (pos < 0 || pos + 4 > msg.Length) return;
                pos += 4; // QTYPE + QCLASS
            }

            var result = new List<IPAddress>();
            int observedMinTtl = int.MaxValue;

            for (int a = 0; a < anCount; a++)
            {
                pos = SkipDnsName(msg, pos);
                if (pos < 0 || pos + 10 > msg.Length) break;

                int type = ((msg[pos] & 0xFF) << 8) | (msg[pos + 1] & 0xFF);
                uint rrTtl = ((uint)(msg[pos + 4] & 0xFF) << 24) |
                             ((uint)(msg[pos + 5] & 0xFF) << 16) |
                             ((uint)(msg[pos + 6] & 0xFF) << 8) |
                             (uint)(msg[pos + 7] & 0xFF);
                int rdLen = ((msg[pos + 8] & 0xFF) << 8) | (msg[pos + 9] & 0xFF);
                pos += 10;
                if (pos + rdLen > msg.Length) break;

                if (type == 1 && rdLen == 4) // A
                {
                    byte[] ipBytes = new byte[4];
                    Buffer.BlockCopy(msg, pos, ipBytes, 0, 4);
                    result.Add(new IPAddress(ipBytes));
                    if (rrTtl > 0 && rrTtl < (uint)observedMinTtl) observedMinTtl = (int)rrTtl;
                }
                else if (type == 28 && rdLen == 16) // AAAA
                {
                    byte[] ipBytes = new byte[16];
                    Buffer.BlockCopy(msg, pos, ipBytes, 0, 16);
                    result.Add(new IPAddress(ipBytes));
                    if (rrTtl > 0 && rrTtl < (uint)observedMinTtl) observedMinTtl = (int)rrTtl;
                }
                pos += rdLen;
            }

            if (observedMinTtl != int.MaxValue)
            {
                minTtlSeconds = observedMinTtl;
            }
            ips = result.ToArray();
        }

        private static int SkipDnsName(byte[] msg, int pos)
        {
            int jumps = 0;
            while (pos < msg.Length)
            {
                int len = msg[pos] & 0xFF;
                if (len == 0)
                {
                    return pos + 1;
                }
                if ((len & 0xC0) == 0xC0)
                {
                    if (pos + 1 >= msg.Length) return -1;
                    return pos + 2;
                }
                pos += 1 + len;
                if (++jumps > 128) return -1;
            }
            return -1;
        }
    }
}
