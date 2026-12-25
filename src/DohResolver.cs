using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    /// <summary>
    /// NetPulse V4.0 Local System DNS &amp; Pure In-Memory Network Utility Helper.
    /// Zero third-party DNS/DoH/DoT servers, zero background timers, zero HttpClient pools,
    /// zero external connectivity probes. All name resolution delegates strictly to Windows OS DNS.
    /// </summary>
    public static class DohResolver
    {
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

        private sealed class CacheEntry
        {
            public IPAddress[] Addresses;
            public long CreatedAtTicks;
            public long ExpiresAtTicks;
            public bool IsNegative;
        }

        private sealed class RttCacheEntry
        {
            public int RttMs;
            public long ExpiresAtUtcTicks;
        }

        private const int MaxAddressCacheEntries = 1024;
        private const int PrunedAddressCacheTarget = 768;
        private const int MaxBypassTargetIps = 4096;
        private const int MaxTcpReachableEntries = 2048;
        private const int MaxGgcLivenessEntries = 512;
        private const int MaxDiscordAddressEntries = 512;

        internal const int WireReplyMinTtlSeconds = 30;
        internal const int WireReplyMaxTtlSeconds = 300;
        internal const int GgcSiblingPreWarmMaxNode = 6;
        private const int GgcSiblingDeadTtlSeconds = 180;
        private const int GgcSiblingMaxDeadTtlSeconds = 300;
        private const int GgcSiblingAliveTtlSeconds = 300;

        private static readonly long BypassTargetClassTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        private static readonly long TcpReachablePositiveTtlTicks = TimeSpan.FromMinutes(15).Ticks;
        private static readonly long TcpReachableNegativeTtlTicks = TimeSpan.FromSeconds(60).Ticks;
        private static readonly long GgcSiblingAliveTtlTicks = TimeSpan.FromSeconds(GgcSiblingAliveTtlSeconds).Ticks;
        private static readonly long DiscordAddressTtlTicks = TimeSpan.FromMinutes(30).Ticks;

        public const string LocalSystemDnsLabel = "Локальный (Auth NS)";
        public static string LastActiveProvider => LocalSystemDnsLabel;
        public static bool RoutineNetworkChangeFlushesOsDns => false;

        internal static Func<long> UtcNowTicksOverrideForTest;
        private static long NowUtcTicks()
        {
            Func<long> ov = UtcNowTicksOverrideForTest;
            return ov != null ? ov() : DateTime.UtcNow.Ticks;
        }

        public static readonly ConcurrentDictionary<string, IPAddress[]> AddressCache =
            new ConcurrentDictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase);

        public static readonly ConcurrentDictionary<string, IPAddress[]> DiscordAddressCache =
            new ConcurrentDictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, long> DiscordAddressExpiresAt =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, CacheEntry> Cache =
            new ConcurrentDictionary<string, CacheEntry>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<uint, long> BypassTargetIpv4s =
            new ConcurrentDictionary<uint, long>();
        private static readonly ConcurrentDictionary<string, long> BypassTargetIpv6s =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<uint, long> StrictTspuIpv4s =
            new ConcurrentDictionary<uint, long>();
        private static readonly ConcurrentDictionary<string, long> StrictTspuIpv6s =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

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

        private static readonly ConcurrentDictionary<uint, long> GgcDeadSiblingsV4 =
            new ConcurrentDictionary<uint, long>();
        private static readonly ConcurrentDictionary<uint, long> GgcAliveSiblingsV4 =
            new ConcurrentDictionary<uint, long>();
        private static readonly ConcurrentDictionary<uint, RttCacheEntry> TcpReachableRttV4 =
            new ConcurrentDictionary<uint, RttCacheEntry>();
        private static readonly ConcurrentDictionary<uint, RttCacheEntry> TcpSubnetRttV4 =
            new ConcurrentDictionary<uint, RttCacheEntry>();
        private static readonly ConcurrentDictionary<uint, int> PopPenaltyCounts =
            new ConcurrentDictionary<uint, int>();

        private static int _windowsBuildCache = -1;
        private static int _ipv6ConnectivityState = -1; // -1 unknown, 0 no, 1 yes
        private static long _ipv6CheckedExpiresAtTicks;
        private static long _ipv6OsProbeCount;
        private static long _discordAddressVersion;
        private static long _osDnsFlushCount;
        private static int _addressCachePruning;

        internal static long Ipv6OsProbeCount => Volatile.Read(ref _ipv6OsProbeCount);
        public static long DiscordAddressVersion => Interlocked.Read(ref _discordAddressVersion);
        public static long OsDnsFlushCount => Interlocked.Read(ref _osDnsFlushCount);

        public static event Action<string, IPAddress[]> OnDiscordAddressesResolved;
        public static event Action<string, IPAddress[]> OnBlockedGameAddressesResolved;
        public static event Action<string, IPAddress[]> OnForeignIpsResolved;
        public static event Action<uint, string> OnGgcIpResolved;

        // =========================================================================
        // 1. OS TLS Safety & Canonical Network Fingerprint
        // =========================================================================

        public static int DetectWindowsBuildNumber()
        {
            int cached = Volatile.Read(ref _windowsBuildCache);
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
            Volatile.Write(ref _windowsBuildCache, build);
            return build;
        }

        public static SslProtocols GetSafeSslProtocolsForBuild(int windowsBuild)
        {
            if (windowsBuild >= 20348)
            {
                return SslProtocols.Tls12 | (SslProtocols)12288;
            }
            return SslProtocols.Tls12;
        }

        public static SslProtocols SafeClientSslProtocols => GetSafeSslProtocolsForBuild(DetectWindowsBuildNumber());

        public static void ConfigureSafeGlobalTls()
        {
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }
            if (DetectWindowsBuildNumber() >= 20348)
            {
                try { ServicePointManager.SecurityProtocol |= (SecurityProtocolType)12288; } catch { }
            }
        }

        public static string BuildCanonicalNetworkFingerprint()
        {
            return NetworkAccelerator.BuildCanonicalNetworkFingerprint();
        }

        public static string GetActiveNetworkFingerprint()
        {
            return BuildCanonicalNetworkFingerprint();
        }

        // =========================================================================
        // 2. Local OS IPv6 Capability Detection (Zero External Network Probes)
        // =========================================================================

        internal static bool IsUsableGlobalIpv6Address(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetworkV6) return false;
            if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6Teredo)
                return false;
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 16) return false;
            if ((b[0] & 0xFE) == 0xFC) return false;                 // ULA fc00::/7
            if (b[0] == 0x20 && b[1] == 0x02) return false;          // 6to4 2002::/16
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) return false; // Teredo 2001:0000::/32
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return false; // Doc 2001:db8::/32
            return (b[0] & 0xE0) == 0x20;                            // Global unicast 2000::/3
        }

        public static bool HasGlobalIpv6Connectivity()
        {
            int state = Volatile.Read(ref _ipv6ConnectivityState);
            long expiresAt = Volatile.Read(ref _ipv6CheckedExpiresAtTicks);
            long nowTicks = DateTime.UtcNow.Ticks;
            if (state < 0 || nowTicks >= expiresAt)
            {
                SeedIpv6ConnectivityFast();
                state = Volatile.Read(ref _ipv6ConnectivityState);
            }
            return state == 1;
        }

        public static bool HasConfirmedNoGlobalIpv6()
        {
            return Volatile.Read(ref _ipv6ConnectivityState) == 0;
        }

        public static void SeedIpv6ConnectivityFast()
        {
            Interlocked.Increment(ref _ipv6OsProbeCount);
            int detected = 0;
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    try
                    {
                        if (ni.OperationalStatus != OperationalStatus.Up) continue;
                        if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                            ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                        string desc = ni.Description ?? "";
                        if (desc.IndexOf("Teredo", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            desc.IndexOf("6to4", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            desc.IndexOf("ISATAP", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                        var props = ni.GetIPProperties();
                        if (props == null || props.UnicastAddresses == null ||
                            props.GatewayAddresses == null || props.GatewayAddresses.Count == 0) continue;
                        foreach (var ua in props.UnicastAddresses)
                        {
                            if (ua != null && IsUsableGlobalIpv6Address(ua.Address))
                            {
                                detected = 1;
                                break;
                            }
                        }
                        if (detected == 1) break;
                    }
                    catch { }
                }
            }
            catch { }

            Volatile.Write(ref _ipv6ConnectivityState, detected);
            Volatile.Write(ref _ipv6CheckedExpiresAtTicks, DateTime.UtcNow.Ticks + TimeSpan.FromSeconds(60).Ticks);
        }

        public static Task<bool> RefreshIpv6ConnectivityAsync()
        {
            SeedIpv6ConnectivityFast();
            return Task.FromResult(Volatile.Read(ref _ipv6ConnectivityState) == 1);
        }

        // =========================================================================
        // 3. Local-Only OS DNS Resolution (Zero Third-Party DNS Servers)
        // =========================================================================

        public static bool TryGetCachedAddresses(string hostname, out IPAddress[] ips)
        {
            ips = null;
            string clean = FastNormalizeHost(hostname);
            if (string.IsNullOrEmpty(clean)) return false;

            CacheEntry entry;
            if (Cache.TryGetValue(clean, out entry) && entry != null && !entry.IsNegative &&
                entry.Addresses != null && entry.Addresses.Length > 0 && entry.ExpiresAtTicks > NowUtcTicks())
            {
                IPAddress[] addrs = entry.Addresses;
                if (addrs.Length > 1 && (!TcpReachableRttV4.IsEmpty || !TcpSubnetRttV4.IsEmpty || !GgcDeadSiblingsV4.IsEmpty))
                {
                    addrs = RerankAddressesByLocalHealth(addrs, clean);
                }
                ips = addrs;
                return true;
            }
            return false;
        }

        private static IPAddress[] RerankAddressesByLocalHealth(IPAddress[] addrs, string hostHint)
        {
            int n = addrs.Length;
            int[] ranks = new int[n];
            bool needsSort = false;
            for (int i = 0; i < n; i++)
            {
                int r = 100000;
                IPAddress ip = addrs[i];
                if (ip != null && ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    uint v4 = ReadBigEndianIpv4(ip.GetAddressBytes());
                    r = IsGgcSiblingKnownDead(v4) ? 400000 : GetCachedReachabilityRankV4(v4, hostHint);
                }
                else if (ip != null && ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    r = 150000;
                }
                ranks[i] = r;
                if (i > 0 && ranks[i] < ranks[i - 1]) needsSort = true;
            }
            if (!needsSort) return addrs;

            IPAddress[] copy = new IPAddress[n];
            Array.Copy(addrs, copy, n);
            // Stable insertion sort preserves relative order among equal-rank entries
            for (int i = 1; i < n; i++)
            {
                IPAddress keyIp = copy[i];
                int keyRank = ranks[i];
                int j = i - 1;
                while (j >= 0 && ranks[j] > keyRank)
                {
                    copy[j + 1] = copy[j];
                    ranks[j + 1] = ranks[j];
                    j--;
                }
                copy[j + 1] = keyIp;
                ranks[j + 1] = keyRank;
            }
            return copy;
        }

        public static IPAddress[] Resolve(string hostname, int timeoutMs = 2500)
        {
            return ResolveViaLocalOsDns(hostname, timeoutMs);
        }

        public static IPAddress[] ResolveForProxy(string hostname, int timeoutMs = 2500)
        {
            return ResolveViaLocalOsDns(hostname, timeoutMs);
        }

        public static IPAddress ResolvePreferredIPv4(string hostname, int timeoutMs = 2800)
        {
            IPAddress[] ips = ResolveViaLocalOsDns(hostname, timeoutMs);
            if (ips == null || ips.Length == 0) return null;
            for (int i = 0; i < ips.Length; i++)
            {
                if (ips[i] != null && ips[i].AddressFamily == AddressFamily.InterNetwork)
                    return ips[i];
            }
            return ips[0];
        }

        private static IPAddress[] ResolveViaLocalOsDns(string hostname, int timeoutMs)
        {
            if (string.IsNullOrWhiteSpace(hostname)) return new IPAddress[0];
            string clean = FastNormalizeHost(hostname);
            if (clean.Length == 0) return new IPAddress[0];

            if (clean.StartsWith("[") && clean.EndsWith("]") && clean.Length > 2)
                clean = clean.Substring(1, clean.Length - 2);

            IPAddress literal;
            if (IPAddress.TryParse(clean, out literal))
                return new IPAddress[] { literal };

            IPAddress[] cached;
            if (TryGetCachedAddresses(clean, out cached))
                return cached;

            IPAddress[] raw = null;
            try
            {
                Task<IPAddress[]> t = Dns.GetHostAddressesAsync(clean);
                int waitMs = Math.Max(200, Math.Min(timeoutMs, 3000));
                if (t.Wait(waitMs))
                {
                    raw = t.Result;
                }
            }
            catch { }

            bool keepLocal = PacketDesyncCodec.IsPureDomesticDomain(clean) ||
                             PacketDesyncCodec.IsLocalOnlyHostname(clean);
            IPAddress[] filtered = (raw != null && raw.Length > 0)
                ? (keepLocal ? raw : FilterPublicUnicastIps(raw))
                : new IPAddress[0];

            if (filtered.Length == 0 &&
                !keepLocal &&
                !PacketDesyncCodec.IsAntiCheatDomain(clean) &&
                !PacketDesyncCodec.IsNcsiOrConnectivityDomain(clean))
            {
                LocalAuthResult auth = LocalAuthoritativeDns.Resolve(clean, 1, 3500);
                if (auth != null && auth.Status == LocalAuthStatus.SuccessIps &&
                    auth.Addresses != null && auth.Addresses.Length > 0)
                {
                    filtered = FilterPublicUnicastIps(auth.Addresses);
                    if (filtered.Length > 0)
                    {
                        StoreLocalCache(clean, filtered, ClampWireReplyTtlSeconds((int)auth.TtlSeconds));
                        return filtered;
                    }
                }
            }

            if (filtered.Length == 0)
                return new IPAddress[0];

            StoreLocalCache(clean, filtered, 60);
            return filtered;
        }

        private static void StoreLocalCache(string cleanHost, IPAddress[] addresses, int ttlSeconds)
        {
            if (string.IsNullOrEmpty(cleanHost) || addresses == null || addresses.Length == 0) return;
            long now = NowUtcTicks();
            if (Cache.Count >= MaxAddressCacheEntries || AddressCache.Count >= MaxAddressCacheEntries)
            {
                PruneAddressCaches(now);
            }

            Cache[cleanHost] = new CacheEntry
            {
                Addresses = addresses,
                CreatedAtTicks = now,
                ExpiresAtTicks = now + TimeSpan.FromSeconds(Math.Max(15, Math.Min(300, ttlSeconds))).Ticks,
                IsNegative = false
            };
            AddressCache[cleanHost] = addresses;

            if (IsDiscordCacheHost(cleanHost))
            {
                DiscordAddressCache[cleanHost] = addresses;
                DiscordAddressExpiresAt[cleanHost] = now + DiscordAddressTtlTicks;
                Interlocked.Increment(ref _discordAddressVersion);
                try { OnDiscordAddressesResolved?.Invoke(cleanHost, addresses); } catch { }
            }

            TrackBypassTargetIps(cleanHost, addresses);

            if (OnGgcIpResolved != null && IsGgcEventHost(cleanHost))
            {
                for (int i = 0; i < addresses.Length; i++)
                {
                    IPAddress ip = addresses[i];
                    if (ip != null && ip.AddressFamily == AddressFamily.InterNetwork && IsValidPublicUnicastIp(ip))
                    {
                        uint v4 = ReadBigEndianIpv4(ip.GetAddressBytes());
                        if (!IsGgcSiblingKnownDead(v4))
                        {
                            try { OnGgcIpResolved?.Invoke(v4, cleanHost); } catch { }
                        }
                    }
                }
            }
        }

        // =========================================================================
        // 4. Lifecycle / Cache Management (Zero External Network I/O)
        // =========================================================================

        public static void OnPowerResume()
        {
            Volatile.Write(ref _ipv6ConnectivityState, -1);
            Volatile.Write(ref _ipv6CheckedExpiresAtTicks, 0);
            SeedIpv6ConnectivityFast();
        }

        internal static void OnVpnTransition(bool fullTunnelVpnActive)
        {
            ClearInMemoryCaches();
            Volatile.Write(ref _ipv6ConnectivityState, -1);
            Volatile.Write(ref _ipv6CheckedExpiresAtTicks, 0);
            SeedIpv6ConnectivityFast();
        }

        public static void OnNetworkChanged()
        {
            ClearInMemoryCaches();
            Volatile.Write(ref _ipv6ConnectivityState, -1);
            Volatile.Write(ref _ipv6CheckedExpiresAtTicks, 0);
            SeedIpv6ConnectivityFast();
        }

        internal static void ClearCachesAndFlushOsDns(bool triggerFullNetworkReset)
        {
            ClearInMemoryCaches();
            if (triggerFullNetworkReset)
            {
                FlushWindowsDnsCache();
            }
        }

        private static void ClearInMemoryCaches()
        {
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
            GgcDeadSiblingsV4.Clear();
            GgcAliveSiblingsV4.Clear();
            TcpReachableRttV4.Clear();
            TcpSubnetRttV4.Clear();
            PopPenaltyCounts.Clear();
            LocalAuthoritativeDns.ClearCaches();
        }

        [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool NativeDnsFlushResolverCache();

        public static void FlushWindowsDnsCache()
        {
            Interlocked.Increment(ref _osDnsFlushCount);
            try { NativeDnsFlushResolverCache(); } catch { }
        }

        internal static void PruneAllCachesPeriodic()
        {
            try { LocalAuthoritativeDns.PruneCaches(); } catch { }
            if (Cache.IsEmpty && AddressCache.IsEmpty && DiscordAddressCache.IsEmpty)
                return;
            try { PruneAddressCaches(NowUtcTicks()); } catch { }
        }

        private static void PruneAddressCaches(long nowTicks)
        {
            if (Interlocked.CompareExchange(ref _addressCachePruning, 1, 0) != 0)
                return;
            try
            {
                foreach (var kv in Cache)
                {
                    if (kv.Value == null || kv.Value.ExpiresAtTicks <= nowTicks)
                    {
                        CacheEntry removed;
                        Cache.TryRemove(kv.Key, out removed);
                        IPAddress[] removedAddr;
                        AddressCache.TryRemove(kv.Key, out removedAddr);
                    }
                }
                foreach (var kv in DiscordAddressExpiresAt)
                {
                    if (kv.Value <= nowTicks)
                    {
                        long ignored;
                        DiscordAddressExpiresAt.TryRemove(kv.Key, out ignored);
                        IPAddress[] removedAddr;
                        DiscordAddressCache.TryRemove(kv.Key, out removedAddr);
                    }
                }
                if (Cache.Count > MaxAddressCacheEntries) EvictHalfEntries(Cache);
                if (AddressCache.Count > MaxAddressCacheEntries) EvictHalfEntries(AddressCache);
                if (DiscordAddressCache.Count > MaxDiscordAddressEntries) EvictHalfEntries(DiscordAddressCache);
            }
            finally
            {
                Interlocked.Exchange(ref _addressCachePruning, 0);
            }
        }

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

        // =========================================================================
        // 5. Pure Local Domain, IP & GGC Cluster Helpers
        // =========================================================================

        public static bool IsIpLiteral(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string clean = host.Trim();
            if (clean.StartsWith("[") && clean.EndsWith("]") && clean.Length > 2)
                clean = clean.Substring(1, clean.Length - 2);
            if (string.Equals(clean, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
            IPAddress parsed;
            return IPAddress.TryParse(clean, out parsed);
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
                if (b0 == 100 && b1 >= 64 && b1 <= 127) return false; // CGNAT
                if (b0 == 169 && b1 == 254) return false;             // Link-local
                if (b0 == 172 && b1 >= 16 && b1 <= 31) return false;  // RFC1918
                if (b0 == 192 && b1 == 168) return false;             // RFC1918
                if (b0 == 198 && (b1 == 18 || b1 == 19)) return false;// Benchmark / Fake-IP
                if (b0 == 25 || b0 == 26) return false;               // Hamachi & Radmin VPN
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
                if ((b[0] & 0xFE) == 0xFC) return false; // ULA fc00::/7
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
                if (IsValidPublicUnicastIp(input[i])) list.Add(input[i]);
            }
            return list.ToArray();
        }

        private static uint ReadBigEndianIpv4(byte[] b)
        {
            return ((uint)(b[0] & 0xFF) << 24) |
                   ((uint)(b[1] & 0xFF) << 16) |
                   ((uint)(b[2] & 0xFF) << 8) |
                   (uint)(b[3] & 0xFF);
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

        private static bool IsDiscordCacheHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return PacketDesyncCodec.IsDiscordHost(host);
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
                   host.Equals("canva.com", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".canva.com", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsGgcEventHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            string h = FastNormalizeHost(host);
            return h.EndsWith(".googlevideo.com", StringComparison.Ordinal) ||
                   h.EndsWith(".c.youtube.com", StringComparison.Ordinal);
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

        public static bool NeedsDohOverride(string host) => false;
        public static bool ShouldRescueGameDns(string host) => false;
        public static bool IsDynamicPoisonedOrBlockedDomain(string host) => false;
        public static void MarkDynamicPoisonedDomain(string host) { }

        public static bool ShouldStripSvcbHttpsRecord(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = FastNormalizeHost(host);
            if (h.Length == 0) return false;
            return IsUniversalForeignBypassCandidate(h);
        }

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

            long existingExp;
            if (GgcDeadSiblingsV4.TryGetValue(ipv4HostOrder, out existingExp))
            {
                if (existingExp > now) return;
                long removed;
                GgcDeadSiblingsV4.TryRemove(ipv4HostOrder, out removed);
            }
            if (GgcDeadSiblingsV4.Count >= MaxGgcLivenessEntries) PruneGgcLivenessMap(GgcDeadSiblingsV4, now);
            GgcDeadSiblingsV4.TryAdd(ipv4HostOrder, now + TimeSpan.FromSeconds(clampedTtl).Ticks);
        }

        public static void MarkGgcSiblingAlive(uint ipv4HostOrder)
        {
            if (ipv4HostOrder == 0u) return;
            long now = NowUtcTicks();
            long ignoredDead;
            GgcDeadSiblingsV4.TryRemove(ipv4HostOrder, out ignoredDead);
            if (GgcAliveSiblingsV4.Count >= MaxGgcLivenessEntries) PruneGgcLivenessMap(GgcAliveSiblingsV4, now);
            GgcAliveSiblingsV4[ipv4HostOrder] = now + GgcSiblingAliveTtlTicks;
        }

        public static bool MarkGgcSiblingAliveIfNotDead(uint ipv4HostOrder)
        {
            if (ipv4HostOrder == 0u || IsGgcSiblingKnownDead(ipv4HostOrder)) return false;
            long now = NowUtcTicks();
            if (GgcAliveSiblingsV4.Count >= MaxGgcLivenessEntries) PruneGgcLivenessMap(GgcAliveSiblingsV4, now);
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
            if (map.Count >= MaxGgcLivenessEntries) EvictHalfEntries(map);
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
            for (int n = 1; n <= GgcSiblingPreWarmMaxNode; n++)
            {
                string sibling = clusterPrefix + n + clusterSuffix;
                IPAddress[] ips;
                if (!AddressCache.TryGetValue(sibling, out ips) || ips == null) continue;
                for (int i = 0; i < ips.Length; i++)
                {
                    if (ips[i] == null || ips[i].AddressFamily != AddressFamily.InterNetwork) continue;
                    uint cand = ReadBigEndianIpv4(ips[i].GetAddressBytes());
                    if (cand == 0u || cand == deadIpHostOrder || IsGgcSiblingKnownDead(cand)) continue;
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
            return false;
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
                    if (addr == null || addr.AddressFamily != AddressFamily.InterNetwork || !IsValidPublicUnicastIp(addr))
                        continue;
                    uint ipHostOrder = ReadBigEndianIpv4(addr.GetAddressBytes());
                    if (IsGgcSiblingKnownDead(ipHostOrder)) continue;
                    if (seen.Add(ipHostOrder))
                        result.Add(new KeyValuePair<uint, string>(ipHostOrder, normHost));
                }
            }
            return result;
        }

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
                if (pen >= 3)
                {
                    int deadTtl = Math.Min(GgcSiblingMaxDeadTtlSeconds, 60 + (pen - 3) * 30);
                    MarkGgcSiblingDead(ipv4HostOrder, deadTtl);
                }
                return;
            }

            int remainingPen = 0;
            while (true)
            {
                int curPen;
                if (!PopPenaltyCounts.TryGetValue(ipv4HostOrder, out curPen)) break;
                if (curPen <= 1)
                {
                    int removed;
                    if (PopPenaltyCounts.TryRemove(ipv4HostOrder, out removed)) break;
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
            int emaRtt = (TcpReachableRttV4.TryGetValue(ipv4HostOrder, out existing) && existing != null &&
                          existing.RttMs > 0 && existing.ExpiresAtUtcTicks > now)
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
            int subEma = (TcpSubnetRttV4.TryGetValue(subnet24, out subEx) && subEx != null &&
                          subEx.RttMs > 0 && subEx.ExpiresAtUtcTicks > now)
                ? ((subEx.RttMs * 3 + clampedRtt) / 4)
                : clampedRtt;
            TcpSubnetRttV4[subnet24] = new RttCacheEntry
            {
                RttMs = Math.Max(1, subEma),
                ExpiresAtUtcTicks = now + TcpReachablePositiveTtlTicks
            };
        }

        private static int GetCachedReachabilityRankV4(uint v4, string hostHint = null)
        {
            long now = NowUtcTicks();
            if (IspStrategyCore.IsBlackholedTcp443Ip(v4, hostHint, false))
                return 300000;
            RttCacheEntry e;
            if (TcpReachableRttV4.TryGetValue(v4, out e) && e != null && e.ExpiresAtUtcTicks > now)
            {
                if (e.RttMs > 0) return e.RttMs;
                return 200000 + Math.Abs(e.RttMs) * 1000;
            }
            RttCacheEntry sub;
            if (TcpSubnetRttV4.TryGetValue(v4 & 0xFFFFFF00u, out sub) && sub != null && sub.ExpiresAtUtcTicks > now && sub.RttMs > 0)
            {
                return sub.RttMs + 15;
            }
            return 100000;
        }

        // =========================================================================
        // 6. In-Memory IP Classification Maps (Populated Locally Only)
        // =========================================================================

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

        internal static bool IsCachedDomesticOrGameIpv4Fast(uint dstIpHostOrder, bool ispGameThrottlingDetected)
        {
            long nowTicks = DateTime.UtcNow.Ticks;
            if (CheckAndPruneIpv4TicksMap(CachedDomesticOrAntiCheatIpv4s, dstIpHostOrder, nowTicks)) return true;
            if (CheckAndPruneIpv4TicksMap(CachedAntiCheatIpv4s, dstIpHostOrder, nowTicks)) return true;
            if (!ispGameThrottlingDetected && CheckAndPruneIpv4TicksMap(CachedPassthroughGameIpv4s, dstIpHostOrder, nowTicks)) return true;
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
            return CheckAndPruneIpv4TicksMap(CachedAntiCheatIpv4s, dstIpHostOrder, DateTime.UtcNow.Ticks);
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

        private static void NotifyForeignIpsResolved(string normalizedHost, IPAddress[] ips)
        {
            Action<string, IPAddress[]> handler = OnForeignIpsResolved;
            if (handler == null || string.IsNullOrEmpty(normalizedHost) || ips == null || ips.Length == 0)
                return;

            List<IPAddress> valid = null;
            for (int i = 0; i < ips.Length; i++)
            {
                if (!IsValidPublicUnicastIp(ips[i])) continue;
                if (valid == null) valid = new List<IPAddress>(ips.Length);
                valid.Add(ips[i]);
            }
            if (valid == null || valid.Count == 0) return;
            try { handler(normalizedHost, valid.ToArray()); } catch { }
        }

        internal static void TrackBypassTargetIps(string host, IPAddress[] ips)
        {
            if (string.IsNullOrEmpty(host) || ips == null || ips.Length == 0) return;
            string h = FastNormalizeHost(host);
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2)
                h = h.Substring(1, h.Length - 2);
            if (h.Length == 0) return;

            long classExpiresAt = DateTime.UtcNow.Ticks + BypassTargetClassTtlTicks;
            if (PacketDesyncCodec.IsPureDomesticDomain(h))
            {
                if (CachedDomesticOrAntiCheatIpv4s.Count >= MaxBypassTargetIps) EvictHalfEntries(CachedDomesticOrAntiCheatIpv4s);
                if (CachedDomesticOrAntiCheatIpv6s.Count >= MaxBypassTargetIps) EvictHalfEntries(CachedDomesticOrAntiCheatIpv6s);
                for (int i = 0; i < ips.Length; i++)
                {
                    IPAddress ip = ips[i];
                    if (ip == null) continue;
                    if (ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        CachedDomesticOrAntiCheatIpv4s[ReadBigEndianIpv4(ip.GetAddressBytes())] = classExpiresAt;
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

            if (PacketDesyncCodec.IsAntiCheatDomain(h) || PacketDesyncCodec.IsPassthroughGameDomain(h))
            {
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
                        if (!isAc && IspStrategyCore.IsSharedAnycastCdnIpv4(v4))
                            continue;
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
                if (!isAc)
                {
                    try { OnBlockedGameAddressesResolved?.Invoke(h, ips); } catch { }
                }
                NotifyForeignIpsResolved(h, ips);
                return;
            }

            NotifyForeignIpsResolved(h, ips);

            bool isStrictTspu = PacketDesyncCodec.IsStrictTspuTargetHost(h) ||
                                IsGoogleOrYouTubeDomain(h) ||
                                IsMetaDomain(h) ||
                                IsSoundCloudOrWebCdnHost(h) ||
                                IsDiscordCacheHost(h);
            if (!isStrictTspu) return;

            if (BypassTargetIpv4s.Count > MaxBypassTargetIps) EvictHalfEntries(BypassTargetIpv4s);
            if (BypassTargetIpv6s.Count > MaxBypassTargetIps) EvictHalfEntries(BypassTargetIpv6s);
            if (StrictTspuIpv4s.Count > MaxBypassTargetIps) EvictHalfEntries(StrictTspuIpv4s);
            if (StrictTspuIpv6s.Count > MaxBypassTargetIps) EvictHalfEntries(StrictTspuIpv6s);

            for (int i = 0; i < ips.Length; i++)
            {
                IPAddress ip = ips[i];
                if (!IsValidPublicUnicastIp(ip)) continue;
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    uint v4 = ReadBigEndianIpv4(ip.GetAddressBytes());
                    BypassTargetIpv4s[v4] = classExpiresAt;
                    StrictTspuIpv4s[v4] = classExpiresAt;
                }
                else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    string ipStr = ip.ToString();
                    BypassTargetIpv6s[ipStr] = classExpiresAt;
                    StrictTspuIpv6s[ipStr] = classExpiresAt;
                }
            }
        }

        internal static void TrackResolvedHostIpsFromWire(
            string host, uint[] ipv4s, int v4Count, ulong[] ipv6Hi, ulong[] ipv6Lo, int v6Count)
        {
            if (string.IsNullOrEmpty(host) || (v4Count <= 0 && v6Count <= 0)) return;
            var list = new List<IPAddress>(v4Count + v6Count);
            for (int i = 0; i < v4Count; i++)
            {
                uint ipV4 = ipv4s[i];
                if (ipV4 == 0) continue;
                list.Add(new IPAddress(new byte[]
                {
                    (byte)((ipV4 >> 24) & 0xFF),
                    (byte)((ipV4 >> 16) & 0xFF),
                    (byte)((ipV4 >> 8) & 0xFF),
                    (byte)(ipV4 & 0xFF)
                }));
            }
            for (int i = 0; i < v6Count; i++)
            {
                if (ipv6Hi[i] == 0 && ipv6Lo[i] == 0) continue;
                byte[] raw6 = new byte[16];
                for (int k = 0; k < 8; k++)
                {
                    raw6[k] = (byte)((ipv6Hi[i] >> ((7 - k) * 8)) & 0xFF);
                    raw6[8 + k] = (byte)((ipv6Lo[i] >> ((7 - k) * 8)) & 0xFF);
                }
                list.Add(new IPAddress(raw6));
            }
            if (list.Count > 0) TrackBypassTargetIps(host, list.ToArray());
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
                long exp;
                if (StrictTspuIpv4s.TryGetValue(dstIp, out exp))
                {
                    if (exp > nowTicks) return true;
                    long removed;
                    StrictTspuIpv4s.TryRemove(dstIp, out removed);
                }
                return false;
            }
            if (packetLen < 40 || StrictTspuIpv6s.IsEmpty) return false;
            byte[] addrBytes = new byte[16];
            Buffer.BlockCopy(packet, 24, addrBytes, 0, 16);
            string key = new IPAddress(addrBytes).ToString();
            long exp6;
            if (StrictTspuIpv6s.TryGetValue(key, out exp6))
            {
                if (exp6 > nowTicks) return true;
                long removed;
                StrictTspuIpv6s.TryRemove(key, out removed);
            }
            return false;
        }

        public static bool IsBypassTargetIpv4(uint bigEndianIpv4)
        {
            if (bigEndianIpv4 == 0 || BypassTargetIpv4s.IsEmpty) return false;
            long exp;
            if (BypassTargetIpv4s.TryGetValue(bigEndianIpv4, out exp))
            {
                if (exp > DateTime.UtcNow.Ticks) return true;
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
                long exp;
                if (BypassTargetIpv4s.TryGetValue(dstIp, out exp))
                {
                    if (exp > nowTicks) return true;
                    long removed;
                    BypassTargetIpv4s.TryRemove(dstIp, out removed);
                }
                return false;
            }
            if (packetLen < 40 || BypassTargetIpv6s.IsEmpty) return false;
            byte[] addrBytes = new byte[16];
            Buffer.BlockCopy(packet, 24, addrBytes, 0, 16);
            string key = new IPAddress(addrBytes).ToString();
            long exp6;
            if (BypassTargetIpv6s.TryGetValue(key, out exp6))
            {
                if (exp6 > nowTicks) return true;
                long removed;
                BypassTargetIpv6s.TryRemove(key, out removed);
            }
            return false;
        }

        // =========================================================================
        // 7. Pure RFC 1035 DNS Wire Codec Helpers (Zero Network I/O)
        // =========================================================================

        public static int ClampWireReplyTtlSeconds(int rawTtlSeconds)
        {
            if (rawTtlSeconds <= 0) return WireReplyMaxTtlSeconds;
            if (rawTtlSeconds < WireReplyMinTtlSeconds) return WireReplyMinTtlSeconds;
            if (rawTtlSeconds > WireReplyMaxTtlSeconds) return WireReplyMaxTtlSeconds;
            return rawTtlSeconds;
        }

        public static byte[] BuildDnsQueryWire(string domain, int qtype)
        {
            using (var ms = new MemoryStream(64))
            {
                ms.WriteByte(0x00); ms.WriteByte(0x00);
                ms.WriteByte(0x01); ms.WriteByte(0x00);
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
                ms.WriteByte(0x00);
                ms.WriteByte((byte)((qtype >> 8) & 0xFF));
                ms.WriteByte((byte)(qtype & 0xFF));
                ms.WriteByte(0x00);
                ms.WriteByte(0x01);
                return ms.ToArray();
            }
        }

        public static byte[] BuildDnsARecordWire(byte[] queryWire, string domain, IPAddress[] ips, uint ttlSeconds)
        {
            if (queryWire == null) return null;
            return BuildDnsIpReplyWire(queryWire, 0, queryWire.Length, ips, 1, ttlSeconds);
        }

        public static byte[] BuildDnsIpReplyWire(byte[] queryWire, IPAddress[] ips, ushort qtype, uint ttlSeconds)
        {
            if (queryWire == null) return null;
            return BuildDnsIpReplyWire(queryWire, 0, queryWire.Length, ips, qtype, ttlSeconds);
        }

        /// <summary>
        /// Builds an RFC 1035 DNS NOERROR wire reply containing up to 8 A (qtype=1) or AAAA (qtype=28) records
        /// using NAME=0xC00C compression pointer echoing the original Question section.
        /// </summary>
        public static byte[] BuildDnsIpReplyWire(
            byte[] queryWire, int queryOffset, int queryLen,
            IPAddress[] ips, ushort qtype, uint ttlSeconds)
        {
            if (queryWire == null || queryOffset < 0 || queryLen < 17 ||
                queryOffset + queryLen > queryWire.Length || ips == null || ips.Length == 0)
                return null;
            if (qtype != 1 && qtype != 28)
                return null;

            int end = queryOffset + queryLen;
            int qEnd = queryOffset + 12;
            while (qEnd < end)
            {
                int l = queryWire[qEnd++] & 0xFF;
                if (l == 0) break;
                if (l > 63 || qEnd + l > end) return null;
                qEnd += l;
            }
            if (qEnd + 4 > end) return null;
            int questionEnd = qEnd + 4;
            int qWireLen = questionEnd - queryOffset;

            AddressFamily wantedFamily = (qtype == 28) ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            int expectedBytes = (qtype == 28) ? 16 : 4;
            var selected = new List<byte[]>(8);
            for (int i = 0; i < ips.Length && selected.Count < 8; i++)
            {
                if (ips[i] != null && ips[i].AddressFamily == wantedFamily)
                {
                    byte[] raw = ips[i].GetAddressBytes();
                    if (raw.Length == expectedBytes)
                        selected.Add(raw);
                }
            }
            if (selected.Count == 0) return null;

            uint clampedTtl = (uint)ClampWireReplyTtlSeconds((int)ttlSeconds);
            using (var ms = new MemoryStream(qWireLen + selected.Count * (12 + expectedBytes)))
            {
                ms.Write(queryWire, queryOffset, qWireLen);
                byte[] buf = ms.GetBuffer();
                buf[2] = 0x81; // QR=1, RD=1
                buf[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
                buf[4] = 0x00; buf[5] = 0x01; // QDCOUNT=1
                buf[6] = (byte)((selected.Count >> 8) & 0xFF);
                buf[7] = (byte)(selected.Count & 0xFF);
                buf[8] = 0x00; buf[9] = 0x00;
                buf[10] = 0x00; buf[11] = 0x00;

                ms.Position = qWireLen;
                for (int i = 0; i < selected.Count; i++)
                {
                    byte[] ipBytes = selected[i];
                    ms.WriteByte(0xC0); ms.WriteByte(0x0C);
                    ms.WriteByte((byte)((qtype >> 8) & 0xFF));
                    ms.WriteByte((byte)(qtype & 0xFF));
                    ms.WriteByte(0x00); ms.WriteByte(0x01); // CLASS=IN
                    ms.WriteByte((byte)((clampedTtl >> 24) & 0xFF));
                    ms.WriteByte((byte)((clampedTtl >> 16) & 0xFF));
                    ms.WriteByte((byte)((clampedTtl >> 8) & 0xFF));
                    ms.WriteByte((byte)(clampedTtl & 0xFF));
                    ms.WriteByte((byte)((expectedBytes >> 8) & 0xFF));
                    ms.WriteByte((byte)(expectedBytes & 0xFF));
                    ms.Write(ipBytes, 0, expectedBytes);
                }
                return ms.ToArray();
            }
        }

        /// <summary>
        /// Adapts a genuine authoritative negative reply (NXDOMAIN/NODATA with SOA) for inbound client delivery:
        /// validates QDCOUNT==1, patches Transaction ID, and sets QR=1, RD=1, RA=1 while preserving RCODE &amp; Authority SOA.
        /// Returns null if rawAuthReply is missing or malformed (caller should fall back to BuildDnsNxDomainWire / BuildEmptyNoErrorDnsWire).
        /// </summary>
        public static byte[] BuildDnsAuthNegativeReplyWire(byte[] rawAuthReply, ushort txId)
        {
            if (rawAuthReply == null || rawAuthReply.Length < 17 || rawAuthReply.Length > 1232)
                return null;
            int qdCount = ((rawAuthReply[4] & 0xFF) << 8) | (rawAuthReply[5] & 0xFF);
            if (qdCount != 1)
                return null;

            byte[] copy = new byte[rawAuthReply.Length];
            Buffer.BlockCopy(rawAuthReply, 0, copy, 0, rawAuthReply.Length);
            copy[0] = (byte)((txId >> 8) & 0xFF);
            copy[1] = (byte)(txId & 0xFF);
            copy[2] = (byte)((copy[2] & 0x78) | 0x81); // QR=1, preserve Opcode, clear AA/TC, set RD=1
            copy[3] = (byte)((copy[3] & 0x0F) | 0x80); // RA=1, preserve RCODE
            return copy;
        }

        public static byte[] BuildDnsAuthNegativeReplyWire(
            byte[] rawAuthReply, byte[] origQueryWire, int queryOffset, int queryLen,
            ushort txId, bool isNxDomain)
        {
            if (rawAuthReply != null && origQueryWire != null)
            {
                ushort origTx, origQtype, origQclass;
                string origQname;
                ushort authTx, authFlags, authAn, authNs, authAr, authQtype, authQclass;
                int authRcode;
                bool authTc;
                string authQname;
                if (PacketDesyncCodec.TryParseDnsQuery(origQueryWire, queryOffset, queryLen, out origTx, out origQname, out origQtype, out origQclass) &&
                    PacketDesyncCodec.TryInspectDnsReplyHeaderEx(rawAuthReply, 0, rawAuthReply.Length,
                        out authTx, out authFlags, out authRcode, out authTc,
                        out authAn, out authNs, out authAr,
                        out authQname, out authQtype, out authQclass) &&
                    authQtype == origQtype &&
                    string.Equals(authQname, origQname, StringComparison.OrdinalIgnoreCase))
                {
                    byte[] adapted = BuildDnsAuthNegativeReplyWire(rawAuthReply, txId);
                    if (adapted != null) return adapted;
                }
            }

            byte[] fallback = isNxDomain
                ? PacketDesyncCodec.BuildDnsNxDomainWire(origQueryWire, queryOffset, queryLen)
                : PacketDesyncCodec.BuildEmptyNoErrorDnsWire(origQueryWire, queryOffset, queryLen);
            if (fallback != null && fallback.Length >= 2)
            {
                fallback[0] = (byte)((txId >> 8) & 0xFF);
                fallback[1] = (byte)(txId & 0xFF);
            }
            return fallback;
        }

        public static IPAddress[] ParseDnsResponseWire(byte[] msg)
        {
            if (msg == null || msg.Length < 12) return new IPAddress[0];
            int flags = ((msg[2] & 0xFF) << 8) | (msg[3] & 0xFF);
            if ((flags & 0x0F) != 0) return new IPAddress[0];

            int qdCount = ((msg[4] & 0xFF) << 8) | (msg[5] & 0xFF);
            int anCount = ((msg[6] & 0xFF) << 8) | (msg[7] & 0xFF);
            int pos = 12;

            for (int q = 0; q < qdCount; q++)
            {
                pos = SkipDnsName(msg, pos);
                if (pos < 0 || pos + 4 > msg.Length) return new IPAddress[0];
                pos += 4;
            }

            var result = new List<IPAddress>();
            for (int a = 0; a < anCount; a++)
            {
                pos = SkipDnsName(msg, pos);
                if (pos < 0 || pos + 10 > msg.Length) break;
                int type = ((msg[pos] & 0xFF) << 8) | (msg[pos + 1] & 0xFF);
                int rdLen = ((msg[pos + 8] & 0xFF) << 8) | (msg[pos + 9] & 0xFF);
                pos += 10;
                if (pos + rdLen > msg.Length) break;
                if (type == 1 && rdLen == 4)
                {
                    byte[] ipBytes = new byte[4];
                    Buffer.BlockCopy(msg, pos, ipBytes, 0, 4);
                    result.Add(new IPAddress(ipBytes));
                }
                else if (type == 28 && rdLen == 16)
                {
                    byte[] ipBytes = new byte[16];
                    Buffer.BlockCopy(msg, pos, ipBytes, 0, 16);
                    result.Add(new IPAddress(ipBytes));
                }
                pos += rdLen;
            }
            return result.ToArray();
        }

        private static int SkipDnsName(byte[] msg, int pos)
        {
            int jumps = 0;
            while (pos < msg.Length)
            {
                int len = msg[pos] & 0xFF;
                if (len == 0) return pos + 1;
                if ((len & 0xC0) == 0xC0) return (pos + 1 < msg.Length) ? pos + 2 : -1;
                pos += 1 + len;
                if (++jumps > 128) return -1;
            }
            return -1;
        }
    }
}
