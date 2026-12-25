using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    public enum LocalAuthStatus
    {
        Failed = 0,
        SuccessIps = 1,
        AuthoritativeNxDomain = 2,
        AuthoritativeNoData = 3
    }

    public sealed class LocalAuthResult
    {
        public LocalAuthStatus Status;
        public IPAddress[] Addresses;
        public uint TtlSeconds;
        public byte[] RawWireReply;
        public bool UsedSegmentedTcp;
        public bool UsedEcsRetry;
    }

    /// <summary>
    /// NetPulse V4.1 Zero-3rdParty Local Authoritative Recursive DNS Resolver.
    /// Walks exclusively official IANA Root Servers -> TLD NS -> Domain Authoritative NS (RD=0)
    /// with RFC 9156 QNAME minimization, 200ms 2-NS UDP hedging, and automatic 3-segment 0ms TCP:53 fallback.
    /// Zero third-party recursive resolvers, zero DoH URLs, zero startup probes.
    /// </summary>
    public static class LocalAuthoritativeDns
    {
        private struct RescueCacheKey : IEquatable<RescueCacheKey>
        {
            public readonly string Qname;
            public readonly ushort Qtype;

            public RescueCacheKey(string qname, ushort qtype)
            {
                Qname = qname ?? string.Empty;
                Qtype = qtype;
            }

            public bool Equals(RescueCacheKey other) =>
                Qtype == other.Qtype && string.Equals(Qname, other.Qname, StringComparison.OrdinalIgnoreCase);

            public override bool Equals(object obj) => obj is RescueCacheKey other && Equals(other);

            public override int GetHashCode()
            {
                unchecked
                {
                    return (StringComparer.OrdinalIgnoreCase.GetHashCode(Qname) * 397) ^ Qtype;
                }
            }
        }

        private sealed class RescueCacheEntry
        {
            public LocalAuthResult Result;
            public long CachedAtUtcTicks;
            public long ExpiresAtUtcTicks;
        }

        private sealed class NsListCacheEntry
        {
            public IPAddress[] Addresses;
            public long ExpiresAtUtcTicks;
        }

        private sealed class ParsedDnsMessage
        {
            public ushort TxId;
            public ushort Flags;
            public bool IsResponse;
            public bool IsAuthoritative;
            public bool IsTruncated;
            public int Rcode;
            public ushort QdCount;
            public ushort AnCount;
            public ushort NsCount;
            public ushort ArCount;
            public string Qname;
            public ushort Qtype;
            public ushort Qclass;
            public bool HasSoa;
            public uint SoaMinTtl;
            public string DelegatedZone;
            public readonly Dictionary<string, string> CnameMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, uint> CnameTtl = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, List<IPAddress>> ARecords = new Dictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, uint> ATtl = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, List<IPAddress>> AaaaRecords = new Dictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, uint> AaaaTtl = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
            public readonly List<string> ReferralNsNames = new List<string>(8);
            public readonly Dictionary<string, List<IPAddress>> GlueIpv4ByName = new Dictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);

            public bool IsBareFakeNxDomain => Rcode == 3 && AnCount == 0 && NsCount == 0;
        }

        // Official IANA Root Server IPv4 hints (internic.net/domain/named.root), ordered by RU empirical RTT.
        private static readonly IPAddress[] IanaRootIpv4s = new IPAddress[]
        {
            IPAddress.Parse("193.0.14.129"),   // k.root-servers.net (RIPE NCC)
            IPAddress.Parse("199.7.83.42"),    // l.root-servers.net (ICANN)
            IPAddress.Parse("192.5.5.241"),    // f.root-servers.net (ISC)
            IPAddress.Parse("192.203.230.10"), // e.root-servers.net (NASA)
            IPAddress.Parse("199.7.91.13"),    // d.root-servers.net (UMD)
            IPAddress.Parse("192.33.4.12"),    // c.root-servers.net (Cogent)
            IPAddress.Parse("198.41.0.4"),     // a.root-servers.net (Verisign)
            IPAddress.Parse("202.12.27.33"),   // m.root-servers.net (WIDE)
            IPAddress.Parse("170.247.170.2")   // b.root-servers.net (USC-ISI, current official IPv4)
        };

        // Neutral EU /24 prefix bytes for RFC 7871 EDNS0 Client Subnet (OPT code=8) retry on GeoDNS AA NODATA.
        private static readonly byte[] EcsNeutralPrefixBytes = new byte[] { 95, 216, 0 };

        private const int MaxZoneNsCacheEntries = 512;
        private const int MaxNsIpCacheEntries = 512;
        private const int MaxRescuedCacheEntries = 1024;
        private const int MaxKnownRescuedHostEntries = 1024;
        private const int MaxZonePreferTcpEntries = 256;
        private const int MaxZonePreferEcsEntries = 128;
        private const int MaxIterativeSteps = 18;
        private const int MaxCnameHops = 8;
        private const int MaxGluelessDepth = 4;
        private const int MaxCompressionJumps = 32;
        private const int UdpHedgeDelayMs = 200;
        private const int UdpHopMaxBudgetMs = 700;
        private const int TcpHopMaxBudgetMs = 1100;
        private const short OwnSocketTtl = 117;
        private const uint RescuedSuccessMinTtlSeconds = 180u;
        private const uint RescuedSuccessMaxTtlSeconds = 600u;
        private const uint EcsNoDataCacheTtlSeconds = 300u;

        private static readonly long NsCacheTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        private static readonly long AuthNegativeCacheTtlTicks = TimeSpan.FromSeconds(30).Ticks;
        private static readonly long AuthEcsNoDataCacheTtlTicks = TimeSpan.FromSeconds(EcsNoDataCacheTtlSeconds).Ticks;
        private static readonly long FailCooldownTtlTicks = TimeSpan.FromSeconds(5).Ticks;
        private static readonly long PreferTcpLatchTicks = TimeSpan.FromMinutes(10).Ticks;
        private static readonly long PreferEcsLatchTicks = TimeSpan.FromMinutes(10).Ticks;
        private static readonly long OwnPortGraceTicks = TimeSpan.FromSeconds(2).Ticks;

        // Value: 0 while socket is open; UTC expiry ticks during 2s post-close grace window.
        public static readonly ConcurrentDictionary<ushort, long> OwnResolverUdpPorts =
            new ConcurrentDictionary<ushort, long>();

        private static readonly ConcurrentDictionary<string, NsListCacheEntry> ZoneNsCache =
            new ConcurrentDictionary<string, NsListCacheEntry>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, NsListCacheEntry> NsIpCache =
            new ConcurrentDictionary<string, NsListCacheEntry>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<RescueCacheKey, RescueCacheEntry> RescuedAnswerCache =
            new ConcurrentDictionary<RescueCacheKey, RescueCacheEntry>();

        private static readonly ConcurrentDictionary<string, long> KnownRescuedHosts =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, long> ZonePreferTcpUntil =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, long> ZonePreferEcsUntil =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private static readonly ConcurrentDictionary<string, int> ZoneConsecutiveUdpTimeouts =
            new ConcurrentDictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        private static readonly RNGCryptoServiceProvider CsRng = new RNGCryptoServiceProvider();
        private static readonly object RngLock = new object();
        private static readonly byte[] RngBuf = new byte[2];

        private static int _pruning;

        public static bool IsOwnResolverUdpPort(ushort port)
        {
            if (port == 0 || OwnResolverUdpPorts.IsEmpty) return false;
            long exp;
            if (!OwnResolverUdpPorts.TryGetValue(port, out exp)) return false;
            if (exp == 0 || exp > DateTime.UtcNow.Ticks) return true;
            long ignored;
            OwnResolverUdpPorts.TryRemove(port, out ignored);
            return false;
        }

        public static bool PreferSegmentedTcpActive
        {
            get
            {
                if (ZonePreferTcpUntil.IsEmpty) return false;
                long now = DateTime.UtcNow.Ticks;
                foreach (var kv in ZonePreferTcpUntil)
                {
                    if (kv.Value > now) return true;
                }
                return false;
            }
        }

        private static bool IsZonePreferringTcp(string zone)
        {
            if (string.IsNullOrEmpty(zone) || string.Equals(zone, ".", StringComparison.Ordinal) || zone.IndexOf('.') < 0)
                return false; // Root & TLD hops always remain UDP-primary
            if (ZonePreferTcpUntil.IsEmpty) return false;
            long exp;
            if (!ZonePreferTcpUntil.TryGetValue(zone, out exp)) return false;
            if (exp > DateTime.UtcNow.Ticks) return true;
            long ignored;
            ZonePreferTcpUntil.TryRemove(zone, out ignored);
            return false;
        }

        internal static bool IsZonePreferringTcpForTest(string zone) => IsZonePreferringTcp(zone);

        internal static bool IsZonePreferringEcs(string zone)
        {
            if (string.IsNullOrEmpty(zone) || string.Equals(zone, ".", StringComparison.Ordinal) || zone.IndexOf('.') < 0)
                return false;
            if (ZonePreferEcsUntil.IsEmpty) return false;
            long exp;
            if (!ZonePreferEcsUntil.TryGetValue(zone, out exp)) return false;
            if (exp > DateTime.UtcNow.Ticks) return true;
            long ignored;
            ZonePreferEcsUntil.TryRemove(zone, out ignored);
            return false;
        }

        internal static void LatchPreferEcs(string zone)
        {
            if (string.IsNullOrEmpty(zone) || string.Equals(zone, ".", StringComparison.Ordinal) || zone.IndexOf('.') < 0)
                return;
            if (PacketDesyncCodec.IsPureDomesticDomain(zone) ||
                PacketDesyncCodec.IsLocalOnlyHostname(zone) ||
                PacketDesyncCodec.IsAntiCheatDomain(zone))
                return;
            if (ZonePreferEcsUntil.Count >= MaxZonePreferEcsEntries)
                EvictHalf(ZonePreferEcsUntil);
            ZonePreferEcsUntil[zone] = DateTime.UtcNow.Ticks + PreferEcsLatchTicks;
        }

        internal static int ZoneNsCacheCountForTest => ZoneNsCache.Count;
        internal static int NsIpCacheCountForTest => NsIpCache.Count;
        internal static int RescuedAnswerCacheCountForTest => RescuedAnswerCache.Count;
        internal static IPAddress[] GetIanaRootHintsForTest() => (IPAddress[])IanaRootIpv4s.Clone();

        public static bool TryGetCachedRescue(string qname, ushort qtype, out LocalAuthResult result)
        {
            return TryGetCachedRescue(qname, qtype, out result, 0);
        }

        public static bool TryGetCachedRescue(string qname, ushort qtype, out LocalAuthResult result, int failedRetryMinAgeMs)
        {
            result = null;
            string clean = DohResolver.FastNormalizeHost(qname);
            if (clean.Length == 0) return false;

            RescueCacheKey key = new RescueCacheKey(clean, qtype);
            RescueCacheEntry entry;
            if (!RescuedAnswerCache.TryGetValue(key, out entry) || entry == null)
                return false;

            long nowTicks = DateTime.UtcNow.Ticks;
            if (entry.ExpiresAtUtcTicks <= nowTicks)
            {
                RescueCacheEntry ignored;
                RescuedAnswerCache.TryRemove(key, out ignored);
                return false;
            }

            if (failedRetryMinAgeMs > 0 &&
                entry.Result != null &&
                entry.Result.Status == LocalAuthStatus.Failed &&
                (nowTicks - entry.CachedAtUtcTicks) >= TimeSpan.FromMilliseconds(failedRetryMinAgeMs).Ticks)
            {
                return false;
            }

            result = entry.Result;
            return result != null;
        }

        public static bool IsKnownRescuedHost(string qname)
        {
            if (KnownRescuedHosts.IsEmpty || string.IsNullOrEmpty(qname)) return false;
            string clean = DohResolver.FastNormalizeHost(qname);
            if (clean.Length == 0) return false;

            long exp;
            if (!KnownRescuedHosts.TryGetValue(clean, out exp)) return false;
            if (exp > DateTime.UtcNow.Ticks) return true;

            long ignored;
            KnownRescuedHosts.TryRemove(clean, out ignored);
            return false;
        }

        public static Task<LocalAuthResult> ResolveAsync(string qname, ushort qtype, int totalTimeoutMs = 3500)
        {
            return ResolveAsync(qname, qtype, totalTimeoutMs, 0);
        }

        public static Task<LocalAuthResult> ResolveAsync(string qname, ushort qtype, int totalTimeoutMs, int failedRetryMinAgeMs)
        {
            return Task.Run(() => Resolve(qname, qtype, totalTimeoutMs, failedRetryMinAgeMs));
        }

        public static LocalAuthResult Resolve(string qname, ushort qtype, int totalTimeoutMs = 3500)
        {
            return Resolve(qname, qtype, totalTimeoutMs, 0);
        }

        public static LocalAuthResult Resolve(string qname, ushort qtype, int totalTimeoutMs, int failedRetryMinAgeMs)
        {
            string clean = DohResolver.FastNormalizeHost(qname);
            if (clean.Length == 0 || clean.Length > 253 || DohResolver.IsIpLiteral(clean))
            {
                return new LocalAuthResult { Status = LocalAuthStatus.Failed };
            }
            if (qtype != 1 && qtype != 28)
            {
                return new LocalAuthResult { Status = LocalAuthStatus.Failed };
            }

            LocalAuthResult cached;
            if (TryGetCachedRescue(clean, qtype, out cached, failedRetryMinAgeMs))
            {
                return cached;
            }

            int clampedTimeoutMs = Math.Max(500, Math.Min(totalTimeoutMs, 8000));
            long deadlineSwTicks = Stopwatch.GetTimestamp() +
                (long)(clampedTimeoutMs * (Stopwatch.Frequency / 1000.0));

            bool usedTcp = false;
            var activeSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            LocalAuthResult res = ResolveIterative(clean, qtype, deadlineSwTicks, 0, activeSet, ref usedTcp);
            if (res == null)
            {
                res = new LocalAuthResult { Status = LocalAuthStatus.Failed, UsedSegmentedTcp = usedTcp };
            }
            else
            {
                res.UsedSegmentedTcp = res.UsedSegmentedTcp || usedTcp;
            }

            StoreRescueResult(clean, qtype, res);
            return res;
        }

        public static void ClearCaches()
        {
            ZoneNsCache.Clear();
            NsIpCache.Clear();
            RescuedAnswerCache.Clear();
            KnownRescuedHosts.Clear();
            ZonePreferTcpUntil.Clear();
            ZonePreferEcsUntil.Clear();
            ZoneConsecutiveUdpTimeouts.Clear();
            OwnResolverUdpPorts.Clear();
        }

        public static void PruneCaches()
        {
            if (ZoneNsCache.IsEmpty && NsIpCache.IsEmpty && RescuedAnswerCache.IsEmpty &&
                KnownRescuedHosts.IsEmpty && ZonePreferTcpUntil.IsEmpty &&
                ZonePreferEcsUntil.IsEmpty && OwnResolverUdpPorts.IsEmpty)
                return;
            if (Interlocked.CompareExchange(ref _pruning, 1, 0) != 0)
                return;
            try
            {
                long now = DateTime.UtcNow.Ticks;
                PruneNsMap(ZoneNsCache, MaxZoneNsCacheEntries, now);
                PruneNsMap(NsIpCache, MaxNsIpCacheEntries, now);

                foreach (var kv in RescuedAnswerCache)
                {
                    if (kv.Value == null || kv.Value.ExpiresAtUtcTicks <= now)
                    {
                        RescueCacheEntry ignored;
                        RescuedAnswerCache.TryRemove(kv.Key, out ignored);
                    }
                }
                if (RescuedAnswerCache.Count > MaxRescuedCacheEntries)
                    EvictHalf(RescuedAnswerCache);

                foreach (var kv in KnownRescuedHosts)
                {
                    if (kv.Value <= now)
                    {
                        long ignored;
                        KnownRescuedHosts.TryRemove(kv.Key, out ignored);
                    }
                }
                if (KnownRescuedHosts.Count > MaxKnownRescuedHostEntries)
                    EvictHalf(KnownRescuedHosts);

                foreach (var kv in ZonePreferTcpUntil)
                {
                    if (kv.Value <= now)
                    {
                        long ignored;
                        int ignoredCnt;
                        ZonePreferTcpUntil.TryRemove(kv.Key, out ignored);
                        ZoneConsecutiveUdpTimeouts.TryRemove(kv.Key, out ignoredCnt);
                    }
                }
                if (ZonePreferTcpUntil.Count > MaxZonePreferTcpEntries)
                    EvictHalf(ZonePreferTcpUntil);
                foreach (var kv in ZonePreferEcsUntil)
                {
                    if (kv.Value <= now)
                    {
                        long ignored;
                        ZonePreferEcsUntil.TryRemove(kv.Key, out ignored);
                    }
                }
                if (ZonePreferEcsUntil.Count > MaxZonePreferEcsEntries)
                    EvictHalf(ZonePreferEcsUntil);
                if (ZoneConsecutiveUdpTimeouts.Count > MaxZonePreferTcpEntries)
                    EvictHalf(ZoneConsecutiveUdpTimeouts);

                PruneExpiredOwnPorts(now);
            }
            finally
            {
                Interlocked.Exchange(ref _pruning, 0);
            }
        }

        private static void PruneExpiredOwnPorts(long nowTicks)
        {
            foreach (var kv in OwnResolverUdpPorts)
            {
                if (kv.Value != 0 && kv.Value <= nowTicks)
                {
                    long ignored;
                    OwnResolverUdpPorts.TryRemove(kv.Key, out ignored);
                }
            }
        }

        private static void StoreRescueResult(string cleanHost, ushort qtype, LocalAuthResult res)
        {
            long now = DateTime.UtcNow.Ticks;
            if (RescuedAnswerCache.Count >= MaxRescuedCacheEntries)
            {
                PruneCaches();
            }

            long ttlTicks;
            if (res.Status == LocalAuthStatus.SuccessIps && res.Addresses != null && res.Addresses.Length > 0)
            {
                uint rawTtl = res.TtlSeconds == 0 ? RescuedSuccessMinTtlSeconds : res.TtlSeconds;
                uint flooredTtl = Math.Max(RescuedSuccessMinTtlSeconds, Math.Min(RescuedSuccessMaxTtlSeconds, rawTtl));
                res.TtlSeconds = flooredTtl;
                ttlTicks = TimeSpan.FromSeconds(flooredTtl).Ticks;

                if (KnownRescuedHosts.Count >= MaxKnownRescuedHostEntries)
                    EvictHalf(KnownRescuedHosts);
                KnownRescuedHosts[cleanHost] = now + ttlTicks;

                try { DohResolver.TrackBypassTargetIps(cleanHost, res.Addresses); } catch { }
            }
            else if (res.Status == LocalAuthStatus.AuthoritativeNoData && res.UsedEcsRetry)
            {
                res.TtlSeconds = EcsNoDataCacheTtlSeconds;
                ttlTicks = AuthEcsNoDataCacheTtlTicks;
            }
            else if (res.Status == LocalAuthStatus.AuthoritativeNxDomain || res.Status == LocalAuthStatus.AuthoritativeNoData)
            {
                res.TtlSeconds = 30;
                ttlTicks = AuthNegativeCacheTtlTicks;
            }
            else
            {
                ttlTicks = FailCooldownTtlTicks;
            }

            RescuedAnswerCache[new RescueCacheKey(cleanHost, qtype)] = new RescueCacheEntry
            {
                Result = res,
                CachedAtUtcTicks = now,
                ExpiresAtUtcTicks = now + ttlTicks
            };
        }

        // =========================================================================
        // Core Iterative Authoritative Resolution (IANA Root -> TLD -> Auth NS)
        // =========================================================================

        private static LocalAuthResult ResolveIterative(
            string initialTarget, ushort qtype, long deadlineSwTicks, int recursionDepth,
            HashSet<string> activeResolutions, ref bool usedSegmentedTcp)
        {
            if (recursionDepth > MaxGluelessDepth || string.IsNullOrEmpty(initialTarget))
            {
                return new LocalAuthResult { Status = LocalAuthStatus.Failed };
            }

            string activeKey = initialTarget + ":" + qtype;
            if (!activeResolutions.Add(activeKey))
            {
                return new LocalAuthResult { Status = LocalAuthStatus.Failed };
            }

            try
            {
                string target = initialTarget;
                string currentZone;
                IPAddress[] servers = FindDeepestCachedZone(target, out currentZone);
                bool disableQminForTarget = false;
                bool ecsRetriedForTarget = false;
                bool usedEcsRetry = false;
                int cnameHops = 0;
                var cnameVisited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { target };
                var visitedZonesForTarget = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                for (int step = 0; step < MaxIterativeSteps; step++)
                {
                    if (RemainingMs(deadlineSwTicks) <= 50)
                        break;

                    string nextQname;
                    ushort nextQtype;
                    SelectNextQuery(target, qtype, currentZone, disableQminForTarget, out nextQname, out nextQtype);

                    bool isLeafQuery = string.Equals(nextQname, target, StringComparison.OrdinalIgnoreCase);
                    bool nonDomesticLeafA = isLeafQuery && qtype == 1 &&
                        !string.Equals(currentZone, ".", StringComparison.Ordinal) &&
                        currentZone.IndexOf('.') >= 0 &&
                        !PacketDesyncCodec.IsPureDomesticDomain(initialTarget) &&
                        !PacketDesyncCodec.IsLocalOnlyHostname(initialTarget) &&
                        !PacketDesyncCodec.IsAntiCheatDomain(initialTarget);
                    bool useInitialEcs = nonDomesticLeafA && !ecsRetriedForTarget && IsZonePreferringEcs(currentZone);

                    byte[] rawResp;
                    ParsedDnsMessage msg;
                    bool hopUsedTcp;
                    if (useInitialEcs)
                    {
                        ecsRetriedForTarget = true;
                        usedEcsRetry = true;
                    }
                    if (!QueryHopAdaptive(currentZone, servers, nextQname, nextQtype, deadlineSwTicks, useInitialEcs, out rawResp, out msg, out hopUsedTcp))
                    {
                        // If a leaf non-domestic A query failed all non-ECS UDP+TCP attempts (e.g. GeoDNS NS dropping/SERVFAILing
                        // Russian source IPs on UDP:53 and timing out non-ECS TCP:53, like Tencent ns-open*.qq.com for workbuddy.ai),
                        // try 1 RFC 7871 ECS attempt before giving up!
                        bool canEcsOnFail = nonDomesticLeafA && !ecsRetriedForTarget &&
                            RemainingMs(deadlineSwTicks) > 120;
                        if (canEcsOnFail)
                        {
                            ecsRetriedForTarget = true;
                            usedEcsRetry = true;
                            bool ecsHopTcp;
                            if (QueryHopAdaptive(currentZone, servers, target, qtype, deadlineSwTicks, true, out rawResp, out msg, out ecsHopTcp))
                            {
                                hopUsedTcp = hopUsedTcp || ecsHopTcp;
                                if (msg.Rcode == 0 && msg.AnCount > 0)
                                {
                                    LatchPreferEcs(currentZone);
                                }
                            }
                            else
                            {
                                return new LocalAuthResult { Status = LocalAuthStatus.Failed, UsedSegmentedTcp = usedSegmentedTcp || hopUsedTcp || ecsHopTcp, UsedEcsRetry = true };
                            }
                        }
                        else
                        {
                            return new LocalAuthResult { Status = LocalAuthStatus.Failed, UsedSegmentedTcp = usedSegmentedTcp || hopUsedTcp, UsedEcsRetry = usedEcsRetry };
                        }
                    }
                    if (hopUsedTcp) usedSegmentedTcp = true;

                    bool isIntermediateQmin = !string.Equals(nextQname, target, StringComparison.OrdinalIgnoreCase);

                    if (isIntermediateQmin)
                    {
                        // Intermediate RFC 9156 QNAME-min step: follow strictly deeper non-authoritative referral if present;
                        // otherwise server is authoritative (or returned intermediate NXDOMAIN/NODATA/answer) -> query full target.
                        if (!msg.IsAuthoritative && msg.ReferralNsNames.Count > 0 &&
                            IsStrictlyDeeperZone(msg.DelegatedZone, currentZone, target))
                        {
                            string delZone;
                            IPAddress[] nextServers;
                            if (TryFollowReferral(msg, currentZone, target, deadlineSwTicks, recursionDepth, activeResolutions, ref usedSegmentedTcp, out delZone, out nextServers))
                            {
                                string zoneKey = delZone + "|" + target;
                                if (visitedZonesForTarget.Add(zoneKey))
                                {
                                    currentZone = delZone;
                                    servers = nextServers;
                                    continue;
                                }
                            }
                        }

                        disableQminForTarget = true;
                        continue;
                    }

                    bool isAuthGeoBogon = false;
                    // Final target query (nextQname == target)
                    if (msg.AnCount > 0)
                    {
                        IPAddress[] foundIps;
                        uint minTtl;
                        string terminalCname;
                        ResolveAnswerChain(msg, target, qtype, out foundIps, out minTtl, out terminalCname);

                        if (foundIps != null && foundIps.Length > 0)
                        {
                            bool keepLocal = PacketDesyncCodec.IsPureDomesticDomain(initialTarget) ||
                                             PacketDesyncCodec.IsLocalOnlyHostname(initialTarget);
                            IPAddress[] filtered = keepLocal ? foundIps : FilterValidPublicIps(foundIps);
                            if (filtered.Length > 0)
                            {
                                uint rawTtl = minTtl == 0 ? RescuedSuccessMinTtlSeconds : minTtl;
                                uint boundedTtl = Math.Max(RescuedSuccessMinTtlSeconds, Math.Min(RescuedSuccessMaxTtlSeconds, rawTtl));
                                return new LocalAuthResult
                                {
                                    Status = LocalAuthStatus.SuccessIps,
                                    Addresses = filtered,
                                    TtlSeconds = boundedTtl,
                                    RawWireReply = rawResp,
                                    UsedSegmentedTcp = usedSegmentedTcp,
                                    UsedEcsRetry = usedEcsRetry
                                };
                            }
                            if (!keepLocal && msg.Rcode == 0 && msg.IsAuthoritative && string.IsNullOrEmpty(terminalCname))
                            {
                                isAuthGeoBogon = true;
                            }
                        }

                        if (!string.IsNullOrEmpty(terminalCname) &&
                            !string.Equals(terminalCname, target, StringComparison.OrdinalIgnoreCase))
                        {
                            if (++cnameHops > MaxCnameHops || !cnameVisited.Add(terminalCname))
                            {
                                return new LocalAuthResult { Status = LocalAuthStatus.Failed, UsedSegmentedTcp = usedSegmentedTcp, UsedEcsRetry = usedEcsRetry };
                            }

                            // Check if CNAME target already has cached rescue IPs!
                            LocalAuthResult cnameCached;
                            if (TryGetCachedRescue(terminalCname, qtype, out cnameCached) &&
                                cnameCached.Status == LocalAuthStatus.SuccessIps &&
                                cnameCached.Addresses != null && cnameCached.Addresses.Length > 0)
                            {
                                return new LocalAuthResult
                                {
                                    Status = LocalAuthStatus.SuccessIps,
                                    Addresses = cnameCached.Addresses,
                                    TtlSeconds = cnameCached.TtlSeconds,
                                    RawWireReply = cnameCached.RawWireReply,
                                    UsedSegmentedTcp = usedSegmentedTcp || cnameCached.UsedSegmentedTcp,
                                    UsedEcsRetry = usedEcsRetry || cnameCached.UsedEcsRetry
                                };
                            }

                            target = terminalCname;
                            disableQminForTarget = false;
                            ecsRetriedForTarget = false;
                            servers = FindDeepestCachedZone(target, out currentZone);
                            continue;
                        }
                    }

                    // Genuine authoritative NXDOMAIN (must carry SOA or NS in Authority section)
                    if (msg.Rcode == 3 && (msg.HasSoa || msg.NsCount > 0))
                    {
                        return new LocalAuthResult
                        {
                            Status = LocalAuthStatus.AuthoritativeNxDomain,
                            Addresses = new IPAddress[0],
                            TtlSeconds = 30,
                            RawWireReply = rawResp,
                            UsedSegmentedTcp = usedSegmentedTcp,
                            UsedEcsRetry = usedEcsRetry
                        };
                    }

                    // Genuine authoritative NODATA (e.g. AAAA on IPv4-only host, or GeoDNS-suppressed A with SOA)
                    // OR authoritative GeoDNS bogon/sinkhole (e.g. AA=1 RCODE=0 A: 0.0.0.1 verified over TCP:53)
                    bool isAuthNoData = msg.Rcode == 0 && msg.IsAuthoritative && msg.AnCount == 0 &&
                        (msg.HasSoa || msg.ReferralNsNames.Count == 0);
                    if (isAuthNoData || isAuthGeoBogon)
                    {
                        // Universal RFC 7871 ECS retry (1 attempt) for non-domestic/non-AC A queries hitting GeoDNS AA NODATA or AA bogon
                        if (qtype == 1 && !ecsRetriedForTarget &&
                            !PacketDesyncCodec.IsPureDomesticDomain(initialTarget) &&
                            !PacketDesyncCodec.IsLocalOnlyHostname(initialTarget) &&
                            !PacketDesyncCodec.IsAntiCheatDomain(initialTarget) &&
                            RemainingMs(deadlineSwTicks) > 120)
                        {
                            ecsRetriedForTarget = true;
                            usedEcsRetry = true;
                            byte[] ecsRaw;
                            ParsedDnsMessage ecsMsg;
                            bool ecsTcp;
                            if (QueryHopAdaptive(currentZone, servers, target, qtype, deadlineSwTicks, true, out ecsRaw, out ecsMsg, out ecsTcp))
                            {
                                if (ecsTcp) usedSegmentedTcp = true;
                                if (ecsMsg.Rcode == 0 && ecsMsg.AnCount > 0)
                                {
                                    IPAddress[] ecsIps;
                                    uint ecsTtl;
                                    string ecsCname;
                                    ResolveAnswerChain(ecsMsg, target, qtype, out ecsIps, out ecsTtl, out ecsCname);
                                    if (ecsIps != null && ecsIps.Length > 0)
                                    {
                                        IPAddress[] filteredEcs = FilterValidPublicIps(ecsIps);
                                        if (filteredEcs.Length > 0)
                                        {
                                            if (isAuthGeoBogon) LatchPreferEcs(currentZone);
                                            uint rawEcsTtl = ecsTtl == 0 ? RescuedSuccessMinTtlSeconds : ecsTtl;
                                            uint boundedEcsTtl = Math.Max(RescuedSuccessMinTtlSeconds, Math.Min(RescuedSuccessMaxTtlSeconds, rawEcsTtl));
                                            return new LocalAuthResult
                                            {
                                                Status = LocalAuthStatus.SuccessIps,
                                                Addresses = filteredEcs,
                                                TtlSeconds = boundedEcsTtl,
                                                RawWireReply = ecsRaw,
                                                UsedSegmentedTcp = usedSegmentedTcp,
                                                UsedEcsRetry = true
                                            };
                                        }
                                    }
                                    if (!string.IsNullOrEmpty(ecsCname) &&
                                        !string.Equals(ecsCname, target, StringComparison.OrdinalIgnoreCase))
                                    {
                                        if (isAuthGeoBogon) LatchPreferEcs(currentZone);
                                        if (++cnameHops > MaxCnameHops || !cnameVisited.Add(ecsCname))
                                        {
                                            return new LocalAuthResult
                                            {
                                                Status = LocalAuthStatus.AuthoritativeNoData,
                                                Addresses = new IPAddress[0],
                                                TtlSeconds = EcsNoDataCacheTtlSeconds,
                                                RawWireReply = isAuthGeoBogon ? null : rawResp,
                                                UsedSegmentedTcp = usedSegmentedTcp,
                                                UsedEcsRetry = true
                                            };
                                        }
                                        LocalAuthResult cnameCached;
                                        if (TryGetCachedRescue(ecsCname, qtype, out cnameCached) &&
                                            cnameCached.Status == LocalAuthStatus.SuccessIps &&
                                            cnameCached.Addresses != null && cnameCached.Addresses.Length > 0)
                                        {
                                            return new LocalAuthResult
                                            {
                                                Status = LocalAuthStatus.SuccessIps,
                                                Addresses = cnameCached.Addresses,
                                                TtlSeconds = cnameCached.TtlSeconds,
                                                RawWireReply = cnameCached.RawWireReply,
                                                UsedSegmentedTcp = usedSegmentedTcp || cnameCached.UsedSegmentedTcp,
                                                UsedEcsRetry = true
                                            };
                                        }
                                        target = ecsCname;
                                        disableQminForTarget = false;
                                        ecsRetriedForTarget = false;
                                        servers = FindDeepestCachedZone(target, out currentZone);
                                        continue;
                                    }
                                }
                            }
                            return new LocalAuthResult
                            {
                                Status = LocalAuthStatus.AuthoritativeNoData,
                                Addresses = new IPAddress[0],
                                TtlSeconds = EcsNoDataCacheTtlSeconds,
                                RawWireReply = isAuthGeoBogon ? null : rawResp,
                                UsedSegmentedTcp = usedSegmentedTcp,
                                UsedEcsRetry = true
                            };
                        }

                        return new LocalAuthResult
                        {
                            Status = LocalAuthStatus.AuthoritativeNoData,
                            Addresses = new IPAddress[0],
                            TtlSeconds = usedEcsRetry ? EcsNoDataCacheTtlSeconds : 30u,
                            RawWireReply = isAuthGeoBogon ? null : rawResp,
                            UsedSegmentedTcp = usedSegmentedTcp,
                            UsedEcsRetry = usedEcsRetry
                        };
                    }

                    // Referral (NS in Authority section for a strictly deeper child zone)
                    if (!msg.IsAuthoritative && msg.ReferralNsNames.Count > 0 &&
                        IsStrictlyDeeperZone(msg.DelegatedZone, currentZone, target))
                    {
                        string delZone;
                        IPAddress[] nextServers;
                        if (TryFollowReferral(msg, currentZone, target, deadlineSwTicks, recursionDepth, activeResolutions, ref usedSegmentedTcp, out delZone, out nextServers))
                        {
                            string zoneKey = delZone + "|" + target;
                            if (!visitedZonesForTarget.Add(zoneKey))
                            {
                                return new LocalAuthResult { Status = LocalAuthStatus.Failed, UsedSegmentedTcp = usedSegmentedTcp };
                            }
                            currentZone = delZone;
                            servers = nextServers;
                            continue;
                        }

                        return new LocalAuthResult { Status = LocalAuthStatus.Failed, UsedSegmentedTcp = usedSegmentedTcp };
                    }

                    // Unhandled non-authoritative empty response or unexpected RCODE
                    return new LocalAuthResult { Status = LocalAuthStatus.Failed, UsedSegmentedTcp = usedSegmentedTcp };
                }

                return new LocalAuthResult { Status = LocalAuthStatus.Failed, UsedSegmentedTcp = usedSegmentedTcp };
            }
            finally
            {
                activeResolutions.Remove(activeKey);
            }
        }

        private static void SelectNextQuery(
            string target, ushort qtype, string currentZone, bool disableQmin,
            out string nextQname, out ushort nextQtype)
        {
            if (disableQmin || string.Equals(currentZone, target, StringComparison.OrdinalIgnoreCase))
            {
                nextQname = target;
                nextQtype = qtype;
                return;
            }

            string[] tLabels = target.Split('.');
            if (string.Equals(currentZone, ".", StringComparison.Ordinal))
            {
                if (tLabels.Length > 1)
                {
                    nextQname = tLabels[tLabels.Length - 1];
                    nextQtype = 2; // RFC 9156 / TLD-safe NS referral query (avoids ISP/TSPU UDP:53 A-query hijacks on TLD/2LD hops)
                    return;
                }
                nextQname = target;
                nextQtype = qtype;
                return;
            }

            string[] zLabels = currentZone.Split('.');
            if (tLabels.Length > zLabels.Length + 1)
            {
                int take = zLabels.Length + 1;
                nextQname = string.Join(".", tLabels, tLabels.Length - take, take);
                nextQtype = 2; // NS referral query avoids ISP/TSPU transparent UDP:53 interception on intermediate A queries (e.g. qq.com, dnse2.com, workbuddy.ai)
                return;
            }

            nextQname = target;
            nextQtype = qtype;
        }

        private static bool IsStrictlyDeeperZone(string delegatedZone, string currentZone, string target)
        {
            if (string.IsNullOrEmpty(delegatedZone) || string.IsNullOrEmpty(target))
                return false;
            bool isTargetInZone = string.Equals(target, delegatedZone, StringComparison.OrdinalIgnoreCase) ||
                                  target.EndsWith("." + delegatedZone, StringComparison.OrdinalIgnoreCase);
            if (!isTargetInZone)
                return false;
            if (string.Equals(currentZone, ".", StringComparison.Ordinal))
                return true;
            return delegatedZone.Length > currentZone.Length &&
                   delegatedZone.EndsWith("." + currentZone, StringComparison.OrdinalIgnoreCase);
        }

        private static bool TryFollowReferral(
            ParsedDnsMessage msg, string currentZone, string target,
            long deadlineSwTicks, int recursionDepth, HashSet<string> activeResolutions,
            ref bool usedSegmentedTcp, out string delegatedZone, out IPAddress[] nextServers)
        {
            delegatedZone = !string.IsNullOrEmpty(msg.DelegatedZone) ? msg.DelegatedZone : currentZone;
            nextServers = null;

            var collected = new List<IPAddress>(8);
            var seenIps = new HashSet<IPAddress>();
            long now = DateTime.UtcNow.Ticks;

            // 1. Collect IPv4 glue records (rrType==1 && rdLen==4 only) + cached NsIpCache hits
            for (int i = 0; i < msg.ReferralNsNames.Count; i++)
            {
                string nsName = msg.ReferralNsNames[i];
                List<IPAddress> glueIps;
                if (msg.GlueIpv4ByName.TryGetValue(nsName, out glueIps) && glueIps != null && glueIps.Count > 0)
                {
                    IPAddress[] validGlue = FilterValidPublicIps(glueIps.ToArray());
                    if (validGlue.Length > 0)
                    {
                        StoreNsMap(NsIpCache, MaxNsIpCacheEntries, nsName, validGlue, now);
                        for (int k = 0; k < validGlue.Length; k++)
                        {
                            if (seenIps.Add(validGlue[k])) collected.Add(validGlue[k]);
                        }
                        continue;
                    }
                }

                IPAddress[] cachedNsIps;
                if (TryGetNsMap(NsIpCache, nsName, now, out cachedNsIps))
                {
                    for (int k = 0; k < cachedNsIps.Length; k++)
                    {
                        if (seenIps.Add(cachedNsIps[k])) collected.Add(cachedNsIps[k]);
                    }
                }
            }

            // 2. Glueless referral (e.g. .org -> Cloudflare NS, .ai -> ns-open*.qq.com): resolve up to 2 NS hostnames until >= 2 IPs collected
            if (collected.Count < 2 && recursionDepth < MaxGluelessDepth)
            {
                int tried = 0;
                for (int i = 0; i < msg.ReferralNsNames.Count && tried < 2 && collected.Count < 2; i++)
                {
                    if (RemainingMs(deadlineSwTicks) <= 100) break;
                    string nsName = msg.ReferralNsNames[i];
                    if (string.IsNullOrEmpty(nsName)) continue;
                    // Guard against in-bailiwick glueless cycle (NS under the zone we're trying to delegate to!)
                    if (string.Equals(nsName, target, StringComparison.OrdinalIgnoreCase) ||
                        (!string.IsNullOrEmpty(delegatedZone) &&
                         (string.Equals(nsName, delegatedZone, StringComparison.OrdinalIgnoreCase) ||
                          nsName.EndsWith("." + delegatedZone, StringComparison.OrdinalIgnoreCase))))
                    {
                        continue;
                    }

                    tried++;
                    LocalAuthResult sub = ResolveIterative(nsName, 1, deadlineSwTicks, recursionDepth + 1, activeResolutions, ref usedSegmentedTcp);
                    if (sub != null && sub.Status == LocalAuthStatus.SuccessIps && sub.Addresses != null && sub.Addresses.Length > 0)
                    {
                        IPAddress[] validNs = FilterValidPublicIps(sub.Addresses);
                        if (validNs.Length > 0)
                        {
                            StoreNsMap(NsIpCache, MaxNsIpCacheEntries, nsName, validNs, DateTime.UtcNow.Ticks);
                            for (int k = 0; k < validNs.Length; k++)
                            {
                                if (seenIps.Add(validNs[k])) collected.Add(validNs[k]);
                            }
                        }
                    }
                }
            }

            if (collected.Count == 0) return false;

            nextServers = collected.ToArray();
            if (!string.IsNullOrEmpty(delegatedZone) && !string.Equals(delegatedZone, ".", StringComparison.Ordinal))
            {
                StoreNsMap(ZoneNsCache, MaxZoneNsCacheEntries, delegatedZone, nextServers, DateTime.UtcNow.Ticks);
            }
            return true;
        }

        private static IPAddress[] FindDeepestCachedZone(string domain, out string zone)
        {
            long now = DateTime.UtcNow.Ticks;
            string[] labels = domain.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                string candidate = string.Join(".", labels, i, labels.Length - i);
                IPAddress[] ips;
                if (TryGetNsMap(ZoneNsCache, candidate, now, out ips) && ips.Length > 0)
                {
                    zone = candidate;
                    return ips;
                }
            }
            zone = ".";
            return IanaRootIpv4s;
        }

        // =========================================================================
        // Adaptive Transport: 200ms 2-NS Hedged UDP:53 + 3-Seg 0ms TCP:53 Fallback
        // =========================================================================

        private static bool QueryHopAdaptive(
            string zone, IPAddress[] servers, string qname, ushort qtype, long deadlineSwTicks, bool useEcs,
            out byte[] rawResp, out ParsedDnsMessage parsed, out bool usedTcp)
        {
            rawResp = null;
            parsed = null;
            usedTcp = false;
            if (servers == null || servers.Length == 0) return false;

            bool preferTcp = !useEcs && IsZonePreferringTcp(zone);
            bool udpPoisoned = false;
            bool udpTimedOut = false;
            bool udpTruncated = false;

            if (!preferTcp)
            {
                int rem = RemainingMs(deadlineSwTicks);
                if (rem <= 50) return false;
                int udpBudget = Math.Min(UdpHopMaxBudgetMs, rem);

                if (QueryUdpHedged(servers, qname, qtype, udpBudget, useEcs,
                    out rawResp, out parsed, out udpTruncated, out udpPoisoned))
                {
                    if (!useEcs && !string.IsNullOrEmpty(zone))
                    {
                        int ignoredCnt;
                        ZoneConsecutiveUdpTimeouts.TryRemove(zone, out ignoredCnt);
                    }
                    return true;
                }
                if (!udpTruncated && !udpPoisoned)
                {
                    udpTimedOut = true;
                }
            }

            // Fallback to 3-segment 0ms TCP:53 on TC=1, UDP poisoning, UDP timeout, or active per-zone TCP latch
            int tcpRem = RemainingMs(deadlineSwTicks);
            if (tcpRem <= 80) return false;

            if (QueryTcpSegmented(servers, qname, qtype, deadlineSwTicks, useEcs, out rawResp, out parsed))
            {
                usedTcp = true;
                bool isGeoBogonReply = !useEcs && IsAuthoritativeTcpGeoBogonForEcs(parsed, qname, qtype);
                if (!useEcs && !isGeoBogonReply && !string.IsNullOrEmpty(zone) &&
                    !string.Equals(zone, ".", StringComparison.Ordinal) && zone.IndexOf('.') >= 0)
                {
                    if (udpPoisoned)
                    {
                        LatchPreferSegmentedTcp(zone);
                    }
                    else if (udpTimedOut && !udpTruncated)
                    {
                        int cnt = ZoneConsecutiveUdpTimeouts.AddOrUpdate(zone, 1, (_, prev) => prev + 1);
                        if (cnt >= 2)
                        {
                            LatchPreferSegmentedTcp(zone);
                        }
                    }
                }
                return true;
            }

            return false;
        }

        private static void LatchPreferSegmentedTcp(string zone)
        {
            if (string.IsNullOrEmpty(zone) || string.Equals(zone, ".", StringComparison.Ordinal) || zone.IndexOf('.') < 0)
                return;
            if (ZonePreferTcpUntil.Count >= MaxZonePreferTcpEntries)
                EvictHalf(ZonePreferTcpUntil);
            ZonePreferTcpUntil[zone] = DateTime.UtcNow.Ticks + PreferTcpLatchTicks;
        }

        private static bool QueryUdpHedged(
            IPAddress[] servers, string qname, ushort qtype, int budgetMs, bool useEcs,
            out byte[] rawResp, out ParsedDnsMessage parsed,
            out bool wasTruncated, out bool wasPoisoned)
        {
            rawResp = null;
            parsed = null;
            wasTruncated = false;
            wasPoisoned = false;

            bool isDomestic = PacketDesyncCodec.IsPureDomesticDomain(qname) ||
                              PacketDesyncCodec.IsLocalOnlyHostname(qname);

            Socket sock1 = null;
            Socket sock2 = null;
            ushort port1 = 0;
            ushort port2 = 0;
            IPAddress srv1 = servers[0];
            IPAddress srv2 = servers.Length >= 2 ? servers[1] : null;
            bool sock1Rejected = false;
            bool sock2Rejected = false;
            ushort tx1 = NextCsprngTxId();
            ushort tx2 = NextCsprngTxId();
            if (tx2 == tx1) tx2 = (ushort)((tx1 + 1) | 1);

            byte[] recvBuf = new byte[2048];
            var readList = new List<Socket>(2);
            long startSw = Stopwatch.GetTimestamp();
            double swTicksPerMs = Stopwatch.Frequency / 1000.0;
            long endSw = startSw + (long)(budgetMs * swTicksPerMs);
            long hedgeSw = startSw + (long)(UdpHedgeDelayMs * swTicksPerMs);

            try
            {
                sock1 = OpenOwnedUdpSocket(out port1);
                byte[] query1 = useEcs ? BuildIterativeQueryWireWithEcs(qname, qtype, tx1) : BuildIterativeQueryWire(qname, qtype, tx1);
                sock1.SendTo(query1, new IPEndPoint(srv1, 53));

                int badPackets = 0;
                while (true)
                {
                    long nowSw = Stopwatch.GetTimestamp();
                    if (nowSw >= endSw) break;

                    // Fire hedged 2nd NS query after 200ms (or immediately if 1st NS returned FORMERR/SERVFAIL/REFUSED)
                    if (sock2 == null && srv2 != null && (sock1Rejected || nowSw >= hedgeSw) && (endSw - nowSw) > (long)(60 * swTicksPerMs))
                    {
                        try
                        {
                            sock2 = OpenOwnedUdpSocket(out port2);
                            byte[] query2 = useEcs ? BuildIterativeQueryWireWithEcs(qname, qtype, tx2) : BuildIterativeQueryWire(qname, qtype, tx2);
                            sock2.SendTo(query2, new IPEndPoint(srv2, 53));
                        }
                        catch
                        {
                            CloseOwnedUdpSocket(ref sock2, ref port2);
                            srv2 = null;
                        }
                    }

                    if (sock1Rejected && (srv2 == null || sock2Rejected))
                        return false;

                    long nextWakeSw = (sock2 == null && srv2 != null && hedgeSw < endSw) ? hedgeSw : endSw;
                    int waitMs = Math.Max(1, (int)((nextWakeSw - nowSw) / swTicksPerMs));
                    int waitMicros = Math.Min(waitMs, 500) * 1000;

                    readList.Clear();
                    if (!sock1Rejected && sock1 != null) readList.Add(sock1);
                    if (!sock2Rejected && sock2 != null) readList.Add(sock2);
                    if (readList.Count == 0) break;

                    Socket.Select(readList, null, null, waitMicros);
                    if (readList.Count == 0) continue;

                    for (int i = 0; i < readList.Count; i++)
                    {
                        Socket readySock = readList[i];
                        bool isSock1 = (readySock == sock1);
                        IPAddress expectedIp = isSock1 ? srv1 : srv2;
                        ushort expectedTx = isSock1 ? tx1 : tx2;

                        EndPoint remoteEp = new IPEndPoint(IPAddress.Any, 0);
                        int got;
                        try
                        {
                            got = readySock.ReceiveFrom(recvBuf, 0, recvBuf.Length, SocketFlags.None, ref remoteEp);
                        }
                        catch
                        {
                            continue;
                        }

                        var remoteIpEp = remoteEp as IPEndPoint;
                        if (got < 12 || remoteIpEp == null || !remoteIpEp.Address.Equals(expectedIp))
                        {
                            if (++badPackets >= 12) return false;
                            continue;
                        }

                        ParsedDnsMessage msg;
                        if (!TryParseDnsMessage(recvBuf, got, out msg) ||
                            !msg.IsResponse ||
                            msg.TxId != expectedTx ||
                            msg.Qtype != qtype ||
                            !string.Equals(msg.Qname, qname, StringComparison.OrdinalIgnoreCase))
                        {
                            if (++badPackets >= 12) return false;
                            continue;
                        }

                        if (msg.IsTruncated)
                        {
                            wasTruncated = true;
                            return false;
                        }

                        // Skip FORMERR(1)/SERVFAIL(2)/REFUSED(5) (and NOTIMP(4) on ECS retry) to try sibling NS
                        if (msg.Rcode == 1 || msg.Rcode == 2 || msg.Rcode == 5 || (useEcs && msg.Rcode == 4))
                        {
                            if (isSock1) sock1Rejected = true;
                            else sock2Rejected = true;
                            continue;
                        }

                        // Detect inline TSPU UDP:53 poisoning (bare fake NXDOMAIN or sinkhole IP)
                        if (msg.IsBareFakeNxDomain ||
                            (!isDomestic && msg.AnCount > 0 && PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(recvBuf, 0, got, qname)))
                        {
                            wasPoisoned = true;
                            return false;
                        }

                        byte[] copy = new byte[got];
                        Buffer.BlockCopy(recvBuf, 0, copy, 0, got);
                        rawResp = copy;
                        parsed = msg;
                        return true;
                    }
                }
            }
            catch
            {
            }
            finally
            {
                CloseOwnedUdpSocket(ref sock1, ref port1);
                CloseOwnedUdpSocket(ref sock2, ref port2);
            }

            return false;
        }

        private static Socket OpenOwnedUdpSocket(out ushort localPort)
        {
            if (OwnResolverUdpPorts.Count >= 128)
                PruneExpiredOwnPorts(DateTime.UtcNow.Ticks);
            var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                sock.Bind(new IPEndPoint(IPAddress.Any, 0));
                sock.Ttl = OwnSocketTtl;
                localPort = (ushort)((IPEndPoint)sock.LocalEndPoint).Port;
                OwnResolverUdpPorts[localPort] = 0;
                return sock;
            }
            catch
            {
                try { sock.Close(); } catch { }
                throw;
            }
        }

        private static void CloseOwnedUdpSocket(ref Socket sock, ref ushort localPort)
        {
            if (localPort != 0)
            {
                // Keep closed UDP port registered for a 2s grace window so late hedged replies never trigger phantom rescues
                OwnResolverUdpPorts[localPort] = DateTime.UtcNow.Ticks + OwnPortGraceTicks;
                localPort = 0;
            }
            if (sock != null)
            {
                try { sock.Close(); } catch { }
                sock = null;
            }
        }

        private static bool QueryTcpSegmented(
            IPAddress[] servers, string qname, ushort qtype, long deadlineSwTicks, bool useEcs,
            out byte[] rawResp, out ParsedDnsMessage parsed)
        {
            rawResp = null;
            parsed = null;
            bool isDomestic = PacketDesyncCodec.IsPureDomesticDomain(qname) ||
                              PacketDesyncCodec.IsLocalOnlyHostname(qname);

            int maxAttempts = Math.Min(3, servers.Length);
            for (int attempt = 0; attempt < maxAttempts; attempt++)
            {
                int rem = RemainingMs(deadlineSwTicks);
                if (rem <= 80) break;
                int perTryMs = Math.Min(TcpHopMaxBudgetMs, rem);

                IPAddress srvIp = servers[attempt];
                ushort txId = NextCsprngTxId();
                byte[] queryWire = useEcs ? BuildIterativeQueryWireWithEcs(qname, qtype, txId) : BuildIterativeQueryWire(qname, qtype, txId);
                byte[] seg1, seg2, seg3;
                if (!BuildSegmentedTcpFrames(queryWire, qname, out seg1, out seg2, out seg3))
                    continue;

                Socket sock = null;
                try
                {
                    sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    sock.NoDelay = true;
                    sock.Ttl = OwnSocketTtl;

                    int connectMs = Math.Max(150, Math.Min(750, perTryMs / 2 + 150));
                    if (!ConnectWithTimeout(sock, srvIp, 53, connectMs))
                        continue;

                    int ioMs = Math.Max(150, Math.Min(perTryMs, RemainingMs(deadlineSwTicks)));
                    sock.SendTimeout = ioMs;
                    sock.ReceiveTimeout = ioMs;

                    // 3-segment 0ms RFC 1035 TCP byte-stream QNAME split (zero MSG_OOB, zero delays)
                    if (!SendAll(sock, seg1)) continue;
                    if (!SendAll(sock, seg2)) continue;
                    if (seg3 != null && seg3.Length > 0 && !SendAll(sock, seg3)) continue;

                    byte[] lenHdr = new byte[2];
                    if (!ReadExact(sock, lenHdr, 2)) continue;

                    int respLen = ((lenHdr[0] & 0xFF) << 8) | (lenHdr[1] & 0xFF);
                    if (respLen < 12 || respLen > 65535) continue;

                    byte[] respBuf = new byte[respLen];
                    if (!ReadExact(sock, respBuf, respLen)) continue;

                    ParsedDnsMessage msg;
                    if (!TryParseDnsMessage(respBuf, respLen, out msg) ||
                        !msg.IsResponse ||
                        msg.TxId != txId ||
                        msg.Qtype != qtype ||
                        !string.Equals(msg.Qname, qname, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    // Skip FORMERR(1)/SERVFAIL(2)/REFUSED(5) (and NOTIMP(4) on ECS retry) to try sibling NS
                    if (msg.Rcode == 1 || msg.Rcode == 2 || msg.Rcode == 5 || (useEcs && msg.Rcode == 4))
                    {
                        continue;
                    }

                    if (msg.IsBareFakeNxDomain)
                    {
                        continue;
                    }

                    if (!isDomestic && msg.AnCount > 0 && PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(respBuf, 0, respLen, qname))
                    {
                        // Over authentic 3-seg TCP:53 (TSPU-spoof-safe), accept non-ECS AA=1 RCODE=0 bogon answers
                        // containing ZERO valid public IPs and ZERO CNAME (e.g. Tencent GeoDNS A: 0.0.0.1 for workbuddy.ai)
                        // so ResolveIterative triggers RFC 7871 ECS retry. Still reject when useEcs == true!
                        if (!useEcs && IsAuthoritativeTcpGeoBogonForEcs(msg, qname, qtype))
                        {
                            rawResp = respBuf;
                            parsed = msg;
                            return true;
                        }
                        continue;
                    }

                    rawResp = respBuf;
                    parsed = msg;
                    return true;
                }
                catch
                {
                }
                finally
                {
                    if (sock != null)
                    {
                        try { sock.Close(); } catch { }
                    }
                }
            }

            return false;
        }

        internal static bool ShouldAcceptTcpGeoBogonForEcsForTest(byte[] respBuf, int respLen, string qname, ushort qtype, bool useEcs)
        {
            if (useEcs || respBuf == null || respLen < 12) return false;
            ParsedDnsMessage msg;
            if (!TryParseDnsMessage(respBuf, respLen, out msg) || !msg.IsResponse || msg.IsBareFakeNxDomain)
                return false;
            if (!PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(respBuf, 0, respLen, qname))
                return false;
            return IsAuthoritativeTcpGeoBogonForEcs(msg, qname, qtype);
        }

        private static bool IsAuthoritativeTcpGeoBogonForEcs(ParsedDnsMessage msg, string qname, ushort qtype)
        {
            if (msg == null || !msg.IsAuthoritative || msg.Rcode != 0 || msg.AnCount <= 0)
                return false;
            IPAddress[] ips;
            uint ttl;
            string cname;
            ResolveAnswerChain(msg, qname, qtype, out ips, out ttl, out cname);
            if (!string.IsNullOrEmpty(cname)) return false;
            if (ips == null || ips.Length == 0) return false;
            return FilterValidPublicIps(ips).Length == 0;
        }

        private static bool ConnectWithTimeout(Socket sock, IPAddress ip, int port, int timeoutMs)
        {
            sock.Blocking = false;
            try
            {
                sock.Connect(new IPEndPoint(ip, port));
                sock.Blocking = true;
                return true;
            }
            catch (SocketException ex)
            {
                if (ex.SocketErrorCode != SocketError.WouldBlock &&
                    ex.SocketErrorCode != SocketError.InProgress)
                {
                    return false;
                }
            }

            var writeList = new List<Socket>(1) { sock };
            var errorList = new List<Socket>(1) { sock };
            Socket.Select(null, writeList, errorList, Math.Max(1, timeoutMs) * 1000);
            if (errorList.Count > 0 || writeList.Count == 0)
                return false;

            int sockErr = (int)sock.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Error);
            if (sockErr != 0)
                return false;

            sock.Blocking = true;
            return true;
        }

        private static bool SendAll(Socket sock, byte[] data)
        {
            if (data == null || data.Length == 0) return true;
            int sentTotal = 0;
            while (sentTotal < data.Length)
            {
                int n = sock.Send(data, sentTotal, data.Length - sentTotal, SocketFlags.None);
                if (n <= 0) return false;
                sentTotal += n;
            }
            return true;
        }

        private static bool ReadExact(Socket sock, byte[] buf, int count)
        {
            int gotTotal = 0;
            while (gotTotal < count)
            {
                int n = sock.Receive(buf, gotTotal, count - gotTotal, SocketFlags.None);
                if (n <= 0) return false;
                gotTotal += n;
            }
            return true;
        }

        // =========================================================================
        // RFC 1035 Wire Codec, Strict Backward-Only 0xC0 Decoder & TCP Segmentation
        // =========================================================================

        private static byte[] BuildIterativeQueryWire(string qname, ushort qtype, ushort txId)
        {
            using (var ms = new MemoryStream(64))
            {
                ms.WriteByte((byte)((txId >> 8) & 0xFF));
                ms.WriteByte((byte)(txId & 0xFF));
                ms.WriteByte(0x00); // RD=0 (authoritative iterative query)
                ms.WriteByte(0x00);
                ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
                ms.WriteByte(0x00); ms.WriteByte(0x00);
                ms.WriteByte(0x00); ms.WriteByte(0x00);
                ms.WriteByte(0x00); ms.WriteByte(0x00);

                WriteQnameAndTail(ms, qname, qtype);
                return ms.ToArray();
            }
        }

        internal static byte[] BuildIterativeQueryWireWithEcs(string qname, ushort qtype, ushort txId)
        {
            using (var ms = new MemoryStream(96))
            {
                ms.WriteByte((byte)((txId >> 8) & 0xFF));
                ms.WriteByte((byte)(txId & 0xFF));
                ms.WriteByte(0x00); // RD=0 (authoritative iterative query)
                ms.WriteByte(0x00);
                ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
                ms.WriteByte(0x00); ms.WriteByte(0x00); // ANCOUNT=0
                ms.WriteByte(0x00); ms.WriteByte(0x00); // NSCOUNT=0
                ms.WriteByte(0x00); ms.WriteByte(0x01); // ARCOUNT=1 (EDNS0 OPT)

                WriteQnameAndTail(ms, qname, qtype);

                // EDNS0 OPT RR (RFC 6891) + RFC 7871 Client Subnet (OPT code=8, family=1 IPv4 /24, scope=0)
                ms.WriteByte(0x00);                     // NAME = root
                ms.WriteByte(0x00); ms.WriteByte(0x29); // TYPE = 41 (OPT)
                ms.WriteByte(0x04); ms.WriteByte(0xD0); // CLASS = 1232 (UDP payload size)
                ms.WriteByte(0x00); ms.WriteByte(0x00); // extended RCODE / EDNS version = 0
                ms.WriteByte(0x00); ms.WriteByte(0x00); // EDNS flags = 0
                ms.WriteByte(0x00); ms.WriteByte(0x0B); // RDLENGTH = 11 bytes (4 + 7)
                ms.WriteByte(0x00); ms.WriteByte(0x08); // OPTION-CODE = 8 (CLIENT-SUBNET)
                ms.WriteByte(0x00); ms.WriteByte(0x07); // OPTION-LENGTH = 7 bytes
                ms.WriteByte(0x00); ms.WriteByte(0x01); // FAMILY = 1 (IPv4)
                ms.WriteByte(0x18);                     // SOURCE PREFIX-LENGTH = 24
                ms.WriteByte(0x00);                     // SCOPE PREFIX-LENGTH = 0
                ms.Write(EcsNeutralPrefixBytes, 0, 3);  // Neutral EU /24 prefix bytes (zero 3rd-party DNS)
                return ms.ToArray();
            }
        }

        private static void WriteQnameAndTail(MemoryStream ms, string qname, ushort qtype)
        {
            string trimmed = (qname ?? string.Empty).Trim('.');
            if (trimmed.Length > 0)
            {
                string[] labels = trimmed.Split('.');
                for (int i = 0; i < labels.Length; i++)
                {
                    byte[] lb = Encoding.ASCII.GetBytes(labels[i]);
                    ms.WriteByte((byte)lb.Length);
                    ms.Write(lb, 0, lb.Length);
                }
            }
            ms.WriteByte(0x00);
            ms.WriteByte((byte)((qtype >> 8) & 0xFF));
            ms.WriteByte((byte)(qtype & 0xFF));
            ms.WriteByte(0x00); ms.WriteByte(0x01); // CLASS=IN
        }

        internal static bool BuildSegmentedTcpFrames(
            byte[] queryWire, string qname,
            out byte[] seg1, out byte[] seg2, out byte[] seg3)
        {
            seg1 = null;
            seg2 = null;
            seg3 = null;
            if (queryWire == null || queryWire.Length < 17 || queryWire.Length > 65533)
                return false;

            int framedLen = 2 + queryWire.Length;
            byte[] framed = new byte[framedLen];
            framed[0] = (byte)((queryWire.Length >> 8) & 0xFF);
            framed[1] = (byte)(queryWire.Length & 0xFF);
            Buffer.BlockCopy(queryWire, 0, framed, 2, queryWire.Length);

            // Walk QNAME labels starting at queryWire offset 12
            int pos = 12;
            var labelStarts = new List<int>(8);
            var labelLens = new List<int>(8);
            int qnameEndInQuery = -1;
            while (pos < queryWire.Length)
            {
                int l = queryWire[pos] & 0xFF;
                if (l == 0)
                {
                    qnameEndInQuery = pos + 1;
                    break;
                }
                if (l > 63 || pos + 1 + l > queryWire.Length)
                    return false;
                labelStarts.Add(pos);
                labelLens.Add(l);
                pos += 1 + l;
            }
            if (qnameEndInQuery < 0 || qnameEndInQuery + 4 > queryWire.Length)
                return false;

            const int qnameStartInFramed = 14; // 2B TCP len + 12B DNS header
            int qnameLen = qnameEndInQuery - 12;

            if (labelStarts.Count == 0 || qnameLen < 3)
            {
                // Root-only degenerate QNAME fallback: 2 segments
                seg1 = new byte[qnameStartInFramed];
                Buffer.BlockCopy(framed, 0, seg1, 0, qnameStartInFramed);
                seg2 = new byte[framedLen - qnameStartInFramed];
                Buffer.BlockCopy(framed, qnameStartInFramed, seg2, 0, seg2.Length);
                seg3 = new byte[0];
                return true;
            }

            // Pick SLD (second-to-last label if >=2 labels, else single label) midpoint strictly inside QNAME
            int pickIdx = labelStarts.Count >= 2 ? (labelStarts.Count - 2) : 0;
            int lblStart = labelStarts[pickIdx];
            int lblLen = labelLens[pickIdx];
            int midInQuery = lblStart + 1 + Math.Max(1, lblLen / 2);
            int midInFramed = 2 + midInQuery;
            int maxExclusive = 2 + qnameEndInQuery - 1;
            if (midInFramed <= qnameStartInFramed) midInFramed = qnameStartInFramed + 1;
            if (midInFramed > maxExclusive) midInFramed = maxExclusive;

            int seg2Len = midInFramed - qnameStartInFramed;
            int seg3Len = framedLen - midInFramed;
            if (seg2Len <= 0 || seg3Len <= 0)
            {
                seg1 = new byte[qnameStartInFramed];
                Buffer.BlockCopy(framed, 0, seg1, 0, qnameStartInFramed);
                seg2 = new byte[framedLen - qnameStartInFramed];
                Buffer.BlockCopy(framed, qnameStartInFramed, seg2, 0, seg2.Length);
                seg3 = new byte[0];
                return true;
            }

            seg1 = new byte[qnameStartInFramed];
            Buffer.BlockCopy(framed, 0, seg1, 0, qnameStartInFramed);

            seg2 = new byte[seg2Len];
            Buffer.BlockCopy(framed, qnameStartInFramed, seg2, 0, seg2Len);

            seg3 = new byte[seg3Len];
            Buffer.BlockCopy(framed, midInFramed, seg3, 0, seg3Len);
            return true;
        }

        /// <summary>
        /// Strict RFC 1035 DNS name decoder:
        /// - Backward-only 0xC0 compression pointers (target >= 12, target &lt; curPos, strictly decreasing target)
        /// - Max 32 pointer jumps
        /// - Rejects reserved label bits 0x40 / 0x80
        /// - Enforces label &lt;= 63 bytes and total name &lt;= 253 chars
        /// </summary>
        internal static bool TryReadDnsName(byte[] msg, int msgLen, ref int offset, out string name)
        {
            name = null;
            if (msg == null || msgLen < 12 || msgLen > msg.Length || offset < 0 || offset >= msgLen)
                return false;

            int pos = offset;
            int endOffset = -1;
            int minPointerTarget = msgLen;
            int jumps = 0;
            var sb = new StringBuilder(64);

            while (pos < msgLen)
            {
                byte b = msg[pos];
                if (b == 0)
                {
                    if (endOffset < 0) endOffset = pos + 1;
                    offset = endOffset;
                    name = sb.ToString();
                    return true;
                }

                int topBits = b & 0xC0;
                if (topBits == 0xC0)
                {
                    if (pos + 1 >= msgLen) return false;
                    int ptr = ((b & 0x3F) << 8) | (msg[pos + 1] & 0xFF);
                    // Strict backward-only pointer target prevents both forward jumps and pointer cycles
                    if (ptr < 12 || ptr >= pos || ptr >= minPointerTarget)
                        return false;
                    if (++jumps > MaxCompressionJumps)
                        return false;
                    if (endOffset < 0) endOffset = pos + 2;
                    minPointerTarget = ptr;
                    pos = ptr;
                    continue;
                }

                // Reject reserved label bits (0x40 / 0x80)
                if (topBits != 0)
                    return false;

                int labelLen = b;
                if (labelLen > 63 || pos + 1 + labelLen > msgLen)
                    return false;

                int needed = sb.Length + (sb.Length > 0 ? 1 : 0) + labelLen;
                if (needed > 253)
                    return false;

                if (sb.Length > 0) sb.Append('.');
                pos++;
                for (int i = 0; i < labelLen; i++)
                {
                    sb.Append(char.ToLowerInvariant((char)msg[pos++]));
                }
            }

            return false;
        }

        private static bool TryParseDnsMessage(byte[] buf, int len, out ParsedDnsMessage msg)
        {
            msg = null;
            if (buf == null || len < 12 || len > buf.Length) return false;

            var m = new ParsedDnsMessage
            {
                TxId = ParsedPacket.ReadUInt16Be(buf, 0),
                Flags = ParsedPacket.ReadUInt16Be(buf, 2),
                QdCount = ParsedPacket.ReadUInt16Be(buf, 4),
                AnCount = ParsedPacket.ReadUInt16Be(buf, 6),
                NsCount = ParsedPacket.ReadUInt16Be(buf, 8),
                ArCount = ParsedPacket.ReadUInt16Be(buf, 10)
            };
            m.IsResponse = (m.Flags & 0x8000) != 0;
            m.IsAuthoritative = (m.Flags & 0x0400) != 0;
            m.IsTruncated = (m.Flags & 0x0200) != 0;
            m.Rcode = m.Flags & 0x0F;

            int pos = 12;
            for (int q = 0; q < m.QdCount; q++)
            {
                string qn;
                if (!TryReadDnsName(buf, len, ref pos, out qn) || pos + 4 > len)
                    return false;
                ushort qt = ParsedPacket.ReadUInt16Be(buf, pos);
                ushort qc = ParsedPacket.ReadUInt16Be(buf, pos + 2);
                pos += 4;
                if (q == 0)
                {
                    m.Qname = qn;
                    m.Qtype = qt;
                    m.Qclass = qc;
                }
            }

            // Answer section
            for (int a = 0; a < m.AnCount; a++)
            {
                string rname;
                if (!TryReadDnsName(buf, len, ref pos, out rname) || pos + 10 > len)
                    return false;
                ushort rtype = ParsedPacket.ReadUInt16Be(buf, pos);
                ushort rclass = ParsedPacket.ReadUInt16Be(buf, pos + 2);
                uint rttl = ParsedPacket.ReadUInt32Be(buf, pos + 4);
                ushort rdlen = ParsedPacket.ReadUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > len) return false;
                int rdataStart = pos;
                pos += rdlen;

                if (rclass != 1) continue;

                if (rtype == 1 && rdlen == 4)
                {
                    byte[] ip4 = new byte[4];
                    Buffer.BlockCopy(buf, rdataStart, ip4, 0, 4);
                    AddIpRecord(m.ARecords, m.ATtl, rname, new IPAddress(ip4), rttl);
                }
                else if (rtype == 28 && rdlen == 16)
                {
                    byte[] ip6 = new byte[16];
                    Buffer.BlockCopy(buf, rdataStart, ip6, 0, 16);
                    AddIpRecord(m.AaaaRecords, m.AaaaTtl, rname, new IPAddress(ip6), rttl);
                }
                else if (rtype == 5)
                {
                    int tmp = rdataStart;
                    string cnameTarget;
                    if (TryReadDnsName(buf, len, ref tmp, out cnameTarget) && !string.IsNullOrEmpty(cnameTarget))
                    {
                        m.CnameMap[rname] = cnameTarget;
                        uint prevTtl;
                        m.CnameTtl[rname] = m.CnameTtl.TryGetValue(rname, out prevTtl) ? Math.Min(prevTtl, rttl) : rttl;
                    }
                }
            }

            // Authority section
            for (int n = 0; n < m.NsCount; n++)
            {
                string rname;
                if (!TryReadDnsName(buf, len, ref pos, out rname) || pos + 10 > len)
                    return false;
                ushort rtype = ParsedPacket.ReadUInt16Be(buf, pos);
                ushort rclass = ParsedPacket.ReadUInt16Be(buf, pos + 2);
                ushort rdlen = ParsedPacket.ReadUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > len) return false;
                int rdataStart = pos;
                pos += rdlen;

                if (rclass != 1) continue;

                if (rtype == 2)
                {
                    int tmp = rdataStart;
                    string nsHost;
                    if (TryReadDnsName(buf, len, ref tmp, out nsHost) && !string.IsNullOrEmpty(nsHost))
                    {
                        if (string.IsNullOrEmpty(m.DelegatedZone)) m.DelegatedZone = rname;
                        if (!ContainsIgnoreCase(m.ReferralNsNames, nsHost))
                            m.ReferralNsNames.Add(nsHost);
                    }
                }
                else if (rtype == 6)
                {
                    m.HasSoa = true;
                    int tmp = rdataStart;
                    string mname, rnameSoa;
                    if (TryReadDnsName(buf, len, ref tmp, out mname) &&
                        TryReadDnsName(buf, len, ref tmp, out rnameSoa) &&
                        tmp + 20 <= rdataStart + rdlen)
                    {
                        m.SoaMinTtl = ParsedPacket.ReadUInt32Be(buf, tmp + 16);
                    }
                }
            }

            // Additional section (IPv4 glue only: rrType==1 && rdLen==4)
            for (int r = 0; r < m.ArCount; r++)
            {
                if (pos >= len) break;
                string rname;
                if (!TryReadDnsName(buf, len, ref pos, out rname) || pos + 10 > len)
                    break;
                ushort rtype = ParsedPacket.ReadUInt16Be(buf, pos);
                ushort rclass = ParsedPacket.ReadUInt16Be(buf, pos + 2);
                ushort rdlen = ParsedPacket.ReadUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > len) break;
                int rdataStart = pos;
                pos += rdlen;

                if (rclass == 1 && rtype == 1 && rdlen == 4 && !string.IsNullOrEmpty(rname))
                {
                    byte[] ip4 = new byte[4];
                    Buffer.BlockCopy(buf, rdataStart, ip4, 0, 4);
                    List<IPAddress> list;
                    if (!m.GlueIpv4ByName.TryGetValue(rname, out list))
                    {
                        list = new List<IPAddress>(2);
                        m.GlueIpv4ByName[rname] = list;
                    }
                    list.Add(new IPAddress(ip4));
                }
            }

            msg = m;
            return true;
        }

        /// <summary>
        /// Walks arbitrary-order CNAME + A/AAAA Answer bundles starting from queryName (max 8 hops, cycle guard).
        /// Handles bundles such as [CNAME a -> b, A c -> ip, CNAME b -> c] in a single pass.
        /// </summary>
        private static void ResolveAnswerChain(
            ParsedDnsMessage msg, string queryName, ushort qtype,
            out IPAddress[] resolvedIps, out uint minTtl, out string terminalCname)
        {
            resolvedIps = new IPAddress[0];
            minTtl = 300;
            terminalCname = null;
            if (msg == null || string.IsNullOrEmpty(queryName)) return;

            var ipMap = (qtype == 28) ? msg.AaaaRecords : msg.ARecords;
            var ttlMap = (qtype == 28) ? msg.AaaaTtl : msg.ATtl;

            string cur = queryName;
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { cur };
            uint trackedTtl = uint.MaxValue;

            for (int hop = 0; hop <= MaxCnameHops; hop++)
            {
                List<IPAddress> ips;
                if (ipMap.TryGetValue(cur, out ips) && ips != null && ips.Count > 0)
                {
                    uint ipTtl;
                    if (ttlMap.TryGetValue(cur, out ipTtl))
                        trackedTtl = Math.Min(trackedTtl, ipTtl);
                    resolvedIps = ips.ToArray();
                    minTtl = trackedTtl == uint.MaxValue ? 300u : trackedTtl;
                    return;
                }

                string nextTarget;
                if (msg.CnameMap.TryGetValue(cur, out nextTarget) && !string.IsNullOrEmpty(nextTarget))
                {
                    uint cTtl;
                    if (msg.CnameTtl.TryGetValue(cur, out cTtl))
                        trackedTtl = Math.Min(trackedTtl, cTtl);
                    if (!visited.Add(nextTarget))
                        break; // CNAME loop guard
                    cur = nextTarget;
                    terminalCname = cur;
                    continue;
                }

                break;
            }

            minTtl = trackedTtl == uint.MaxValue ? 300u : trackedTtl;
        }

        internal static bool ParseDnsMessageForTest(
            byte[] msg, int msgLen,
            out int rcode, out bool aa, out bool tc,
            out string qname, out ushort qtype,
            out IPAddress[] resolvedIps, out uint minTtl,
            out string terminalCname, out bool hasSoa,
            out string delegatedZone, out string[] referralNsNames,
            out IPAddress[] referralGlueIpv4s)
        {
            rcode = -1;
            aa = false;
            tc = false;
            qname = null;
            qtype = 0;
            resolvedIps = new IPAddress[0];
            minTtl = 0;
            terminalCname = null;
            hasSoa = false;
            delegatedZone = null;
            referralNsNames = new string[0];
            referralGlueIpv4s = new IPAddress[0];

            ParsedDnsMessage parsed;
            if (!TryParseDnsMessage(msg, msgLen, out parsed))
                return false;

            rcode = parsed.Rcode;
            aa = parsed.IsAuthoritative;
            tc = parsed.IsTruncated;
            qname = parsed.Qname;
            qtype = parsed.Qtype;
            hasSoa = parsed.HasSoa;
            delegatedZone = parsed.DelegatedZone;
            referralNsNames = parsed.ReferralNsNames.ToArray();

            var glue = new List<IPAddress>();
            for (int i = 0; i < parsed.ReferralNsNames.Count; i++)
            {
                List<IPAddress> list;
                if (parsed.GlueIpv4ByName.TryGetValue(parsed.ReferralNsNames[i], out list) && list != null)
                {
                    for (int k = 0; k < list.Count; k++) glue.Add(list[k]);
                }
            }
            referralGlueIpv4s = glue.ToArray();

            ResolveAnswerChain(parsed, parsed.Qname, parsed.Qtype, out resolvedIps, out minTtl, out terminalCname);
            return true;
        }

        // =========================================================================
        // Small Utilities
        // =========================================================================

        private static ushort NextCsprngTxId()
        {
            lock (RngLock)
            {
                CsRng.GetBytes(RngBuf);
                ushort v = (ushort)((RngBuf[0] << 8) | RngBuf[1]);
                return v == 0 ? (ushort)1 : v;
            }
        }

        private static int RemainingMs(long deadlineSwTicks)
        {
            long diff = deadlineSwTicks - Stopwatch.GetTimestamp();
            if (diff <= 0) return 0;
            return (int)(diff * 1000L / Stopwatch.Frequency);
        }

        private static void AddIpRecord(
            Dictionary<string, List<IPAddress>> map, Dictionary<string, uint> ttlMap,
            string owner, IPAddress ip, uint ttl)
        {
            List<IPAddress> list;
            if (!map.TryGetValue(owner, out list))
            {
                list = new List<IPAddress>(4);
                map[owner] = list;
            }
            if (!list.Contains(ip)) list.Add(ip);

            uint prev;
            ttlMap[owner] = ttlMap.TryGetValue(owner, out prev) ? Math.Min(prev, ttl) : ttl;
        }

        private static bool ContainsIgnoreCase(List<string> list, string val)
        {
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i], val, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static IPAddress[] FilterValidPublicIps(IPAddress[] ips)
        {
            if (ips == null || ips.Length == 0) return new IPAddress[0];
            var list = new List<IPAddress>(ips.Length);
            for (int i = 0; i < ips.Length; i++)
            {
                if (DohResolver.IsValidPublicUnicastIp(ips[i]))
                    list.Add(ips[i]);
            }
            return list.ToArray();
        }

        private static bool TryGetNsMap(ConcurrentDictionary<string, NsListCacheEntry> map, string key, long nowTicks, out IPAddress[] ips)
        {
            ips = null;
            NsListCacheEntry entry;
            if (!map.TryGetValue(key, out entry) || entry == null || entry.Addresses == null || entry.Addresses.Length == 0)
                return false;
            if (entry.ExpiresAtUtcTicks <= nowTicks)
            {
                NsListCacheEntry ignored;
                map.TryRemove(key, out ignored);
                return false;
            }
            ips = entry.Addresses;
            return true;
        }

        private static void StoreNsMap(ConcurrentDictionary<string, NsListCacheEntry> map, int maxCap, string key, IPAddress[] ips, long nowTicks)
        {
            if (string.IsNullOrEmpty(key) || ips == null || ips.Length == 0) return;
            if (map.Count >= maxCap) PruneNsMap(map, maxCap, nowTicks);
            map[key] = new NsListCacheEntry
            {
                Addresses = ips,
                ExpiresAtUtcTicks = nowTicks + NsCacheTtlTicks
            };
        }

        private static void PruneNsMap(ConcurrentDictionary<string, NsListCacheEntry> map, int maxCap, long nowTicks)
        {
            foreach (var kv in map)
            {
                if (kv.Value == null || kv.Value.ExpiresAtUtcTicks <= nowTicks)
                {
                    NsListCacheEntry ignored;
                    map.TryRemove(kv.Key, out ignored);
                }
            }
            if (map.Count >= maxCap) EvictHalf(map);
        }

        private static void EvictHalf<TKey, TVal>(ConcurrentDictionary<TKey, TVal> dict)
        {
            int target = Math.Max(1, dict.Count / 2);
            foreach (var kv in dict)
            {
                if (target-- <= 0) break;
                TVal ignored;
                dict.TryRemove(kv.Key, out ignored);
            }
        }
    }
}
