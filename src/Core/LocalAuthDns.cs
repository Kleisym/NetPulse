using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.V6
{
    public sealed class LocalAuthDns : IDisposable
    {
        private sealed class CacheEntry
        {
            public IPAddress[] Addresses;
            public uint TtlSeconds;
            public long ExpiresUtcTicks;
            public long HardExpiresUtcTicks;
            public long LastUsedUtcTicks;
            public int Refreshing;
            public bool IsFailed;
            public bool IsAuthNx;
            public bool IsNoData;
            public bool IsRescued;
            public bool IsPinnedSeed;
        }

        private sealed class NsHealth
        {
            public double EwmaMs = 80.0;
            public long CooldownUntilSw;
            public int ConsecFails;
            public long LastUpdatedSw;
        }

        private sealed class NsEntry
        {
            public IPAddress[] Addresses;
            public long ExpiresUtcTicks;
            public long LastUsedUtcTicks;
        }

        private sealed class ParsedDns
        {
            public ushort TxId;
            public bool IsResponse;
            public bool IsAuthoritative;
            public bool IsTruncated;
            public int Rcode;
            public ushort QdCount;
            public ushort AnCount;
            public ushort NsCount;
            public ushort ArCount;
            public string Qname = "";
            public ushort Qtype;
            public bool HasSoa;
            public uint MinSoaTtl;
            public string DelegatedZone = "";
            public readonly Dictionary<string, string> Cnames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, List<IPAddress>> A = new Dictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, uint> ATtl = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, List<IPAddress>> Aaaa = new Dictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, uint> AaaaTtl = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
            public readonly List<string> NsNames = new List<string>(8);
            public readonly Dictionary<string, List<IPAddress>> GlueV4 = new Dictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);
        }

        // All 13 official IANA root server IPv4 hints (a..m.root-servers.net), ordered by typical EU/RU RTT.
        private static readonly IPAddress[] RootServers = new IPAddress[]
        {
            IPAddress.Parse("193.0.14.129"),   // k.root-servers.net
            IPAddress.Parse("199.7.83.42"),    // l.root-servers.net
            IPAddress.Parse("192.5.5.241"),    // f.root-servers.net
            IPAddress.Parse("192.33.4.12"),    // c.root-servers.net
            IPAddress.Parse("198.41.0.4"),     // a.root-servers.net
            IPAddress.Parse("170.247.170.2"),  // b.root-servers.net
            IPAddress.Parse("199.7.91.13"),    // d.root-servers.net
            IPAddress.Parse("192.203.230.10"), // e.root-servers.net
            IPAddress.Parse("192.112.36.4"),   // g.root-servers.net
            IPAddress.Parse("198.97.190.53"),  // h.root-servers.net
            IPAddress.Parse("192.36.148.17"),  // i.root-servers.net
            IPAddress.Parse("192.58.128.30"),  // j.root-servers.net
            IPAddress.Parse("202.12.27.33")    // m.root-servers.net
        };

        private static readonly string[] AdTrackerPatterns = new string[]
        {
            "doubleclick",
            "googlesyndication",
            "googleadservices",
            "google-analytics",
            "adservice",
            "telemetry",
            "metrics",
            "analytics"
        };

        // EU EDNS0 Client Subnet sent ONLY directly to authoritative nameservers during Stage-2 GeoDNS-ECS rescue
        // (never to third-party DNS resolvers) to unblock RU GeoDNS blackholes like 0.0.0.1 and dangling CNAMEs.
        internal static readonly byte[] GeoRescueEcsPrefix = new byte[] { 83, 0, 0 };     // Warsaw EU (~70ms Meta/CF)
        private static readonly byte[] DeGeoRescueEcsPrefix = new byte[] { 77, 0, 0 };      // Frankfurt DE distinct EU prefix
        private static readonly byte[] SeGeoRescueEcsPrefix = new byte[] { 81, 224, 0 };  // Stockholm backup (~80ms Meta)

        private const int MaxCacheEntries = 1024;
        private const int MaxRealNxEntries = 1024;
        private const int MaxNsCacheEntries = 512;
        private const int MaxHops = 10;
        private const int MinSuccessTtlSec = 120;
        private const int MaxSuccessTtlSec = 300;
        private const int SwrHardTtlMin = 30;
        private const int SwrWireTtlSec = 15;
        private const int EcsZoneTtlSec = 1800;
        private const int UdpDegradedSec = 1800;
        private const int NsCooldownSec = 30;
        private const int RealNxTtlSec = 60;
        private const int FailCooldownSec = 8;
        private const int UdpHopBudgetMs = 180;
        private const int TcpHopBudgetMs = 550;
        private const short OwnSocketTtl = 117;

        private static readonly string[] WarmTlds = { "com", "net", "org", "uk", "ai", "io", "gg", "tv", "me", "co", "be", "app", "dev" };
        private static readonly string[] WarmServiceZones =
        {
            "rbxcdn.com", "cloudfront.net", "instagram.com", "googlevideo.com", "youtube.com",
            "fbcdn.net", "ytimg.com", "ggpht.com", "googleapis.com",
            "discord.com", "discord.gg", "telegram.org",
            "x.com", "twimg.com", "soundcloud.com", "roblox.com"
        };

        private sealed class SingleflightResult
        {
            public IPAddress[] Ips;
            public bool AuthNx;
            public bool IsNoData;
            public uint RemTtl;
        }

        private readonly ConcurrentDictionary<string, CacheEntry> _cache =
            new ConcurrentDictionary<string, CacheEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, long> _realNxCache =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, NsEntry> _zoneNs =
            new ConcurrentDictionary<string, NsEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, NsEntry> _nsIps =
            new ConcurrentDictionary<string, NsEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<IPAddress, NsHealth> _nsHealth =
            new ConcurrentDictionary<IPAddress, NsHealth>();
        private readonly ConcurrentDictionary<string, long> _ecsRequiredZones =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<ushort, long> _ownUdpPorts =
            new ConcurrentDictionary<ushort, long>();
        private readonly ConcurrentDictionary<string, Task<SingleflightResult>> _inFlight =
            new ConcurrentDictionary<string, Task<SingleflightResult>>(StringComparer.OrdinalIgnoreCase);

        private readonly RNGCryptoServiceProvider _rng = new RNGCryptoServiceProvider();
        private readonly object _rngLock = new object();
        private readonly byte[] _rngBuf = new byte[2];

        private byte[] _localIspSlash24;
        private long _rescuedCount;
        private int _evicting;
        private int _evictingZoneNs;
        private int _evictingNsIps;
        private int _evictingNx;
        private int _pruningPorts;
        private int _preWarmed;
        private int _serviceZonesWarmed;
        private int _udpConsecFails;
        private long _udp53DegradedUntilSw;
        private long _lastTldRefreshSw;
        private long _lastStunSw;
        private int _tldRefreshing;
        private bool _disposed;

        public LocalAuthDns()
        {
            _ecsRequiredZones["rbxcdn.com"] = long.MaxValue;
            _ecsRequiredZones["workbuddy.ai"] = long.MaxValue;
        }

        internal static bool IsGoogleOrYouTubeCdnHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return IpUtil.IsGoogleVideoHost(host) ||
                   IpUtil.IsAsciiHostSuffix(host, "youtube.com") ||
                   IpUtil.IsAsciiHostSuffix(host, "youtu.be") ||
                   IpUtil.IsAsciiHostSuffix(host, "youtube-nocookie.com") ||
                   IpUtil.IsAsciiHostSuffix(host, "googleusercontent.com") ||
                   IpUtil.IsAsciiHostSuffix(host, "l.google.com") ||
                   IpUtil.IsAsciiHostSuffix(host, "ytimg.com") ||
                   IpUtil.IsAsciiHostSuffix(host, "ggpht.com") ||
                   IpUtil.IsAsciiHostSuffix(host, "googleapis.com");
        }

        public void RefreshTldsIfStaleAsync()
        {
            if (_disposed) return;
            long nowSw = Stopwatch.GetTimestamp();
            long prevSw = Interlocked.Read(ref _lastTldRefreshSw);
            if (prevSw > 0 && ((nowSw - prevSw) * 1000L / Stopwatch.Frequency) < 300000L)
                return;
            if (Interlocked.CompareExchange(ref _tldRefreshing, 1, 0) != 0) return;
            Interlocked.Exchange(ref _lastTldRefreshSw, nowSw);

            Task.Run(() =>
            {
                try
                {
                    long nowSwLoop = Stopwatch.GetTimestamp();
                    long lastStun = Interlocked.Read(ref _lastStunSw);
                    if (lastStun == 0 || ((nowSwLoop - lastStun) * 1000L / Stopwatch.Frequency) >= 3600000L)
                        DetectPublicIspPrefixAsync();

                    // Prune expired ECS zones and cap _nsHealth at 512 entries.
                    foreach (var ek in _ecsRequiredZones)
                    {
                        if (ek.Value <= nowSwLoop) { long ig; _ecsRequiredZones.TryRemove(ek.Key, out ig); }
                    }
                    int nhCount = _nsHealth.Count;
                    if (nhCount > 512)
                    {
                        foreach (var hk in _nsHealth)
                        {
                            if (hk.Value == null || (hk.Value.CooldownUntilSw > 0 && hk.Value.CooldownUntilSw <= nowSwLoop))
                            {
                                NsHealth ig;
                                if (_nsHealth.TryRemove(hk.Key, out ig)) nhCount--;
                            }
                            if (nhCount <= 384) break;
                        }
                        if (nhCount > 512)
                        {
                            foreach (var hk in _nsHealth)
                            {
                                NsHealth ig;
                                if (_nsHealth.TryRemove(hk.Key, out ig)) nhCount--;
                                if (nhCount <= 384) break;
                            }
                        }
                    }

                    long refreshCutoff = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                    var staleTlds = new List<string>(WarmTlds.Length);
                    for (int i = 0; i < WarmTlds.Length; i++)
                    {
                        NsEntry e;
                        if (!_zoneNs.TryGetValue(WarmTlds[i], out e) || e == null || e.ExpiresUtcTicks <= refreshCutoff)
                            staleTlds.Add("a." + WarmTlds[i]);
                    }
                    var staleZones = new List<string>(WarmServiceZones.Length);
                    for (int i = 0; i < WarmServiceZones.Length; i++)
                    {
                        NsEntry e;
                        if (!_zoneNs.TryGetValue(WarmServiceZones[i], out e) || e == null || e.ExpiresUtcTicks <= refreshCutoff)
                            staleZones.Add(WarmServiceZones[i]);
                    }
                    if (staleTlds.Count == 0 && staleZones.Count == 0) return;

                    var gate = new SemaphoreSlim(4, 4);
                    var tasks = new List<Task>(staleZones.Count + staleTlds.Count);
                    for (int i = 0; i < staleZones.Count; i++)
                    {
                        string zoneHost = staleZones[i];
                        tasks.Add(Task.Run(() =>
                        {
                            if (_disposed) return;
                            bool acquired = false;
                            try { acquired = gate.Wait(2500); } catch { return; }
                            if (!acquired) return;
                            try
                            {
                                if (_disposed) return;
                                long dl = Stopwatch.GetTimestamp() + (long)(1600 * (Stopwatch.Frequency / 1000.0));
                                bool pref = Volatile.Read(ref _udp53DegradedUntilSw) > Stopwatch.GetTimestamp();
                                uint igTtl; bool igNx, igNoData;
                                WalkIterative(zoneHost, 1, dl, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                                    out igTtl, out igNx, out igNoData, ref pref, null);
                            }
                            catch { }
                            finally { try { gate.Release(); } catch { } }
                        }));
                    }
                    for (int i = 0; i < staleTlds.Count; i++)
                    {
                        string tldHost = staleTlds[i];
                        tasks.Add(Task.Run(() =>
                        {
                            if (_disposed) return;
                            bool acquired = false;
                            try { acquired = gate.Wait(2000); } catch { return; }
                            if (!acquired) return;
                            try
                            {
                                if (_disposed) return;
                                long deadlineSw = Stopwatch.GetTimestamp() + (long)(1200 * (Stopwatch.Frequency / 1000.0));
                                bool pref = Volatile.Read(ref _udp53DegradedUntilSw) > Stopwatch.GetTimestamp();
                                ParsedDns msg = QueryHop(RootServers, tldHost, 1, null, deadlineSw, ref pref);
                                if (msg != null && !string.IsNullOrEmpty(msg.DelegatedZone) && msg.NsNames.Count > 0)
                                    CollectReferralServers(msg, msg.DelegatedZone, deadlineSw, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase), ref pref);
                            }
                            catch { }
                            finally { try { gate.Release(); } catch { } }
                        }));
                    }
                    Task[] taskArr = tasks.ToArray();
                    try { Task.WaitAll(taskArr, 5000); } catch { }
                    Task.WhenAll(taskArr).ContinueWith(_ => { try { gate.Dispose(); } catch { } }, TaskScheduler.Default);
                }
                finally
                {
                    Interlocked.Exchange(ref _tldRefreshing, 0);
                }
            });
        }

        public long RescuedCount { get { return Interlocked.Read(ref _rescuedCount); } }
        public int CacheCount { get { return _cache.Count; } }

        /// <summary>
        /// Pre-warms TLD authoritative nameserver referrals from the 13 official IANA root hints
        /// so cold GeoDNS-ECS rescues skip the Root hop and run ~2x faster. Zero third-party DNS.
        /// </summary>
        public void PreWarmTldsAsync()
        {
            if (Interlocked.Exchange(ref _preWarmed, 1) != 0) return;
            System.Threading.Tasks.Task.Run(() =>
            {
                var tasks = new Task[WarmTlds.Length];
                for (int i = 0; i < WarmTlds.Length; i++)
                {
                    string tldHost = "a." + WarmTlds[i];
                    tasks[i] = Task.Run(() =>
                    {
                        if (_disposed) return;
                        try
                        {
                            long deadlineSw = Stopwatch.GetTimestamp() + (long)(1200 * (Stopwatch.Frequency / 1000.0));
                            string zone;
                            IPAddress[] servers = DeepestCachedZone(tldHost, out zone);
                            if (zone == ".")
                            {
                                bool pref = Volatile.Read(ref _udp53DegradedUntilSw) > Stopwatch.GetTimestamp();
                                ParsedDns msg = QueryHop(servers, tldHost, 1, null, deadlineSw, ref pref);
                                if (msg != null && !string.IsNullOrEmpty(msg.DelegatedZone) && msg.NsNames.Count > 0)
                                    CollectReferralServers(msg, msg.DelegatedZone, deadlineSw, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase), ref pref);
                            }
                        }
                        catch { }
                    });
                }
                try { Task.WaitAll(tasks, 1500); } catch { }
            });
        }

        /// <summary>
        /// Pre-warms authoritative NS referrals (_zoneNs/_nsIps ONLY — never populates _cache)
        /// for core service zones so cold GeoDNS rescues skip both Root and TLD hops.
        /// </summary>
        public void PreWarmServiceZonesAsync()
        {
            if (Interlocked.Exchange(ref _serviceZonesWarmed, 1) != 0) return;
            Task.Run(() =>
            {
                var gate = new SemaphoreSlim(6, 6);
                var tasks = new Task[WarmServiceZones.Length];
                for (int i = 0; i < WarmServiceZones.Length; i++)
                {
                    string zoneHost = WarmServiceZones[i];
                    tasks[i] = Task.Run(() =>
                    {
                        if (_disposed) return;
                        bool acquired = false;
                        try { acquired = gate.Wait(2000); } catch { return; }
                        if (!acquired) return;
                        try
                        {
                            if (_disposed) return;
                            long dl = Stopwatch.GetTimestamp() + (long)(1600 * (Stopwatch.Frequency / 1000.0));
                            bool pref = Volatile.Read(ref _udp53DegradedUntilSw) > Stopwatch.GetTimestamp();
                            uint igTtl; bool igNx, igNoData;
                            WalkIterative(zoneHost, 1, dl, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                                out igTtl, out igNx, out igNoData, ref pref, null);
                        }
                        catch { }
                        finally { try { gate.Release(); } catch { } }
                    });
                }
                try { Task.WaitAll(tasks, 4000); } catch { }
                Task.WhenAll(tasks).ContinueWith(_ => { try { gate.Dispose(); } catch { } }, TaskScheduler.Default);
            });
        }

        public bool IsOwnUdpPort(ushort port)
        {
            long exp;
            if (port == 0 || !_ownUdpPorts.TryGetValue(port, out exp)) return false;
            if (exp == 0 || exp > DateTime.UtcNow.Ticks) return true;
            long ignored;
            _ownUdpPorts.TryRemove(port, out ignored);
            return false;
        }

        /// <summary>
        /// Sets the user's real local Russian IPv4 /24 prefix (3 bytes) for EDNS0 Client Subnet
        /// on Google/YouTube CDN queries. Foreign prefixes (e.g. 95.216.0.0/24) are never used.
        /// </summary>
        public void SetLocalIspPrefix(byte[] ipv4Slash24)
        {
            if (ipv4Slash24 == null || ipv4Slash24.Length < 3)
            {
                Volatile.Write(ref _localIspSlash24, null);
                return;
            }
            uint probe = ((uint)ipv4Slash24[0] << 24) | ((uint)ipv4Slash24[1] << 16) | ((uint)ipv4Slash24[2] << 8) | 1u;
            if (IpUtil.IsPrivateOrLoopback(probe) || (ipv4Slash24[0] == 95 && ipv4Slash24[1] == 216))
            {
                Volatile.Write(ref _localIspSlash24, null);
                return;
            }
            Volatile.Write(ref _localIspSlash24, new byte[] { ipv4Slash24[0], ipv4Slash24[1], ipv4Slash24[2] });
        }

        public void InvalidateHost(string host)
        {
            string clean = NormalizeHost(host);
            if (clean.Length == 0) return;
            CacheEntry ig;
            _cache.TryRemove(clean + ":1", out ig);
            _cache.TryRemove(clean + ":28", out ig);
            long igNx;
            _realNxCache.TryRemove(clean + ":1", out igNx);
            _realNxCache.TryRemove(clean + ":28", out igNx);
        }

        public void ClearCache()
        {
            _cache.Clear();
            _realNxCache.Clear();
            _zoneNs.Clear();
            _nsIps.Clear();
            _nsHealth.Clear();
            _ecsRequiredZones.Clear();
            _ecsRequiredZones["rbxcdn.com"] = long.MaxValue;
            _ecsRequiredZones["workbuddy.ai"] = long.MaxValue;
            _ownUdpPorts.Clear();
            Interlocked.Exchange(ref _preWarmed, 0);
            Interlocked.Exchange(ref _serviceZonesWarmed, 0);
            Volatile.Write(ref _udpConsecFails, 0);
            Interlocked.Exchange(ref _udp53DegradedUntilSw, 0);
        }

        internal bool IsCacheEntryPinnedForTest(string host, ushort qtype)
        {
            CacheEntry e;
            return _cache.TryGetValue(NormalizeHost(host) + ":" + qtype, out e) && e != null && e.IsPinnedSeed;
        }

        internal int PreWarmedFlagForTest => Volatile.Read(ref _preWarmed);
        internal int ServiceZonesWarmedFlagForTest => Volatile.Read(ref _serviceZonesWarmed);
        internal int CacheCountForTest => _cache.Count;
        internal bool HasCacheKeyForTest(string host, ushort qtype) =>
            _cache.ContainsKey(NormalizeHost(host) + ":" + qtype);
        internal bool HasEcsZoneForTest(string zone) => _ecsRequiredZones.ContainsKey(zone);
        internal bool HasPositiveCacheForTest(string host, ushort qtype)
        {
            CacheEntry e;
            return _cache.TryGetValue(NormalizeHost(host) + ":" + qtype, out e) &&
                   e != null && !e.IsFailed && e.Addresses != null && e.Addresses.Length > 0;
        }
        internal void ApplyBackgroundSwrResultForTest(string host, ushort qtype, IPAddress[] ips, bool walkAuthNx)
        {
            string norm = NormalizeHost(host);
            ApplyWalkResult(norm + ":" + qtype, norm, qtype, ips, 120u, walkAuthNx, false, true, isBackgroundSwr: true);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { _rng.Dispose(); } catch { }
        }

        public bool TryRescuePoisonedResponse(byte[] dnsResp, int dnsLen, out byte[] rescuedDnsReply)
        {
            rescuedDnsReply = null;
            if (dnsResp == null || dnsLen < 17 || dnsLen > dnsResp.Length) return false;
            return TryRescuePoisonedDnsReply(dnsResp, dnsLen, dnsResp, dnsLen, out rescuedDnsReply);
        }

        public bool TryRescuePoisonedDnsReply(byte[] rawQuery, int qLen, byte[] rawResp, int rLen, out byte[] rescuedWire)
        {
            rescuedWire = null;
            if (rawResp == null || rLen < 17 || rLen > rawResp.Length) return false;
            if (!IsPoisonedResponse(rawResp, 0, rLen)) return false;

            byte[] wireIn;
            if (rLen == rawResp.Length)
            {
                wireIn = rawResp;
            }
            else
            {
                wireIn = new byte[rLen];
                Buffer.BlockCopy(rawResp, 0, wireIn, 0, rLen);
            }

            byte[] rescued = ResolvePoisonedToWire(wireIn, 2200);
            if (rescued == null) return false;

            if (rawQuery != null && qLen >= 12 && qLen <= rawQuery.Length && rescued.Length >= 2)
            {
                rescued[0] = rawQuery[0];
                rescued[1] = rawQuery[1];
            }
            rescuedWire = rescued;
            return true;
        }

        /// <summary>
        /// Zero-copy, low-allocation in-place poison classification (&lt;15us).
        /// Parses directly at buf[off..off+len] without allocating copy buffers or dictionaries.
        /// Never performs network I/O and never blocks a packet queue.
        /// </summary>
        public bool IsPoisonedResponse(byte[] buf, int off, int len)
        {
            if (buf == null || len < 17 || off < 0 || off + len > buf.Length) return false;
            if ((buf[off + 2] & 0x80) == 0) return false;

            int end = off + len;
            ushort flags = IpUtil.ToUInt16Be(buf, off + 2);
            int rcode = flags & 0x0F;
            if (rcode != 0 && rcode != 3) return false;

            ushort qdCount = IpUtil.ToUInt16Be(buf, off + 4);
            ushort anCount = IpUtil.ToUInt16Be(buf, off + 6);
            ushort nsCount = IpUtil.ToUInt16Be(buf, off + 8);
            if (qdCount == 0) return false;

            int pos = off + 12;
            string qname;
            if (!TryReadName(buf, off, end, ref pos, out qname) || pos + 4 > end) return false;
            ushort qtype = IpUtil.ToUInt16Be(buf, pos);
            pos += 4;
            if (qtype != 1 && qtype != 28) return false;

            // Empty or populated NOERROR on AAAA is normal for IPv4-only GGC nodes.
            if (rcode == 0 && qtype == 28) return false;

            string host = NormalizeHost(qname);
            if (host.Length == 0 || IpUtil.IsPureDomesticOrSkipForDesync(host)) return false;

            // Skip remaining question entries (almost never present).
            for (int q = 1; q < qdCount; q++)
            {
                if (!SkipName(buf, off, end, ref pos) || pos + 4 > end) return false;
                pos += 4;
            }

            if (rcode == 3)
            {
                if (IsCachedRealNx(host, qtype)) return false;
                if (IpUtil.IsGoogleVideoHost(host) && nsCount > 0) return false;

                bool hasSoa = false;
                if (nsCount > 0)
                {
                    for (int a = 0; a < anCount; a++)
                    {
                        if (!SkipName(buf, off, end, ref pos) || pos + 10 > end) return false;
                        ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                        pos += 10 + rdlen;
                        if (pos > end) return false;
                    }
                    for (int n = 0; n < nsCount; n++)
                    {
                        if (!SkipName(buf, off, end, ref pos) || pos + 10 > end) break;
                        ushort rt = IpUtil.ToUInt16Be(buf, pos);
                        ushort rc = IpUtil.ToUInt16Be(buf, pos + 2);
                        ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                        pos += 10 + rdlen;
                        if (pos > end) break;
                        if (rc == 1 && rt == 6) { hasSoa = true; break; }
                    }
                }

                if (hasSoa && (!IpUtil.IsTargetBlockedDomain(host) || IpUtil.IsGoogleVideoHost(host)))
                    return false;
                if (IpUtil.IsTargetBlockedDomain(host)) return true;
                if (nsCount > 0) return false;
                if (IsLikelyAdTrackerOrTelemetry(host)) return false;
                return true;
            }

            // rcode == 0, qtype == 1
            if (IsCachedRealNx(host, qtype)) return false;
            bool isTarget = IpUtil.IsTargetBlockedDomain(host);
            int aCount = 0;
            bool hasCname = false;

            for (int a = 0; a < anCount; a++)
            {
                if (!SkipName(buf, off, end, ref pos) || pos + 10 > end) return false;
                ushort rt = IpUtil.ToUInt16Be(buf, pos);
                ushort rc = IpUtil.ToUInt16Be(buf, pos + 2);
                ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > end) return false;
                if (rc == 1 && rt == 5)
                {
                    hasCname = true;
                }
                else if (rc == 1 && rt == 1 && rdlen == 4)
                {
                    aCount++;
                    byte b0 = buf[pos];
                    byte b1 = buf[pos + 1];
                    byte b2 = buf[pos + 2];
                    byte b3 = buf[pos + 3];
                    if (IsKnownIspBlockpage(b0, b1, b2)) return true;
                    // 0.0.0.x (e.g. Tencent/workbuddy.ai 0.0.0.1 GeoDNS blackhole) -> always rescue!
                    if (b0 == 0 && b3 != 0) return true;
                    // 0.0.0.0 -> preserve AdGuard adblock, rescue real sites!
                    if (b0 == 0 && b1 == 0 && b2 == 0 && b3 == 0)
                        return !IsLikelyAdTrackerOrTelemetry(host);
                    // Loopback sinkhole (strictly preserve AGUnlocker 127.65.71.x).
                    if (b0 == 127 && !(b1 == 65 && b2 == 71))
                    {
                        if (isTarget || ((b1 == 0 && b2 == 0 && (b3 == 1 || b3 == 2)) && !IsLikelyAdTrackerOrTelemetry(host)))
                            return true;
                    }
                    else if (isTarget && IsSinkholeIpBytes(b0, b1, b2, b3))
                    {
                        return true;
                    }
                }
                pos += rdlen;
            }

            if (aCount == 0)
            {
                if (IpUtil.IsGoogleVideoHost(host) && nsCount > 0)
                {
                    bool ggcHasSoa = false;
                    for (int n = 0; n < nsCount; n++)
                    {
                        if (!SkipName(buf, off, end, ref pos) || pos + 10 > end) break;
                        ushort rt = IpUtil.ToUInt16Be(buf, pos);
                        ushort rc = IpUtil.ToUInt16Be(buf, pos + 2);
                        ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                        pos += 10 + rdlen;
                        if (pos > end) break;
                        if (rc == 1 && rt == 6) { ggcHasSoa = true; break; }
                    }
                    if (ggcHasSoa) return false;
                }
                if (isTarget) return true;
                // Dangling GeoDNS CNAME (e.g. tr.rbxcdn.com -> trns1.rbxcdn.com with zero A records) -> rescue!
                if (hasCname) return true;
                bool hasSoa = false;
                for (int n = 0; n < nsCount; n++)
                {
                    if (!SkipName(buf, off, end, ref pos) || pos + 10 > end) break;
                    ushort rt = IpUtil.ToUInt16Be(buf, pos);
                    ushort rc = IpUtil.ToUInt16Be(buf, pos + 2);
                    ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                    pos += 10 + rdlen;
                    if (pos > end) break;
                    if (rc == 1 && rt == 6) { hasSoa = true; break; }
                }
                if (!hasSoa && !IsLikelyAdTrackerOrTelemetry(host)) return true;
            }
            return false;
        }

        internal static bool IsGoogleVideoNxdomain(byte[] buf)
        {
            if (buf == null || buf.Length < 17) return false;
            if ((buf[2] & 0x80) == 0) return false;
            if ((buf[3] & 0x0F) != 3) return false;
            ushort qdCount = IpUtil.ToUInt16Be(buf, 4);
            if (qdCount == 0) return false;
            int pos = 12;
            string qname;
            if (!TryReadName(buf, 0, buf.Length, ref pos, out qname)) return false;
            string host = NormalizeHost(qname);
            return host.Length > 0 && IpUtil.IsGoogleVideoHost(host);
        }

        /// <summary>
        /// Resolves a poisoned response's hostname authoritatively (cached = 0ms) and returns a standalone
        /// DNS wire reply with the original transaction ID and question section. Never touches IP headers.
        /// If root-&gt;TLD-&gt;NS confirms authoritative NXDOMAIN, caches it in _realNxCache and returns null.
        /// If qtype == 28 and authoritative walk confirms NOERROR with no AAAA, returns an empty NOERROR wire.
        /// </summary>
        public byte[] ResolvePoisonedToWire(byte[] poisonedDns, int budgetMs)
        {
            bool confirmedRealNx;
            return ResolvePoisonedToWire(poisonedDns, budgetMs, out confirmedRealNx);
        }

        public byte[] ResolvePoisonedToWire(byte[] poisonedDns, int budgetMs, out bool confirmedRealNx)
        {
            confirmedRealNx = false;
            if (poisonedDns == null || poisonedDns.Length < 17) return null;
            ParsedDns resp;
            if (!TryParseMessage(poisonedDns, 0, poisonedDns.Length, out resp) || !resp.IsResponse) return null;
            if (resp.Qtype != 1 && resp.Qtype != 28) return null;
            string host = NormalizeHost(resp.Qname);
            if (host.Length == 0 || IpUtil.IsPureDomesticOrSkipForDesync(host)) return null;

            bool authNx;
            bool isNoData;
            uint ttl;
            IPAddress[] ips = ResolveAuthoritativeInternal(
                host, resp.Qtype, Math.Max(300, Math.Min(budgetMs, 3200)), out authNx, out isNoData, out ttl, true);

            if (authNx)
            {
                confirmedRealNx = true;
                StoreRealNx(host, resp.Qtype);
                return null;
            }

            if (ips != null && ips.Length > 0)
            {
                byte[] wire = BuildIpReplyWire(poisonedDns, poisonedDns.Length, resp.TxId, resp.Qtype, ips, ttl);
                if (wire != null) Interlocked.Increment(ref _rescuedCount);
                return wire;
            }

            if (resp.Qtype == 1 && isNoData)
            {
                confirmedRealNx = true;
                StoreRealNx(host, 1);
                return null;
            }

            if (resp.Qtype == 28 && isNoData)
            {
                byte[] emptyNoErr = BuildEmptyNoErrorWire(poisonedDns, poisonedDns.Length, resp.TxId);
                if (emptyNoErr != null) Interlocked.Increment(ref _rescuedCount);
                return emptyNoErr;
            }

            return null;
        }

        /// <summary>
        /// Zero-dict fast parser for outbound DNS A/AAAA queries (QR == 0).
        /// Returns false for responses, non-A/AAAA, empty, or local/user-excluded domains.
        /// </summary>
        public bool TryParseQueryFast(byte[] buf, int off, int len, out ushort txId, out string host, out ushort qtype)
        {
            txId = 0;
            host = "";
            qtype = 0;
            if (buf == null || len < 17 || off < 0 || off + len > buf.Length) return false;
            if ((buf[off + 2] & 0x80) != 0) return false; // QR must be 0 (query)
            ushort qdCount = IpUtil.ToUInt16Be(buf, off + 4);
            if (qdCount == 0) return false;

            int end = off + len;
            int pos = off + 12;
            string qname;
            if (!TryReadName(buf, off, end, ref pos, out qname) || pos + 4 > end) return false;
            ushort qt = IpUtil.ToUInt16Be(buf, pos);
            if (qt != 1 && qt != 28) return false;
            string norm = NormalizeHost(qname);
            if (norm.Length == 0 || IpUtil.IsPureDomesticOrSkipForDesync(norm)) return false;

            txId = IpUtil.ToUInt16Be(buf, off);
            host = norm;
            qtype = qt;
            return true;
        }

        public bool TryParseQueryAnyTypeFast(byte[] buf, int off, int len, out ushort txId, out string host, out ushort qtype)
        {
            txId = 0;
            host = "";
            qtype = 0;
            if (buf == null || len < 17 || off < 0 || off + len > buf.Length) return false;
            if ((buf[off + 2] & 0x80) != 0) return false;
            ushort qdCount = IpUtil.ToUInt16Be(buf, off + 4);
            if (qdCount == 0) return false;

            int end = off + len;
            int pos = off + 12;
            string qname;
            if (!TryReadName(buf, off, end, ref pos, out qname) || pos + 4 > end) return false;
            ushort qt = IpUtil.ToUInt16Be(buf, pos);
            string norm = NormalizeHost(qname);
            if (norm.Length == 0 || IpUtil.IsPureDomesticOrSkipForDesync(norm)) return false;

            txId = IpUtil.ToUInt16Be(buf, off);
            host = norm;
            qtype = qt;
            return true;
        }

        public static byte[] BuildEmptyNoErrorReplyWire(byte[] queryBuf, int qOff, int qLen, uint ttlSec = 60)
        {
            if (queryBuf == null || qLen < 17 || qOff < 0 || qOff + qLen > queryBuf.Length) return null;
            int pos = qOff + 12;
            int end = qOff + qLen;
            while (pos < end)
            {
                int l = queryBuf[pos++];
                if (l == 0) break;
                if (l > 63 || pos + l > end) return null;
                pos += l;
            }
            if (pos + 4 > end) return null;
            int qWireLen = (pos + 4) - qOff;
            byte[] reply = new byte[qWireLen + 36];
            Buffer.BlockCopy(queryBuf, qOff, reply, 0, qWireLen);
            reply[2] = 0x81; reply[3] = 0x80; // QR=1 RD=1 RA=1 NOERROR
            reply[4] = 0; reply[5] = 1;       // QD=1
            reply[6] = 0; reply[7] = 0;       // AN=0
            reply[8] = 0; reply[9] = 1;       // NS=1 (RFC 2308 negative-cache SOA)
            reply[10] = 0; reply[11] = 0;     // AR=0

            int p = qWireLen;
            reply[p++] = 0xC0; reply[p++] = 0x0C; // Owner name pointer -> question name
            reply[p++] = 0x00; reply[p++] = 0x06; // TYPE = SOA (6)
            reply[p++] = 0x00; reply[p++] = 0x01; // CLASS = IN (1)
            IpUtil.WriteUInt32Be(reply, p, ttlSec); p += 4;
            reply[p++] = 0x00; reply[p++] = 0x18; // RDLENGTH = 24
            reply[p++] = 0xC0; reply[p++] = 0x0C; // MNAME -> question name
            reply[p++] = 0xC0; reply[p++] = 0x0C; // RNAME -> question name
            IpUtil.WriteUInt32Be(reply, p, 1u); p += 4;      // SERIAL = 1
            IpUtil.WriteUInt32Be(reply, p, 3600u); p += 4;   // REFRESH = 3600
            IpUtil.WriteUInt32Be(reply, p, 600u); p += 4;    // RETRY = 600
            IpUtil.WriteUInt32Be(reply, p, 86400u); p += 4;  // EXPIRE = 86400
            IpUtil.WriteUInt32Be(reply, p, ttlSec);          // MINIMUM = ttlSec
            return reply;
        }

        /// <summary>
        /// Builds an immediate 0ms cached DNS reply wire for an outbound A/AAAA query if present
        /// and positive in the authoritative cache, optionally stripping blackholed IPv4 siblings
        /// when at least one healthy IP remains.
        /// </summary>
        public bool TryBuildCachedReplyWire(byte[] queryBuf, int off, int len, Func<uint, bool> isBlackholedV4, out byte[] replyWire)
        {
            replyWire = null;
            ushort txId, qtype;
            string host;
            if (!TryParseQueryFast(queryBuf, off, len, out txId, out host, out qtype)) return false;

            long now = DateTime.UtcNow.Ticks;
            CacheEntry cached;
            if (!_cache.TryGetValue(host + ":" + qtype, out cached) || cached == null ||
                cached.IsFailed || !cached.IsRescued ||
                cached.Addresses == null || cached.Addresses.Length == 0)
                return false;

            bool isStale = cached.ExpiresUtcTicks <= now;
            if (isStale)
            {
                if (cached.HardExpiresUtcTicks <= now) return false;
                if (!cached.IsPinnedSeed)
                    TriggerBackgroundSwrRefresh(host + ":" + qtype, host, qtype, true, cached);
            }

            Interlocked.Exchange(ref cached.LastUsedUtcTicks, now);
            IPAddress[] finalIps = cached.Addresses;
            if (qtype == 1 && isBlackholedV4 != null && finalIps.Length >= 2)
            {
                var healthy = new List<IPAddress>(finalIps.Length);
                for (int i = 0; i < finalIps.Length; i++)
                {
                    IPAddress ip = finalIps[i];
                    if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) continue;
                    byte[] raw = ip.GetAddressBytes();
                    if (raw.Length != 4) continue;
                    uint ipBe = IpUtil.ToUInt32Be(raw, 0);
                    if (!isBlackholedV4(ipBe)) healthy.Add(ip);
                }
                if (healthy.Count > 0 && healthy.Count < finalIps.Length)
                    finalIps = healthy.ToArray();
            }

            uint remTtl;
            if (isStale)
            {
                remTtl = SwrWireTtlSec;
            }
            else
            {
                long rem = (cached.ExpiresUtcTicks - now) / TimeSpan.TicksPerSecond;
                remTtl = (uint)Math.Max(1L, Math.Min(MaxSuccessTtlSec, rem));
            }
            byte[] qCopy = new byte[len];
            Buffer.BlockCopy(queryBuf, off, qCopy, 0, len);
            replyWire = BuildIpReplyWire(qCopy, qCopy.Length, txId, qtype, finalIps, remTtl);
            return replyWire != null;
        }

        private void TriggerBackgroundSwrRefresh(string key, string host, ushort qtype, bool markRescued, CacheEntry entry)
        {
            if (_disposed || entry == null) return;
            if (Interlocked.CompareExchange(ref entry.Refreshing, 1, 0) != 0) return;
            Task.Run(() =>
            {
                try
                {
                    if (!_disposed) ExecuteAuthoritativeWalk(key, host, qtype, 2200, markRescued, isBackgroundSwr: true);
                }
                catch { }
                finally { Interlocked.Exchange(ref entry.Refreshing, 0); }
            });
        }

        /// <summary>
        /// Resolves a silently dropped outbound DNS A/AAAA query authoritatively (official 13 IANA roots only).
        /// Returns null on failure or authoritative NXDOMAIN (never fabricates answers).
        /// </summary>
        public byte[] ResolveQueryToWire(byte[] queryDns, int budgetMs)
        {
            if (queryDns == null || queryDns.Length < 17) return null;
            ParsedDns msg;
            if (!TryParseMessage(queryDns, 0, queryDns.Length, out msg) || msg.IsResponse) return null;
            if (msg.Qtype != 1 && msg.Qtype != 28) return null;
            string host = NormalizeHost(msg.Qname);
            if (host.Length == 0 || IpUtil.IsPureDomesticOrSkipForDesync(host)) return null;

            bool authNx;
            bool isNoData;
            uint ttl;
            IPAddress[] ips = ResolveAuthoritativeInternal(
                host, msg.Qtype, Math.Max(400, Math.Min(budgetMs, 4000)), out authNx, out isNoData, out ttl, true);

            if (authNx)
            {
                StoreRealNx(host, msg.Qtype);
                return null;
            }
            if (ips != null && ips.Length > 0)
            {
                byte[] wire = BuildIpReplyWire(queryDns, queryDns.Length, msg.TxId, msg.Qtype, ips, ttl);
                if (wire != null) Interlocked.Increment(ref _rescuedCount);
                return wire;
            }
            if (msg.Qtype == 28 && isNoData)
            {
                byte[] emptyNoErr = BuildEmptyNoErrorWire(queryDns, queryDns.Length, msg.TxId);
                if (emptyNoErr != null) Interlocked.Increment(ref _rescuedCount);
                return emptyNoErr;
            }
            return null;
        }

        private static readonly HashSet<string> TwoLabelPublicSuffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "co.uk", "org.uk", "ac.uk", "gov.uk",
            "com.au", "net.au", "org.au",
            "com.br", "co.jp", "com.tr", "com.ua", "co.nz", "co.kr"
        };

        /// <summary>
        /// Strips one leading subdomain label to yield the parent apex host (e.g. www.instagram.com -> instagram.com).
        /// Rejects IP literals, domestic/local names, bare 2-label domains, and common 2-label public suffixes.
        /// </summary>
        internal static bool TryGetParentApexHost(string host, out string apexHost)
        {
            apexHost = "";
            string norm = NormalizeHost(host);
            if (norm.Length < 5 || IpUtil.IsPureDomesticOrSkipForDesync(norm)) return false;
            IPAddress literal;
            if (IPAddress.TryParse(norm, out literal)) return false;

            string[] parts = norm.Split('.');
            if (parts.Length < 3) return false;
            string tail2 = parts[parts.Length - 2] + "." + parts[parts.Length - 1];
            if (parts.Length == 3 && TwoLabelPublicSuffixes.Contains(tail2)) return false;

            apexHost = string.Join(".", parts, 1, parts.Length - 1);
            return apexHost.Length >= 4 && apexHost.Contains(".");
        }

        /// <summary>
        /// Explicitly seeds verified rescued IPv4 addresses into the cache with IsRescued=true
        /// so TryBuildCachedReplyWire serves them in 0ms for outbound DNS queries.
        /// </summary>
        public void SeedRescuedHost(string host, IPAddress[] ips, uint ttlSec = 900)
        {
            string norm = NormalizeHost(host);
            if (norm.Length == 0 || ips == null || ips.Length == 0) return;
            uint safeTtl = Math.Max((uint)MinSuccessTtlSec, Math.Min(1800u, ttlSec));
            long now = DateTime.UtcNow.Ticks;
            long expiresTicks = now + TimeSpan.FromSeconds(safeTtl).Ticks;
            long hardExpiresTicks = Math.Max(expiresTicks + TimeSpan.FromHours(6).Ticks, now + TimeSpan.FromHours(6).Ticks);
            if (_cache.Count >= MaxCacheEntries)
                EvictOldestQuarter(_cache, ref _evicting, MaxCacheEntries,
                    e => e != null ? e.LastUsedUtcTicks : 0L,
                    e => e != null ? (e.HardExpiresUtcTicks > 0 ? e.HardExpiresUtcTicks : e.ExpiresUtcTicks) : 0L,
                    e => e != null && e.IsPinnedSeed);
            _cache[norm + ":1"] = new CacheEntry
            {
                Addresses = ips,
                TtlSeconds = safeTtl,
                ExpiresUtcTicks = expiresTicks,
                HardExpiresUtcTicks = hardExpiresTicks,
                LastUsedUtcTicks = now,
                IsFailed = false,
                IsAuthNx = false,
                IsNoData = false,
                IsRescued = true,
                IsPinnedSeed = true
            };
        }

        internal static bool IsForgedUdpRootOrTldAnswer(string zone, string target, int anCount)
        {
            if (anCount <= 0) return false;
            if (zone == ".") return true;
            return !string.IsNullOrEmpty(zone) &&
                   zone.IndexOf('.') < 0 &&
                   !string.Equals(zone, target, StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsEligibleForApexEdgeDiscovery(string host)
        {
            string normBlocked = NormalizeHost(host);
            if (normBlocked.Length == 0) return false;
            if (IsGoogleOrYouTubeCdnHost(normBlocked) ||
                IpUtil.IsBypassDirectRuDomain(normBlocked) ||
                IpUtil.IsVpnOrProxyInfrastructureHost(normBlocked) ||
                IpUtil.IsAntiCheatDomain(normBlocked) ||
                IpUtil.IsPkiOrStrictHttpHost(normBlocked))
                return false;
            string apexHost;
            if (!TryGetParentApexHost(normBlocked, out apexHost))
                return false;
            if (!IpUtil.IsTargetBlockedDomain(normBlocked) &&
                !normBlocked.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
                return false;
            return true;
        }

        /// <summary>
        /// Resolves blockedHost's parent apex via OS DNS + un-hijacked TCP:53 authoritative walk
        /// (with EU/DE ECS, zero third-party DNS) and verifies live with strict OS X509 hostname
        /// validation + anti-wildcard HTTP HEAD probe over Colexit (normal OS TTL).
        /// </summary>
        public bool TryDiscoverHealthyApexEdge(string blockedHost, uint deadIpBe, out IPAddress healthyEdgeIp)
        {
            healthyEdgeIp = null;
            string normBlocked = NormalizeHost(blockedHost);
            if (!IsEligibleForApexEdgeDiscovery(normBlocked)) return false;
            string apexHost;
            if (!TryGetParentApexHost(normBlocked, out apexHost)) return false;

            var cands = new List<IPAddress>(8);
            var seen = new HashSet<uint>();
            Action<IPAddress[]> addCands = arr =>
            {
                if (arr == null) return;
                for (int i = 0; i < arr.Length; i++)
                {
                    IPAddress ip = arr[i];
                    if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) continue;
                    byte[] b = ip.GetAddressBytes();
                    if (b.Length != 4) continue;
                    uint v = IpUtil.ToUInt32Be(b, 0);
                    if (v == 0 || v == deadIpBe || IpUtil.IsPrivateOrLoopback(v) || IsSinkholeIpBytes(b[0], b[1], b[2], b[3]))
                        continue;
                    if (seen.Add(v)) cands.Add(ip);
                }
            };

            // 1. Run OS DNS + all 3 un-hijacked TCP:53 authoritative walks in parallel!
            object candLock = new object();
            var tasks = new Task[4];
            tasks[0] = Task.Run(() =>
            {
                try
                {
                    var ips = Dns.GetHostAddresses(apexHost);
                    lock (candLock) addCands(ips);
                }
                catch { }
            });
            tasks[1] = Task.Run(() =>
            {
                try
                {
                    uint igTtl; bool igNx, igNoData;
                    bool preferTcp = true;
                    long dl = Stopwatch.GetTimestamp() + (long)(2200 * (Stopwatch.Frequency / 1000.0));
                    IPAddress[] authBlockedPl = WalkIterative(
                        normBlocked, 1, dl, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                        out igTtl, out igNx, out igNoData, ref preferTcp, GeoRescueEcsPrefix);
                    lock (candLock) addCands(authBlockedPl);
                }
                catch { }
            });
            tasks[2] = Task.Run(() =>
            {
                try
                {
                    uint igTtl; bool igNx, igNoData;
                    bool preferTcp = true;
                    long dl = Stopwatch.GetTimestamp() + (long)(1800 * (Stopwatch.Frequency / 1000.0));
                    IPAddress[] authBlockedSe = WalkIterative(
                        normBlocked, 1, dl, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                        out igTtl, out igNx, out igNoData, ref preferTcp, SeGeoRescueEcsPrefix);
                    lock (candLock) addCands(authBlockedSe);
                }
                catch { }
            });
            tasks[3] = Task.Run(() =>
            {
                try
                {
                    uint igTtl; bool igNx, igNoData;
                    bool preferTcp = true;
                    long dl = Stopwatch.GetTimestamp() + (long)(2200 * (Stopwatch.Frequency / 1000.0));
                    IPAddress[] authApex = WalkIterative(
                        apexHost, 1, dl, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                        out igTtl, out igNx, out igNoData, ref preferTcp, DeGeoRescueEcsPrefix);
                    lock (candLock) addCands(authApex);
                }
                catch { }
            });
            try { Task.WaitAll(tasks, 2400); } catch { }

            List<IPAddress> sorted;
            lock (candLock) sorted = SortCandidatesByTcpRtt(new List<IPAddress>(cands), 450);
            int tried = 0;
            int raceCount = Math.Min(3, sorted.Count);
            if (raceCount >= 2)
            {
                var raceTasks = new Task<KeyValuePair<IPAddress, long>>[raceCount];
                for (int i = 0; i < raceCount; i++)
                {
                    IPAddress cand = sorted[i];
                    raceTasks[i] = Task.Run(() =>
                    {
                        long totalMs;
                        bool ok = VerifyTlsEdgeMatchesHostWithRtt(cand, normBlocked, 1800, out totalMs);
                        return new KeyValuePair<IPAddress, long>(cand, ok ? totalMs : long.MaxValue);
                    });
                }
                tried = raceCount;

                var remaining = new List<int>(raceCount);
                for (int i = 0; i < raceCount; i++) remaining.Add(i);

                IPAddress bestIp = null;
                long bestMs = long.MaxValue;
                long deadlineSw = Stopwatch.GetTimestamp() + (long)(2000 * (Stopwatch.Frequency / 1000.0));
                bool graceArmed = false;

                while (remaining.Count > 0)
                {
                    long remTicks = deadlineSw - Stopwatch.GetTimestamp();
                    int remMs = remTicks > 0 ? (int)((remTicks * 1000L) / Stopwatch.Frequency) : 0;
                    if (remMs <= 0) break;

                    Task[] pending = new Task[remaining.Count];
                    for (int i = 0; i < remaining.Count; i++) pending[i] = raceTasks[remaining[i]];
                    int donePos = Task.WaitAny(pending, remMs);
                    if (donePos < 0) break;

                    int idx = remaining[donePos];
                    remaining.RemoveAt(donePos);
                    Task<KeyValuePair<IPAddress, long>> finished = raceTasks[idx];
                    if (finished.Status == TaskStatus.RanToCompletion && finished.Result.Value < bestMs)
                    {
                        bestMs = finished.Result.Value;
                        bestIp = finished.Result.Key;
                    }
                    if (bestIp != null)
                    {
                        if (bestMs <= 450 || remaining.Count == 0)
                            break;
                        if (!graceArmed)
                        {
                            graceArmed = true;
                            long graceEnd = Stopwatch.GetTimestamp() + (long)(220 * (Stopwatch.Frequency / 1000.0));
                            if (graceEnd < deadlineSw) deadlineSw = graceEnd;
                        }
                    }
                }

                if (bestIp != null)
                {
                    healthyEdgeIp = bestIp;
                    SeedRescuedHost(normBlocked, new[] { healthyEdgeIp }, 1800);
                    Interlocked.Increment(ref _rescuedCount);
                    return true;
                }
            }
            for (int i = tried; i < sorted.Count && tried < 4; i++)
            {
                IPAddress cand = sorted[i];
                tried++;
                long ignoredMs;
                if (VerifyTlsEdgeMatchesHostWithRtt(cand, normBlocked, 2000, out ignoredMs))
                {
                    healthyEdgeIp = cand;
                    SeedRescuedHost(normBlocked, new[] { cand }, 1800);
                    Interlocked.Increment(ref _rescuedCount);
                    return true;
                }
            }
            return false;
        }

        private static List<IPAddress> SortCandidatesByTcpRtt(List<IPAddress> cands, int timeoutMs = 450)
        {
            if (cands == null || cands.Count <= 1) return cands ?? new List<IPAddress>(0);
            var tasks = new Task<KeyValuePair<IPAddress, long>>[cands.Count];
            for (int i = 0; i < cands.Count; i++)
            {
                IPAddress ip = cands[i];
                tasks[i] = Task.Run(() =>
                {
                    try
                    {
                        using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            s.Ttl = OwnSocketTtl;
                            s.NoDelay = true;
                            var sw = Stopwatch.StartNew();
                            var ar = s.BeginConnect(ip, 443, null, null);
                            try
                            {
                                if (ar.AsyncWaitHandle.WaitOne(timeoutMs, false))
                                {
                                    s.EndConnect(ar);
                                    sw.Stop();
                                    return new KeyValuePair<IPAddress, long>(ip, Math.Max(1L, sw.ElapsedMilliseconds));
                                }
                            }
                            finally
                            {
                                try { ar.AsyncWaitHandle.Close(); } catch { }
                            }
                        }
                    }
                    catch { }
                    return new KeyValuePair<IPAddress, long>(ip, long.MaxValue);
                });
            }
            try { Task.WaitAll(tasks, timeoutMs + 150); } catch { }

            var reachable = new List<KeyValuePair<IPAddress, long>>(cands.Count);
            for (int i = 0; i < tasks.Length; i++)
            {
                if (tasks[i].Status == TaskStatus.RanToCompletion && tasks[i].Result.Value < long.MaxValue)
                    reachable.Add(tasks[i].Result);
            }
            if (reachable.Count == 0) return cands;
            reachable.Sort((a, b) => a.Value.CompareTo(b.Value));
            var ordered = new List<IPAddress>(reachable.Count);
            for (int i = 0; i < reachable.Count; i++)
                ordered.Add(reachable[i].Key);
            return ordered;
        }

        private static bool VerifyTlsEdgeMatchesHost(IPAddress edgeIp, string targetHost, int timeoutMs)
        {
            long ignoredMs;
            return VerifyTlsEdgeMatchesHostWithRtt(edgeIp, targetHost, timeoutMs, out ignoredMs);
        }

        private static bool VerifyTlsEdgeMatchesHostWithRtt(IPAddress edgeIp, string targetHost, int timeoutMs, out long totalMs)
        {
            totalMs = long.MaxValue;
            Socket sock = null;
            SslStream ssl = null;
            X509Certificate2 ownedCert = null;
            try
            {
                string normHost = NormalizeHost(targetHost);
                if (normHost.Length == 0) return false;

                // Normal OS TTL so Colexit Plane 1 desyncs TLS cleanly!
                var sw = Stopwatch.StartNew();
                sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                sock.NoDelay = true;
                var ar = sock.BeginConnect(edgeIp, 443, null, null);
                try
                {
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false)) return false;
                    sock.EndConnect(ar);
                }
                finally
                {
                    try { ar.AsyncWaitHandle.Close(); } catch { }
                }
                int remMs = Math.Max(400, timeoutMs - (int)sw.ElapsedMilliseconds);
                sock.ReceiveTimeout = remMs;
                sock.SendTimeout = remMs;

                ssl = new SslStream(new NetworkStream(sock, true), false);
                ssl.AuthenticateAsClient(
                    normHost,
                    null,
                    System.Security.Authentication.SslProtocols.Tls12 | (System.Security.Authentication.SslProtocols)12288,
                    false);
                if (!ssl.IsAuthenticated || ssl.RemoteCertificate == null) return false;

                X509Certificate2 c2 = ssl.RemoteCertificate as X509Certificate2;
                if (c2 == null)
                {
                    ownedCert = new X509Certificate2(ssl.RemoteCertificate);
                    c2 = ownedCert;
                }
                bool matchedWildcardOnly = IsCertWildcardOnlyMatch(c2, normHost);

                string req = "HEAD / HTTP/1.1\r\nHost: " + normHost + "\r\nUser-Agent: NetPulse-Colexit/10.0\r\nConnection: close\r\n\r\n";
                byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                ssl.Write(reqBytes, 0, reqBytes.Length);
                ssl.Flush();

                byte[] buf = new byte[1024];
                int total = 0;
                while (total < buf.Length)
                {
                    int n = ssl.Read(buf, total, buf.Length - total);
                    if (n <= 0) break;
                    int scanFrom = Math.Max(0, total - 3);
                    total += n;
                    bool endOfHeaders = false;
                    for (int i = scanFrom; i + 3 < total; i++)
                    {
                        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                        {
                            total = i + 4;
                            endOfHeaders = true;
                            break;
                        }
                    }
                    if (endOfHeaders) break;
                }
                if (total <= 0) return false;
                string headers = Encoding.ASCII.GetString(buf, 0, total);
                bool ok = IsSafeEdgeHttpResponse(headers, normHost, matchedWildcardOnly);
                if (ok)
                {
                    sw.Stop();
                    totalMs = Math.Max(1L, sw.ElapsedMilliseconds);
                }
                return ok;
            }
            catch { return false; }
            finally
            {
                try { ownedCert?.Dispose(); } catch { }
                try { ssl?.Dispose(); } catch { }
                try { sock?.Close(); } catch { }
            }
        }

        internal static bool IsSafeEdgeHttpResponse(string headers, string targetHost, bool matchedWildcardOnly)
        {
            if (string.IsNullOrEmpty(headers)) return false;
            string normTarget = NormalizeHost(targetHost);
            if (normTarget.Length == 0) return false;

            int lineEnd = headers.IndexOf('\n');
            string statusLine = (lineEnd >= 0 ? headers.Substring(0, lineEnd) : headers).Trim();
            if (!statusLine.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase)) return false;
            int sp = statusLine.IndexOf(' ');
            if (sp < 0 || sp + 4 > statusLine.Length) return false;
            if (sp + 4 < statusLine.Length && statusLine[sp + 4] != ' ' && statusLine[sp + 4] != '\r')
                return false;

            int code;
            if (!int.TryParse(statusLine.Substring(sp + 1, 3), out code) || code < 100 || code > 599)
                return false;

            bool isRedirect = code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
            bool isAllowed = code == 200 || code == 204 || code == 429 || isRedirect;
            if (!isAllowed) return false;

            if (isRedirect && lineEnd >= 0)
            {
                string[] lines = headers.Substring(lineEnd + 1).Split('\n');
                for (int i = 0; i < lines.Length; i++)
                {
                    string ln = lines[i].TrimEnd('\r');
                    if (ln.Length == 0) break;
                    if (!ln.StartsWith("Location:", StringComparison.OrdinalIgnoreCase)) continue;

                    string loc = ln.Substring(9).Trim();
                    string lowerLoc = loc.ToLowerInvariant();
                    if (lowerLoc.Contains("195.82.146.") ||
                        lowerLoc.Contains("217.10.34.") ||
                        lowerLoc.Contains("warning.rt.ru") ||
                        lowerLoc.Contains("eais.rkn.gov.ru"))
                        return false;

                    if (matchedWildcardOnly && loc.Length > 0)
                    {
                        string candidateUri = loc.StartsWith("//", StringComparison.Ordinal) ? ("https:" + loc) : loc;
                        if (!candidateUri.StartsWith("/", StringComparison.Ordinal))
                        {
                            Uri locUri;
                            if (!Uri.TryCreate(candidateUri, UriKind.Absolute, out locUri))
                                return false;
                            string locHost = NormalizeHost(locUri.Host);
                            if (locHost.Length == 0 || !string.Equals(locHost, normTarget, StringComparison.OrdinalIgnoreCase))
                                return false;
                        }
                    }
                }
            }

            return true;
        }

        private static bool IsCertWildcardOnlyMatch(X509Certificate2 cert, string normTarget)
        {
            if (cert == null || string.IsNullOrEmpty(normTarget)) return true;
            bool hasExact = false;
            bool hasWildcard = false;
            bool sawAnySan = false;

            try
            {
                foreach (X509Extension ext in cert.Extensions)
                {
                    if (ext == null || ext.Oid == null || ext.Oid.Value != "2.5.29.17" || ext.RawData == null)
                        continue;
                    byte[] raw = ext.RawData;
                    int pos = 0;
                    int seqLen;
                    if (pos < raw.Length && raw[pos++] == 0x30 && TryReadDerLength(raw, ref pos, out seqLen))
                    {
                        int seqEnd = pos + seqLen;
                        while (pos < seqEnd)
                        {
                            byte tag = raw[pos++];
                            int itemLen;
                            if (!TryReadDerLength(raw, ref pos, out itemLen)) break;
                            if (tag == 0x82 && itemLen > 0)
                            {
                                sawAnySan = true;
                                string san = NormalizeHost(Encoding.ASCII.GetString(raw, pos, itemLen));
                                ClassifyCertDnsEntry(san, normTarget, ref hasExact, ref hasWildcard);
                            }
                            pos += itemLen;
                        }
                    }
                }
            }
            catch { }

            if (!sawAnySan)
            {
                try
                {
                    string cn = NormalizeHost(cert.GetNameInfo(X509NameType.DnsName, false));
                    if (cn.Length > 0)
                        ClassifyCertDnsEntry(cn, normTarget, ref hasExact, ref hasWildcard);
                }
                catch { }
            }

            if (hasExact) return false;
            return hasWildcard || !hasExact;
        }

        private static void ClassifyCertDnsEntry(string entry, string normTarget, ref bool hasExact, ref bool hasWildcard)
        {
            if (string.IsNullOrEmpty(entry)) return;
            if (string.Equals(entry, normTarget, StringComparison.OrdinalIgnoreCase))
            {
                hasExact = true;
                return;
            }
            if (entry.StartsWith("*.", StringComparison.Ordinal) && entry.Length > 2)
            {
                string suffix = entry.Substring(2);
                if (normTarget.Length > suffix.Length + 1 &&
                    normTarget[normTarget.Length - suffix.Length - 1] == '.' &&
                    normTarget.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    int prefixLen = normTarget.Length - suffix.Length - 1;
                    if (normTarget.IndexOf('.', 0, prefixLen) < 0)
                        hasWildcard = true;
                }
            }
        }

        private static bool TryReadDerLength(byte[] raw, ref int pos, out int length)
        {
            length = 0;
            if (pos >= raw.Length) return false;
            int b = raw[pos++];
            if ((b & 0x80) == 0)
            {
                length = b;
                return pos + length <= raw.Length;
            }
            int numBytes = b & 0x7F;
            if (numBytes <= 0 || numBytes > 3 || pos + numBytes > raw.Length) return false;
            int val = 0;
            for (int i = 0; i < numBytes; i++)
                val = (val << 8) | raw[pos++];
            length = val;
            return length >= 0 && pos + length <= raw.Length;
        }

        internal bool EnsureFastHealthyEdge(string host, int synTimeoutMs, out uint deadIpBe, out uint healthyIpBe)
        {
            deadIpBe = 0;
            healthyIpBe = 0;
            string norm = NormalizeHost(host);
            if (!IsEligibleForApexEdgeDiscovery(norm)) return false;
            string apexHost;
            if (!TryGetParentApexHost(norm, out apexHost)) return false;

            IPAddress firstV4 = null;
            CacheEntry cachedEntry;
            if (_cache.TryGetValue(norm + ":1", out cachedEntry) && cachedEntry != null &&
                cachedEntry.HardExpiresUtcTicks > DateTime.UtcNow.Ticks &&
                cachedEntry.Addresses != null && cachedEntry.Addresses.Length > 0)
            {
                for (int i = 0; i < cachedEntry.Addresses.Length; i++)
                {
                    IPAddress ci = cachedEntry.Addresses[i];
                    if (ci == null || ci.AddressFamily != AddressFamily.InterNetwork) continue;
                    try
                    {
                        using (var sc = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            sc.Ttl = OwnSocketTtl;
                            sc.NoDelay = true;
                            var swC = Stopwatch.StartNew();
                            var arC = sc.BeginConnect(ci, 443, null, null);
                            try
                            {
                                if (arC.AsyncWaitHandle.WaitOne(85, false))
                                {
                                    sc.EndConnect(arC);
                                    swC.Stop();
                                    if (swC.ElapsedMilliseconds <= 85)
                                        return false;
                                }
                            }
                            finally { try { arC.AsyncWaitHandle.Close(); } catch { } }
                        }
                    }
                    catch { }
                }
            }
            try
            {
                IPAddress[] sysIps = Dns.GetHostAddresses(norm);
                for (int i = 0; i < sysIps.Length; i++)
                {
                    if (sysIps[i] != null && sysIps[i].AddressFamily == AddressFamily.InterNetwork)
                    {
                        firstV4 = sysIps[i];
                        break;
                    }
                }
            }
            catch { }
            if (firstV4 == null)
            {
                IPAddress[] authIps = ResolveAuthoritative(norm, 2000);
                for (int i = 0; i < authIps.Length; i++)
                {
                    if (authIps[i] != null && authIps[i].AddressFamily == AddressFamily.InterNetwork)
                    {
                        firstV4 = authIps[i];
                        break;
                    }
                }
            }
            if (firstV4 == null) return false;
            byte[] raw = firstV4.GetAddressBytes();
            if (raw.Length != 4) return false;
            uint ipBe = IpUtil.ToUInt32Be(raw, 0);
            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IsSinkholeIpBytes(raw[0], raw[1], raw[2], raw[3]))
                return false;

            bool synOk = false;
            long synRttMs = long.MaxValue;
            Task<IPAddress> specTask = null;
            try
            {
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    s.Ttl = OwnSocketTtl;
                    s.NoDelay = true;
                    int totalTimeout = Math.Max(500, synTimeoutMs);
                    int specWait = Math.Min(350, totalTimeout);
                    var sw = Stopwatch.StartNew();
                    var ar = s.BeginConnect(firstV4, 443, null, null);
                    try
                    {
                        if (ar.AsyncWaitHandle.WaitOne(specWait, false))
                        {
                            s.EndConnect(ar);
                            sw.Stop();
                            synRttMs = Math.Max(1L, sw.ElapsedMilliseconds);
                            synOk = true;
                        }
                        else if (totalTimeout > specWait)
                        {
                            specTask = Task.Run(() =>
                            {
                                IPAddress h;
                                return TryDiscoverHealthyApexEdge(norm, ipBe, out h) ? h : null;
                            });
                            if (ar.AsyncWaitHandle.WaitOne(totalTimeout - specWait, false))
                            {
                                s.EndConnect(ar);
                                sw.Stop();
                                synRttMs = Math.Max(1L, sw.ElapsedMilliseconds);
                                synOk = true;
                            }
                        }
                    }
                    finally
                    {
                        try { ar.AsyncWaitHandle.Close(); } catch { }
                    }
                }
            }
            catch { synOk = false; }

            if (!synOk)
            {
                IPAddress healthy = null;
                if (specTask != null)
                {
                    try { if (specTask.Wait(2800)) healthy = specTask.Result; } catch { }
                }
                if (healthy == null)
                {
                    if (!TryDiscoverHealthyApexEdge(norm, ipBe, out healthy) || healthy == null)
                        return false;
                }
                byte[] hb = healthy.GetAddressBytes();
                if (hb.Length != 4) return false;
                deadIpBe = ipBe;
                healthyIpBe = IpUtil.ToUInt32Be(hb, 0);
                return true;
            }

            // Even when OS DNS IP is alive, proactively pin the fastest verified EU edge (~70ms)
            // in the 0ms DNS cache if the current IP is slower than 78ms so OS TTL rotation never hits a dead POP.
            if (synRttMs > 78)
            {
                if (specTask == null)
                {
                    IPAddress faster;
                    TryDiscoverHealthyApexEdge(norm, 0, out faster);
                }
            }
            return false;
        }

        internal bool TryVerifyAndArmApexFailover(string host, int synTimeoutMs, out uint deadIpBe, out uint healthyIpBe)
        {
            deadIpBe = 0;
            healthyIpBe = 0;
            string norm = NormalizeHost(host);
            if (!IsEligibleForApexEdgeDiscovery(norm)) return false;
            string apexHost;
            if (!TryGetParentApexHost(norm, out apexHost)) return false;

            IPAddress firstV4 = null;
            CacheEntry cachedEntry;
            if (_cache.TryGetValue(norm + ":1", out cachedEntry) && cachedEntry != null &&
                cachedEntry.HardExpiresUtcTicks > DateTime.UtcNow.Ticks &&
                cachedEntry.Addresses != null && cachedEntry.Addresses.Length > 0)
            {
                for (int i = 0; i < cachedEntry.Addresses.Length; i++)
                {
                    IPAddress ci = cachedEntry.Addresses[i];
                    if (ci == null || ci.AddressFamily != AddressFamily.InterNetwork) continue;
                    try
                    {
                        using (var sc = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            sc.Ttl = OwnSocketTtl;
                            sc.NoDelay = true;
                            var swC = Stopwatch.StartNew();
                            var arC = sc.BeginConnect(ci, 443, null, null);
                            try
                            {
                                if (arC.AsyncWaitHandle.WaitOne(85, false))
                                {
                                    sc.EndConnect(arC);
                                    swC.Stop();
                                    if (swC.ElapsedMilliseconds <= 85)
                                        return false;
                                }
                            }
                            finally { try { arC.AsyncWaitHandle.Close(); } catch { } }
                        }
                    }
                    catch { }
                }
            }
            try
            {
                IPAddress[] sysIps = Dns.GetHostAddresses(norm);
                for (int i = 0; i < sysIps.Length; i++)
                {
                    if (sysIps[i] != null && sysIps[i].AddressFamily == AddressFamily.InterNetwork)
                    {
                        firstV4 = sysIps[i];
                        break;
                    }
                }
            }
            catch { }
            if (firstV4 == null)
            {
                IPAddress[] authIps = ResolveAuthoritative(norm, 2000);
                for (int i = 0; i < authIps.Length; i++)
                {
                    if (authIps[i] != null && authIps[i].AddressFamily == AddressFamily.InterNetwork)
                    {
                        firstV4 = authIps[i];
                        break;
                    }
                }
            }
            if (firstV4 == null) return false;
            byte[] raw = firstV4.GetAddressBytes();
            if (raw.Length != 4) return false;
            uint ipBe = IpUtil.ToUInt32Be(raw, 0);
            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IsSinkholeIpBytes(raw[0], raw[1], raw[2], raw[3]))
                return false;

            // Test raw TCP SYN with TTL=117: if SYN succeeds, IP is NOT blackholed (no redirect needed!).
            bool synOk = false;
            try
            {
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    s.Ttl = OwnSocketTtl;
                    s.NoDelay = true;
                    var ar = s.BeginConnect(firstV4, 443, null, null);
                    try
                    {
                        if (ar.AsyncWaitHandle.WaitOne(Math.Max(500, synTimeoutMs), false))
                        {
                            s.EndConnect(ar);
                            synOk = true;
                        }
                    }
                    finally
                    {
                        try { ar.AsyncWaitHandle.Close(); } catch { }
                    }
                }
            }
            catch { synOk = false; }
            if (synOk) return false;

            IPAddress healthy;
            if (!TryDiscoverHealthyApexEdge(norm, ipBe, out healthy) || healthy == null)
                return false;
            byte[] hb = healthy.GetAddressBytes();
            if (hb.Length != 4) return false;
            deadIpBe = ipBe;
            healthyIpBe = IpUtil.ToUInt32Be(hb, 0);
            return true;
        }

        /// <summary>
        /// Zero-dict fast extraction of all unique public non-sinkhole IPv4 (A) and IPv6 (AAAA) answers
        /// alongside the normalized query host from a clean NOERROR DNS response.
        /// Zero heap allocations when anCount == 0.
        /// </summary>
        public bool TryExtractAllAnswersWithHost(byte[] buf, int off, int len, out string host, out IPAddress[] ips)
        {
            host = "";
            ips = null;
            if (buf == null || len < 17 || off < 0 || off + len > buf.Length) return false;
            if ((buf[off + 2] & 0x80) == 0) return false;
            ushort flags = IpUtil.ToUInt16Be(buf, off + 2);
            if ((flags & 0x0F) != 0) return false; // NOERROR only
            ushort qdCount = IpUtil.ToUInt16Be(buf, off + 4);
            ushort anCount = IpUtil.ToUInt16Be(buf, off + 6);
            if (qdCount == 0 || anCount == 0) return false;

            int end = off + len;
            int pos = off + 12;
            string qn;
            if (!TryReadName(buf, off, end, ref pos, out qn) || pos + 4 > end) return false;
            ushort qtype = IpUtil.ToUInt16Be(buf, pos);
            pos += 4;
            if (qtype != 1 && qtype != 28) return false;
            string norm = NormalizeHost(qn);
            if (norm.Length == 0 || IpUtil.IsPureDomesticOrSkipForDesync(norm)) return false;

            for (int q = 1; q < qdCount; q++)
            {
                if (!SkipName(buf, off, end, ref pos) || pos + 4 > end) return false;
                pos += 4;
            }

            List<IPAddress> list = null;
            for (int a = 0; a < anCount; a++)
            {
                if (!SkipName(buf, off, end, ref pos) || pos + 10 > end) return false;
                ushort rt = IpUtil.ToUInt16Be(buf, pos);
                ushort rc = IpUtil.ToUInt16Be(buf, pos + 2);
                ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > end) return false;
                if (rc == 1 && rt == 1 && rdlen == 4)
                {
                    byte b0 = buf[pos], b1 = buf[pos + 1], b2 = buf[pos + 2], b3 = buf[pos + 3];
                    uint ipBe = IpUtil.ToUInt32Be(buf, pos);
                    if (!IpUtil.IsPrivateOrLoopback(ipBe) && !IsSinkholeIpBytes(b0, b1, b2, b3))
                    {
                        var ip = new IPAddress(new byte[] { b0, b1, b2, b3 });
                        if (list == null) list = new List<IPAddress>(4);
                        if (!list.Contains(ip)) list.Add(ip);
                    }
                }
                else if (rc == 1 && rt == 28 && rdlen == 16)
                {
                    if (IsPublicNonSinkholeIpv6Bytes(buf, pos))
                    {
                        byte[] v6 = new byte[16];
                        Buffer.BlockCopy(buf, pos, v6, 0, 16);
                        var ip = new IPAddress(v6);
                        if (list == null) list = new List<IPAddress>(4);
                        if (!list.Contains(ip)) list.Add(ip);
                    }
                }
                pos += rdlen;
            }

            if (list == null || list.Count == 0) return false;
            host = norm;
            ips = list.ToArray();
            return true;
        }

        private static bool IsPublicNonSinkholeIpv6Bytes(byte[] buf, int pos)
        {
            byte b0 = buf[pos];
            byte b1 = buf[pos + 1];
            if (b0 == 0xFF) return false; // Multicast ff00::/8
            if ((b0 & 0xFE) == 0xFC) return false; // Unique Local fc00::/7
            if (b0 == 0xFE && (b1 & 0xC0) == 0x80) return false; // Link-Local fe80::/10
            if (b0 == 0x20 && b1 == 0x01 && buf[pos + 2] == 0x0D && buf[pos + 3] == 0xB8) return false; // 2001:db8::/32
            if (b0 == 0x01 && b1 == 0x00 && buf[pos + 2] == 0 && buf[pos + 3] == 0 &&
                buf[pos + 4] == 0 && buf[pos + 5] == 0 && buf[pos + 6] == 0 && buf[pos + 7] == 0)
                return false; // RFC 6666 0100::/64 discard sinkhole

            bool first10Zero = true;
            for (int i = 0; i < 10; i++)
            {
                if (buf[pos + i] != 0) { first10Zero = false; break; }
            }
            if (first10Zero)
            {
                // Reject ::, ::1, and ::ffff:a.b.c.d IPv4-mapped/compatible addresses
                if (buf[pos + 10] == 0xFF && buf[pos + 11] == 0xFF) return false;
                if (buf[pos + 10] == 0 && buf[pos + 11] == 0 &&
                    buf[pos + 12] == 0 && buf[pos + 13] == 0 && buf[pos + 14] == 0 &&
                    (buf[pos + 15] == 0 || buf[pos + 15] == 1))
                    return false;
            }
            return true;
        }

        /// <summary>
        /// Zero-dict fast extraction of the first public non-sinkhole IPv4 A answer (and query host).
        /// Used to track hostname ownership even for single-IP SYN-blackholed hosts.
        /// </summary>
        public bool TryExtractFirstIpv4Answer(byte[] buf, int off, int len, out string host, out uint answerIpBe)
        {
            host = "";
            answerIpBe = 0;
            if (buf == null || len < 17 || off < 0 || off + len > buf.Length) return false;
            if ((buf[off + 2] & 0x80) == 0) return false;
            ushort flags = IpUtil.ToUInt16Be(buf, off + 2);
            if ((flags & 0x0F) != 0) return false;
            ushort qdCount = IpUtil.ToUInt16Be(buf, off + 4);
            ushort anCount = IpUtil.ToUInt16Be(buf, off + 6);
            if (qdCount == 0 || anCount == 0) return false;

            int end = off + len;
            int pos = off + 12;
            string qn;
            if (!TryReadName(buf, off, end, ref pos, out qn) || pos + 4 > end) return false;
            ushort qtype = IpUtil.ToUInt16Be(buf, pos);
            pos += 4;
            if (qtype != 1) return false;
            string norm = NormalizeHost(qn);
            if (norm.Length == 0 || IpUtil.IsPureDomesticOrSkipForDesync(norm)) return false;

            for (int q = 1; q < qdCount; q++)
            {
                if (!SkipName(buf, off, end, ref pos) || pos + 4 > end) return false;
                pos += 4;
            }
            for (int a = 0; a < anCount; a++)
            {
                if (!SkipName(buf, off, end, ref pos) || pos + 10 > end) return false;
                ushort rt = IpUtil.ToUInt16Be(buf, pos);
                ushort rc = IpUtil.ToUInt16Be(buf, pos + 2);
                ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > end) return false;
                if (rc == 1 && rt == 1 && rdlen == 4)
                {
                    byte b0 = buf[pos], b1 = buf[pos + 1], b2 = buf[pos + 2], b3 = buf[pos + 3];
                    uint ipBe = IpUtil.ToUInt32Be(buf, pos);
                    if (!IpUtil.IsPrivateOrLoopback(ipBe) && !IsSinkholeIpBytes(b0, b1, b2, b3))
                    {
                        host = norm;
                        answerIpBe = ipBe;
                        return true;
                    }
                }
                pos += rdlen;
            }
            return false;
        }

        /// <summary>
        /// Zero-dict fast extraction of unique public non-sinkhole IPv4 A answers from a clean DNS reply.
        /// Returns true iff at least 2 unique public IPv4 answers are present.
        /// </summary>
        public bool TryExtractIpv4Answers(byte[] buf, int off, int len, out uint[] answerIpsBe)
        {
            answerIpsBe = null;
            if (buf == null || len < 17 || off < 0 || off + len > buf.Length) return false;
            if ((buf[off + 2] & 0x80) == 0) return false;
            ushort flags = IpUtil.ToUInt16Be(buf, off + 2);
            if ((flags & 0x0F) != 0) return false; // NOERROR only
            ushort qdCount = IpUtil.ToUInt16Be(buf, off + 4);
            ushort anCount = IpUtil.ToUInt16Be(buf, off + 6);
            if (qdCount == 0 || anCount < 2) return false;

            int end = off + len;
            int pos = off + 12;
            if (!SkipName(buf, off, end, ref pos) || pos + 4 > end) return false;
            ushort qtype = IpUtil.ToUInt16Be(buf, pos);
            pos += 4;
            if (qtype != 1) return false;

            for (int q = 1; q < qdCount; q++)
            {
                if (!SkipName(buf, off, end, ref pos) || pos + 4 > end) return false;
                pos += 4;
            }

            List<uint> list = null;
            for (int a = 0; a < anCount; a++)
            {
                if (!SkipName(buf, off, end, ref pos) || pos + 10 > end) return false;
                ushort rt = IpUtil.ToUInt16Be(buf, pos);
                ushort rc = IpUtil.ToUInt16Be(buf, pos + 2);
                ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > end) return false;
                if (rc == 1 && rt == 1 && rdlen == 4)
                {
                    byte b0 = buf[pos], b1 = buf[pos + 1], b2 = buf[pos + 2], b3 = buf[pos + 3];
                    uint ipBe = IpUtil.ToUInt32Be(buf, pos);
                    if (!IpUtil.IsPrivateOrLoopback(ipBe) && !IsSinkholeIpBytes(b0, b1, b2, b3))
                    {
                        if (list == null) list = new List<uint>(4);
                        if (!list.Contains(ipBe)) list.Add(ipBe);
                    }
                }
                pos += rdlen;
            }

            if (list == null || list.Count < 2) return false;
            answerIpsBe = list.ToArray();
            return true;
        }

        public static byte[] BuildFilteredIpv4ReplyWire(byte[] origRespBuf, int off, int len, uint[] healthyIpsBe)
        {
            if (origRespBuf == null || len < 17 || off < 0 || off + len > origRespBuf.Length ||
                healthyIpsBe == null || healthyIpsBe.Length == 0)
                return null;
            byte[] qCopy = new byte[len];
            Buffer.BlockCopy(origRespBuf, off, qCopy, 0, len);
            ushort txId = IpUtil.ToUInt16Be(qCopy, 0);
            var ipArr = new IPAddress[healthyIpsBe.Length];
            for (int i = 0; i < healthyIpsBe.Length; i++)
            {
                uint v = healthyIpsBe[i];
                ipArr[i] = new IPAddress(new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });
            }
            return BuildIpReplyWire(qCopy, qCopy.Length, txId, 1, ipArr, 120);
        }

        /// <summary>
        /// Interleaves NS hostnames round-robin by parent zone suffix (after first '.') so
        /// multi-provider zones (e.g. r06.twtrdns.net vs u06.twtrdns.net) are tried immediately.
        /// </summary>
        internal static List<string> OrderNsNamesForDiversity(List<string> nsNames)
        {
            var result = new List<string>(nsNames != null ? nsNames.Count : 0);
            if (nsNames == null || nsNames.Count == 0) return result;

            var groupOrder = new List<string>(8);
            var groups = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < nsNames.Count; i++)
            {
                string norm = NormalizeHost(nsNames[i]);
                if (norm.Length == 0 || !seen.Add(norm)) continue;
                int dot = norm.IndexOf('.');
                string key = (dot >= 0 && dot + 1 < norm.Length) ? norm.Substring(dot + 1) : norm;
                List<string> g;
                if (!groups.TryGetValue(key, out g))
                {
                    g = new List<string>(4);
                    groups[key] = g;
                    groupOrder.Add(key);
                }
                g.Add(norm);
            }

            int round = 0;
            bool added;
            do
            {
                added = false;
                for (int i = 0; i < groupOrder.Count; i++)
                {
                    List<string> g = groups[groupOrder[i]];
                    if (round < g.Count)
                    {
                        result.Add(g[round]);
                        added = true;
                    }
                }
                round++;
            } while (added);

            return result;
        }

        /// <summary>
        /// Interleaves IPv4 addresses round-robin by /16 prefix up to maxCount so parallel
        /// TCP:53 races span distinct providers (e.g. AWS 205.251.x.x vs UltraDNS 204.74.x.x).
        /// </summary>
        internal static IPAddress[] OrderIpsBySlash16Diversity(List<IPAddress> ips, int maxCount)
        {
            if (ips == null || ips.Count == 0 || maxCount <= 0) return new IPAddress[0];

            var groupOrder = new List<int>(6);
            var groups = new Dictionary<int, List<IPAddress>>();
            var seen = new HashSet<IPAddress>();

            for (int i = 0; i < ips.Count; i++)
            {
                IPAddress ip = ips[i];
                if (ip == null || !seen.Add(ip)) continue;
                int key = -1;
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    byte[] b = ip.GetAddressBytes();
                    if (b.Length == 4) key = (b[0] << 8) | b[1];
                }
                List<IPAddress> g;
                if (!groups.TryGetValue(key, out g))
                {
                    g = new List<IPAddress>(4);
                    groups[key] = g;
                    groupOrder.Add(key);
                }
                g.Add(ip);
            }

            var result = new List<IPAddress>(Math.Min(maxCount, seen.Count));
            int round = 0;
            bool added;
            do
            {
                added = false;
                for (int i = 0; i < groupOrder.Count && result.Count < maxCount; i++)
                {
                    List<IPAddress> g = groups[groupOrder[i]];
                    if (round < g.Count)
                    {
                        result.Add(g[round]);
                        added = true;
                    }
                }
                round++;
            } while (added && result.Count < maxCount);

            return result.ToArray();
        }

        private static bool AllSameSlash16(List<IPAddress> ips)
        {
            if (ips == null || ips.Count == 0) return true;
            int firstKey = -1;
            for (int i = 0; i < ips.Count; i++)
            {
                IPAddress ip = ips[i];
                if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) continue;
                byte[] b = ip.GetAddressBytes();
                if (b.Length != 4) continue;
                int key = (b[0] << 8) | b[1];
                if (firstKey < 0) firstKey = key;
                else if (key != firstKey) return false;
            }
            return true;
        }

        public IPAddress[] ResolveAuthoritative(string host, int timeoutMs = 2200)
        {
            return ResolveAuthoritative(host, 1, timeoutMs);
        }

        private IPAddress[] ResolveAuthoritative(string rawHost, ushort qtype, int timeoutMs)
        {
            bool authNx;
            bool isNoData;
            uint ttl;
            return ResolveAuthoritativeInternal(rawHost, qtype, timeoutMs, out authNx, out isNoData, out ttl);
        }

        private IPAddress[] ResolveAuthoritativeInternal(
            string rawHost, ushort qtype, int timeoutMs,
            out bool authNx, out bool isNoData, out uint remTtl, bool markRescued = false)
        {
            authNx = false;
            isNoData = false;
            remTtl = MinSuccessTtlSec;

            string host = NormalizeHost(rawHost);
            if (host.Length == 0 || host.Length > 253 || IpUtil.IsPureDomesticOrSkipForDesync(host))
                return new IPAddress[0];
            IPAddress literal;
            if (IPAddress.TryParse(host, out literal))
                return new IPAddress[] { literal };

            string key = host + ":" + qtype;
            long now = DateTime.UtcNow.Ticks;
            CacheEntry cached;
            if (_cache.TryGetValue(key, out cached) && cached != null)
            {
                if (cached.ExpiresUtcTicks > now)
                {
                    Interlocked.Exchange(ref cached.LastUsedUtcTicks, now);
                    if (markRescued && !cached.IsFailed && cached.Addresses != null && cached.Addresses.Length > 0)
                        cached.IsRescued = true;
                    authNx = cached.IsAuthNx;
                    isNoData = cached.IsNoData;
                    long rem = (cached.ExpiresUtcTicks - now) / TimeSpan.TicksPerSecond;
                    remTtl = (uint)Math.Max(1L, Math.Min(MaxSuccessTtlSec, rem));
                    return cached.IsFailed ? new IPAddress[0] : cached.Addresses;
                }
                if (cached.HardExpiresUtcTicks > now && !cached.IsFailed && cached.Addresses != null && cached.Addresses.Length > 0)
                {
                    Interlocked.Exchange(ref cached.LastUsedUtcTicks, now);
                    if (markRescued) cached.IsRescued = true;
                    remTtl = SwrWireTtlSec;
                    if (!cached.IsPinnedSeed)
                        TriggerBackgroundSwrRefresh(key, host, qtype, markRescued || cached.IsRescued, cached);
                    return cached.Addresses;
                }
                CacheEntry ig;
                _cache.TryRemove(key, out ig);
            }

            int budgetMs = Math.Max(400, Math.Min(timeoutMs, 5000));
            Task<SingleflightResult> flightTask = null;
            bool isLeader = false;
            while (true)
            {
                if (_inFlight.TryGetValue(key, out flightTask) && flightTask != null)
                    break;
                var created = new Task<SingleflightResult>(() => ExecuteAuthoritativeWalk(key, host, qtype, budgetMs, markRescued));
                if (_inFlight.TryAdd(key, created))
                {
                    flightTask = created;
                    isLeader = true;
                    break;
                }
            }

            SingleflightResult sfRes;
            if (isLeader)
            {
                try
                {
                    flightTask.RunSynchronously(TaskScheduler.Default);
                }
                finally
                {
                    Task<SingleflightResult> igFlight;
                    _inFlight.TryRemove(key, out igFlight);
                }
                sfRes = flightTask.Status == TaskStatus.RanToCompletion ? flightTask.Result : null;
            }
            else
            {
                try
                {
                    flightTask.Wait(budgetMs + 200);
                }
                catch { }
                sfRes = flightTask.Status == TaskStatus.RanToCompletion ? flightTask.Result : null;
            }

            if (sfRes == null) return new IPAddress[0];
            authNx = sfRes.AuthNx;
            isNoData = sfRes.IsNoData;
            remTtl = sfRes.RemTtl;
            if (markRescued && !sfRes.AuthNx && sfRes.Ips != null && sfRes.Ips.Length > 0)
            {
                CacheEntry ce;
                if (_cache.TryGetValue(key, out ce) && ce != null && !ce.IsFailed) ce.IsRescued = true;
            }
            return sfRes.Ips ?? new IPAddress[0];
        }

        private static string GetZone2(string host)
        {
            if (string.IsNullOrEmpty(host)) return "";
            int lastDot = host.LastIndexOf('.');
            if (lastDot <= 0) return host;
            int prevDot = host.LastIndexOf('.', lastDot - 1);
            return prevDot >= 0 ? host.Substring(prevDot + 1) : host;
        }

        internal bool IsEcsZoneCachedForTest(string host)
        {
            string z = GetZone2(NormalizeHost(host));
            long exp;
            return z.Length > 0 && _ecsRequiredZones.TryGetValue(z, out exp) && exp > Stopwatch.GetTimestamp();
        }

        internal void RecordEcsZoneForTest(string host)
        {
            string z = GetZone2(NormalizeHost(host));
            if (z.Length > 0 && !IsGoogleOrYouTubeCdnHost(z))
                _ecsRequiredZones[z] = Stopwatch.GetTimestamp() + EcsZoneTtlSec * Stopwatch.Frequency;
        }

        private SingleflightResult ExecuteAuthoritativeWalk(string key, string host, ushort qtype, int budgetMs, bool markRescued, bool isBackgroundSwr = false)
        {
            long deadlineSw = Stopwatch.GetTimestamp() + (long)(budgetMs * (Stopwatch.Frequency / 1000.0));
            uint minTtl;
            bool walkAuthNx;
            bool walkNoData;
            bool walkCnameChased;
            bool preferTcp = Volatile.Read(ref _udp53DegradedUntilSw) > Stopwatch.GetTimestamp();
            bool ecsEligible = qtype == 1 && !IsGoogleOrYouTubeCdnHost(host) && !IpUtil.IsBypassDirectRuDomain(host);
            string zone2 = ecsEligible ? GetZone2(host) : "";
            long ecsExp;
            bool skipStage1 = false;
            if (ecsEligible && zone2.Length > 0 && _ecsRequiredZones.TryGetValue(zone2, out ecsExp))
            {
                long nowSwEcs = Stopwatch.GetTimestamp();
                if (ecsExp > nowSwEcs)
                {
                    skipStage1 = true;
                    if (ecsExp != long.MaxValue)
                        _ecsRequiredZones[zone2] = nowSwEcs + EcsZoneTtlSec * Stopwatch.Frequency;
                }
            }

            IPAddress[] ips = WalkIterative(
                host, qtype, deadlineSw, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                out minTtl, out walkAuthNx, out walkNoData, out walkCnameChased, ref preferTcp, skipStage1 ? GeoRescueEcsPrefix : null);

            // Stage-2 Colexit GeoDNS-ECS Rescue: if the domain's own authoritative NS returned a RU GeoDNS
            // blackhole (e.g. 0.0.0.1 or dangling CNAME NXDOMAIN), re-query the SAME authoritative NS with EU ECS.
            bool allowStage2Nx = !walkAuthNx || (walkCnameChased && IpUtil.IsTargetBlockedDomain(host));
            if (!skipStage1 && (ips == null || ips.Length == 0) && allowStage2Nx && ecsEligible &&
                RemainingMs(deadlineSw) > 450)
            {
                uint ecsTtl;
                bool ecsNx;
                bool ecsNoData;
                IPAddress[] ecsIps = WalkIterative(
                    host, qtype, deadlineSw, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                    out ecsTtl, out ecsNx, out ecsNoData, ref preferTcp, GeoRescueEcsPrefix);
                if (ecsIps != null && ecsIps.Length > 0)
                {
                    ips = ecsIps;
                    minTtl = ecsTtl;
                    walkAuthNx = false;
                    walkNoData = false;
                    if (zone2.Length > 0)
                    {
                        long existingExp;
                        if (!_ecsRequiredZones.TryGetValue(zone2, out existingExp) || existingExp != long.MaxValue)
                            _ecsRequiredZones[zone2] = Stopwatch.GetTimestamp() + EcsZoneTtlSec * Stopwatch.Frequency;
                    }
                }
                else
                {
                    walkAuthNx |= ecsNx;
                    walkNoData |= ecsNoData;
                }
            }

            return ApplyWalkResult(key, host, qtype, ips, minTtl, walkAuthNx, walkNoData, markRescued, isBackgroundSwr);
        }

        private SingleflightResult ApplyWalkResult(
            string key, string host, ushort qtype, IPAddress[] ips, uint minTtl,
            bool walkAuthNx, bool walkNoData, bool markRescued, bool isBackgroundSwr)
        {
            uint remTtl = ClampTtl(minTtl);

            if (walkAuthNx)
            {
                StoreRealNx(host, qtype);
                StoreCache(key, null, RealNxTtlSec, true, false);
                return new SingleflightResult { Ips = new IPAddress[0], AuthNx = true, IsNoData = false, RemTtl = remTtl };
            }
            if (ips != null && ips.Length > 0)
            {
                StoreCache(key, ips, remTtl, false, false, markRescued);
                return new SingleflightResult { Ips = ips, AuthNx = false, IsNoData = false, RemTtl = remTtl };
            }
            if (qtype == 28 && walkNoData)
            {
                StoreCache(key, null, remTtl, false, true);
                return new SingleflightResult { Ips = new IPAddress[0], AuthNx = false, IsNoData = true, RemTtl = remTtl };
            }

            if (!isBackgroundSwr)
            {
                StoreCache(key, null, FailCooldownSec, false, false);
            }
            else
            {
                CacheEntry swrPrev;
                long nowTicks = DateTime.UtcNow.Ticks;
                if (_cache.TryGetValue(key, out swrPrev) && swrPrev != null &&
                    !swrPrev.IsFailed && swrPrev.Addresses != null && swrPrev.Addresses.Length > 0 &&
                    swrPrev.ExpiresUtcTicks <= nowTicks)
                {
                    long bumped = nowTicks + TimeSpan.FromSeconds(30).Ticks;
                    if (swrPrev.HardExpiresUtcTicks > 0 && bumped > swrPrev.HardExpiresUtcTicks)
                        bumped = swrPrev.HardExpiresUtcTicks;
                    Interlocked.Exchange(ref swrPrev.ExpiresUtcTicks, bumped);
                }
            }
            return new SingleflightResult { Ips = new IPAddress[0], AuthNx = false, IsNoData = false, RemTtl = remTtl };
        }

        private bool IsPoisonedOrSinkhole(ParsedDns resp, string host)
        {
            if (IpUtil.IsPureDomesticOrSkipForDesync(host)) return false;

            if (resp.Rcode == 3)
            {
                if (IsCachedRealNx(host, resp.Qtype)) return false;
                if (resp.HasSoa && (!IpUtil.IsTargetBlockedDomain(host) || IpUtil.IsGoogleVideoHost(host)))
                    return false;
                if (IpUtil.IsTargetBlockedDomain(host)) return true;
                if (resp.NsCount > 0) return false;
                if (IsLikelyAdTrackerOrTelemetry(host)) return false;
                return true;
            }
            if (resp.Rcode != 0) return false;
            if (resp.Qtype == 28) return false;
            if (resp.AnCount == 0) return IpUtil.IsTargetBlockedDomain(host);

            if (resp.Qtype == 1)
            {
                bool isTarget = IpUtil.IsTargetBlockedDomain(host);
                foreach (var kv in resp.A)
                {
                    List<IPAddress> list = kv.Value;
                    if (list == null) continue;
                    for (int i = 0; i < list.Count; i++)
                    {
                        IPAddress ip = list[i];
                        if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (IsKnownIspBlockpage(ip)) return true;
                        if (isTarget && IsSinkholeIp(ip)) return true;
                    }
                }
            }
            return false;
        }

        private static bool IsLikelyAdTrackerOrTelemetry(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            if (host.StartsWith("ads.", StringComparison.OrdinalIgnoreCase) ||
                host.IndexOf(".ads.", StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
            for (int i = 0; i < AdTrackerPatterns.Length; i++)
            {
                if (host.IndexOf(AdTrackerPatterns[i], StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }

        private static bool IsKnownIspBlockpage(byte b0, byte b1, byte b2)
        {
            return (b0 == 195 && b1 == 82 && b2 == 146) ||
                   (b0 == 217 && b1 == 10 && b2 == 34);
        }

        private static bool IsKnownIspBlockpage(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = ip.GetAddressBytes();
            return b.Length == 4 && IsKnownIspBlockpage(b[0], b[1], b[2]);
        }

        private static bool IsSinkholeIpBytes(byte b0, byte b1, byte b2, byte b3)
        {
            // 127.65.71.x is AGUnlocker (Antigravity Unlocker) local MITM redirect range — never treat as RKN sinkhole.
            if (b0 == 127 && b1 == 65 && b2 == 71) return false;
            if (IsKnownIspBlockpage(b0, b1, b2)) return true;
            if (b0 == 0 || b0 == 10 || b0 == 127) return true;
            if (b0 == 169 && b1 == 254) return true;
            if (b0 == 192 && b1 == 168) return true;
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return true;
            uint v4 = ((uint)b0 << 24) | ((uint)b1 << 16) | ((uint)b2 << 8) | b3;
            return IpUtil.IsPrivateOrLoopback(v4);
        }

        private static bool IsSinkholeIp(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4) return false;
            return IsSinkholeIpBytes(b[0], b[1], b[2], b[3]);
        }

        private IPAddress[] WalkIterative(
            string startHost, ushort qtype, long deadlineSw, int depth,
            HashSet<string> active, out uint outTtl, out bool authNx, out bool isNoData, ref bool preferTcp, byte[] ecsOverride = null,
            CancellationToken cancel = default(CancellationToken))
        {
            bool igCname;
            return WalkIterative(startHost, qtype, deadlineSw, depth, active, out outTtl, out authNx, out isNoData, out igCname, ref preferTcp, ecsOverride, cancel);
        }

        private IPAddress[] WalkIterative(
            string startHost, ushort qtype, long deadlineSw, int depth,
            HashSet<string> active, out uint outTtl, out bool authNx, out bool isNoData, out bool cnameChased, ref bool preferTcp, byte[] ecsOverride = null,
            CancellationToken cancel = default(CancellationToken))
        {
            outTtl = MinSuccessTtlSec;
            authNx = false;
            isNoData = false;
            cnameChased = false;
            if (cancel.IsCancellationRequested || depth > MaxHops || !active.Add(startHost + ":" + qtype)) return null;
            try
            {
                string target = startHost;
                string zone;
                IPAddress[] servers = DeepestCachedZone(target, out zone);
                bool sendRealEcs = qtype == 1 && Volatile.Read(ref _localIspSlash24) != null &&
                                   (IpUtil.IsAsciiHostSuffix(target, "googlevideo.com") ||
                                    IpUtil.IsAsciiHostSuffix(target, "youtube.com") ||
                                    IpUtil.IsAsciiHostSuffix(target, "l.google.com"));
                var visitedZones = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                int cnameHops = 0;

                for (int hop = 0; hop < MaxHops; hop++)
                {
                    if (cancel.IsCancellationRequested) break;
                    int rem = RemainingMs(deadlineSw);
                    if (rem <= 60 || servers == null || servers.Length == 0) break;

                    // Never send EDNS0 Client Subnet to Root (".") or top-level TLD servers (e.g. "com").
                    byte[] hopEcs = ecsOverride != null
                        ? (zone != "." && zone.IndexOf('.') > 0 ? ecsOverride : null)
                        : (sendRealEcs && zone != "." && zone.IndexOf('.') > 0 ? Volatile.Read(ref _localIspSlash24) : null);
                    bool cfClearedEcs = false;
                    if (ecsOverride != null && IpUtil.IsAsciiHostSuffix(target, "cloudfront.net"))
                    {
                        hopEcs = null;
                        cfClearedEcs = true;
                    }

                    ParsedDns msg = QueryHop(servers, target, qtype, hopEcs, deadlineSw, ref preferTcp);
                    if (cfClearedEcs && (msg == null || (msg.AnCount == 0 && msg.NsNames.Count == 0)))
                        msg = QueryHop(servers, target, qtype, ecsOverride, deadlineSw, ref preferTcp);
                    if (msg == null) return null;

                    if (!preferTcp && IsForgedUdpRootOrTldAnswer(zone, target, msg.AnCount))
                    {
                        preferTcp = true;
                        MarkUdpDegraded();
                        msg = QueryHop(servers, target, qtype, hopEcs, deadlineSw, ref preferTcp);
                        if (msg == null) return null;
                    }

                    if (msg.Rcode == 3)
                    {
                        if (msg.IsAuthoritative || (msg.NsCount > 0 && msg.HasSoa))
                        {
                            authNx = true;
                            if (msg.MinSoaTtl > 0) outTtl = ClampTtl(msg.MinSoaTtl);
                        }
                        return null;
                    }

                    if (msg.AnCount > 0)
                    {
                        uint ttl;
                        string terminalCname;
                        IPAddress[] ips = ExtractAnswerChain(msg, target, qtype, out ttl, out terminalCname);
                        if (ips != null && ips.Length > 0)
                        {
                            outTtl = ClampTtl(ttl);
                            return ips;
                        }
                        if (!string.IsNullOrEmpty(terminalCname) && ++cnameHops <= 5)
                        {
                            cnameChased = true;
                            target = terminalCname;
                            servers = DeepestCachedZone(target, out zone);
                            sendRealEcs = qtype == 1 && Volatile.Read(ref _localIspSlash24) != null &&
                                          (IpUtil.IsAsciiHostSuffix(target, "googlevideo.com") ||
                                           IpUtil.IsAsciiHostSuffix(target, "youtube.com") ||
                                           IpUtil.IsAsciiHostSuffix(target, "l.google.com"));
                            continue;
                        }
                    }

                    if (msg.Rcode == 0 && (msg.IsAuthoritative || msg.HasSoa) && msg.NsNames.Count == 0)
                    {
                        isNoData = true;
                        if (msg.MinSoaTtl > 0) outTtl = ClampTtl(msg.MinSoaTtl);
                        return null;
                    }

                    if (msg.IsAuthoritative || msg.NsNames.Count == 0 || !IsDeeperZone(msg.DelegatedZone, zone, target))
                        return null;

                    string nextZone = msg.DelegatedZone;
                    if (!visitedZones.Add(nextZone + "|" + target)) return null;

                    IPAddress[] nextServers = CollectReferralServers(msg, nextZone, deadlineSw, depth, active, ref preferTcp);
                    if (nextServers == null || nextServers.Length == 0) return null;

                    zone = nextZone;
                    servers = nextServers;
                }
                return null;
            }
            finally
            {
                active.Remove(startHost + ":" + qtype);
            }
        }

        private IPAddress[] CollectReferralServers(ParsedDns msg, string zone, long deadlineSw, int depth, HashSet<string> active, ref bool preferTcp)
        {
            var found = new List<IPAddress>(8);
            var seen = new HashSet<IPAddress>();
            var resolvedNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            long now = DateTime.UtcNow.Ticks;

            List<string> orderedNs = OrderNsNamesForDiversity(msg.NsNames);
            for (int i = 0; i < orderedNs.Count; i++)
            {
                string ns = orderedNs[i];
                List<IPAddress> glue;
                if (msg.GlueV4.TryGetValue(ns, out glue) && glue != null)
                {
                    List<IPAddress> cleanGlue = null;
                    for (int k = 0; k < glue.Count; k++)
                    {
                        if (!IsSinkholeIp(glue[k]))
                        {
                            if (cleanGlue == null) cleanGlue = new List<IPAddress>(glue.Count);
                            cleanGlue.Add(glue[k]);
                            if (seen.Add(glue[k])) found.Add(glue[k]);
                        }
                    }
                    if (cleanGlue != null && cleanGlue.Count > 0)
                    {
                        resolvedNs.Add(ns);
                        StoreNs(_nsIps, ns, cleanGlue.ToArray(), now);
                    }
                    continue;
                }
                NsEntry cached;
                if (_nsIps.TryGetValue(ns, out cached) && cached != null && cached.ExpiresUtcTicks > now)
                {
                    Interlocked.Exchange(ref cached.LastUsedUtcTicks, now);
                    resolvedNs.Add(ns);
                    for (int k = 0; k < cached.Addresses.Length; k++)
                    {
                        if (seen.Add(cached.Addresses[k])) found.Add(cached.Addresses[k]);
                    }
                }
            }

            if (found.Count > 0)
            {
                IPAddress[] fastArr = OrderIpsBySlash16Diversity(found, 6);
                if (!string.IsNullOrEmpty(zone) && zone != ".") StoreNs(_zoneNs, zone, fastArr, DateTime.UtcNow.Ticks);
                return fastArr;
            }

            bool needSubResolve = depth < 3;
            if (needSubResolve && RemainingMs(deadlineSw) > 150)
            {
                var subNames = new List<string>(3);
                for (int i = 0; i < orderedNs.Count && subNames.Count < 3; i++)
                {
                    string ns = orderedNs[i];
                    if (resolvedNs.Contains(ns) || IpUtil.IsAsciiHostSuffix(ns, zone)) continue;
                    subNames.Add(ns);
                }
                if (subNames.Count > 0)
                {
                    using (var subCts = new CancellationTokenSource())
                    {
                        CancellationToken subTok = subCts.Token;
                        bool localPreferTcp = preferTcp;
                        object mergeLock = new object();
                        var subTasks = new Task[subNames.Count];
                        for (int i = 0; i < subNames.Count; i++)
                        {
                            string ns = subNames[i];
                            var branchActive = new HashSet<string>(active, StringComparer.OrdinalIgnoreCase);
                            subTasks[i] = Task.Run(() =>
                            {
                                try
                                {
                                    if (subTok.IsCancellationRequested) return;
                                    uint igTtl;
                                    bool igNx, igNoData;
                                    bool pTcp = localPreferTcp;
                                    IPAddress[] sub = WalkIterative(ns, 1, deadlineSw, depth + 1, branchActive, out igTtl, out igNx, out igNoData, ref pTcp, null, subTok);
                                    if (sub != null && sub.Length > 0)
                                    {
                                        StoreNs(_nsIps, ns, sub, DateTime.UtcNow.Ticks);
                                        lock (mergeLock)
                                        {
                                            resolvedNs.Add(ns);
                                            for (int k = 0; k < sub.Length; k++)
                                            {
                                                if (!IsSinkholeIp(sub[k]) && seen.Add(sub[k])) found.Add(sub[k]);
                                            }
                                        }
                                    }
                                }
                                catch { }
                            });
                        }
                        int waitMs = Math.Max(100, RemainingMs(deadlineSw));
                        long endSw = Stopwatch.GetTimestamp() + (long)(waitMs * (Stopwatch.Frequency / 1000.0));
                        var pending = new List<Task>(subTasks);
                        long firstFoundSw = 0;
                        while (pending.Count > 0)
                        {
                            long remTicks = endSw - Stopwatch.GetTimestamp();
                            int sliceMs = (int)(remTicks * 1000L / Stopwatch.Frequency);
                            if (firstFoundSw > 0)
                            {
                                int graceLeft = 150 - (int)((Stopwatch.GetTimestamp() - firstFoundSw) * 1000L / Stopwatch.Frequency);
                                if (graceLeft <= 0) break;
                                if (graceLeft < sliceMs) sliceMs = graceLeft;
                            }
                            if (sliceMs <= 0) break;
                            int doneIdx;
                            try { doneIdx = Task.WaitAny(pending.ToArray(), sliceMs); }
                            catch { break; }
                            if (doneIdx < 0) break;
                            pending.RemoveAt(doneIdx);
                            lock (mergeLock)
                            {
                                if (found.Count >= 2 && !AllSameSlash16(found)) break;
                                if (found.Count >= 1 && firstFoundSw == 0)
                                    firstFoundSw = Stopwatch.GetTimestamp();
                            }
                        }
                        try { subCts.Cancel(); } catch { }
                    }
                }
            }

            if (found.Count == 0) return null;
            IPAddress[] arr = OrderIpsBySlash16Diversity(found, 6);
            if (!string.IsNullOrEmpty(zone) && zone != ".") StoreNs(_zoneNs, zone, arr, DateTime.UtcNow.Ticks);
            return arr;
        }

        private IPAddress[] DeepestCachedZone(string domain, out string zone)
        {
            long now = DateTime.UtcNow.Ticks;
            string[] labels = domain.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                string cand = string.Join(".", labels, i, labels.Length - i);
                NsEntry e;
                if (_zoneNs.TryGetValue(cand, out e) && e != null && e.ExpiresUtcTicks > now && e.Addresses.Length > 0)
                {
                    Interlocked.Exchange(ref e.LastUsedUtcTicks, now);
                    zone = cand;
                    return e.Addresses;
                }
            }
            zone = ".";
            return RootServers;
        }

        private void MarkUdpDegraded()
        {
            Volatile.Write(ref _udpConsecFails, 0);
            Interlocked.Exchange(ref _udp53DegradedUntilSw, Stopwatch.GetTimestamp() + UdpDegradedSec * Stopwatch.Frequency);
        }

        private void RecordNsOutcome(IPAddress srv, bool ok, long rttMs)
        {
            if (srv == null) return;
            NsHealth h;
            if (!_nsHealth.TryGetValue(srv, out h))
                h = _nsHealth.GetOrAdd(srv, _ => new NsHealth());
            lock (h)
            {
                long nowSw = Stopwatch.GetTimestamp();
                h.LastUpdatedSw = nowSw;
                if (ok)
                {
                    double clamped = Math.Max(1.0, Math.Min(2000.0, rttMs));
                    h.EwmaMs = h.EwmaMs * 0.7 + clamped * 0.3;
                    h.ConsecFails = 0;
                    h.CooldownUntilSw = 0;
                }
                else
                {
                    h.ConsecFails++;
                    if (h.ConsecFails >= 2)
                        h.CooldownUntilSw = nowSw + NsCooldownSec * Stopwatch.Frequency;
                }
            }
        }

        private struct RankedServer
        {
            public IPAddress Ip;
            public bool IsCool;
            public double Ewma;
        }

        private IPAddress[] OrderServersForHop(IPAddress[] servers)
        {
            if (servers == null || servers.Length <= 1) return servers;
            long nowSw = Stopwatch.GetTimestamp();
            long decayThresholdSw = 300L * Stopwatch.Frequency;
            var snap = new RankedServer[servers.Length];
            for (int i = 0; i < servers.Length; i++)
            {
                IPAddress ip = servers[i];
                bool isCool = false;
                double ewma = 80.0;
                NsHealth h;
                if (_nsHealth.TryGetValue(ip, out h) && h != null)
                {
                    lock (h)
                    {
                        isCool = h.CooldownUntilSw > nowSw;
                        ewma = h.EwmaMs;
                        if (h.LastUpdatedSw > 0 && (nowSw - h.LastUpdatedSw) > decayThresholdSw)
                            ewma = (ewma + 80.0) * 0.5;
                    }
                }
                snap[i] = new RankedServer { Ip = ip, IsCool = isCool, Ewma = ewma };
            }
            Array.Sort(snap, (a, b) =>
            {
                if (a.IsCool != b.IsCool) return a.IsCool ? 1 : -1;
                return a.Ewma.CompareTo(b.Ewma);
            });
            var ranked = new List<IPAddress>(snap.Length);
            for (int i = 0; i < snap.Length; i++) ranked.Add(snap[i].Ip);
            return OrderIpsBySlash16Diversity(ranked, Math.Min(6, ranked.Count));
        }

        private ParsedDns QueryHop(IPAddress[] servers, string qname, ushort qtype, byte[] ecsPrefix, long deadlineSw, ref bool preferTcp)
        {
            if (servers == null || servers.Length == 0) return null;
            IPAddress[] ordered = OrderServersForHop(servers);
            if (!preferTcp && Volatile.Read(ref _udp53DegradedUntilSw) > Stopwatch.GetTimestamp())
                preferTcp = true;

            if (!preferTcp)
            {
                int rem = RemainingMs(deadlineSw);
                if (rem > 60)
                {
                    bool truncated;
                    var udpSw = Stopwatch.StartNew();
                    ParsedDns msg = QueryUdp(ordered[0], qname, qtype, ecsPrefix, Math.Min(UdpHopBudgetMs, rem), out truncated);
                    udpSw.Stop();
                    if (msg != null)
                    {
                        Volatile.Write(ref _udpConsecFails, 0);
                        RecordNsOutcome(ordered[0], true, udpSw.ElapsedMilliseconds);
                        return msg;
                    }
                    if (!truncated)
                    {
                        RecordNsOutcome(ordered[0], false, udpSw.ElapsedMilliseconds);
                        preferTcp = true;
                        if (Interlocked.Increment(ref _udpConsecFails) >= 2)
                            MarkUdpDegraded();
                    }
                }
            }

            int tcpRem = RemainingMs(deadlineSw);
            if (tcpRem <= 100) return null;
            int budget = Math.Min(TcpHopBudgetMs, tcpRem);
            int count = Math.Min(3, ordered.Length);
            if (count == 1)
            {
                var tcpSw = Stopwatch.StartNew();
                ParsedDns single = QueryTcp(ordered[0], qname, qtype, ecsPrefix, budget, CancellationToken.None);
                tcpSw.Stop();
                RecordNsOutcome(ordered[0], single != null, tcpSw.ElapsedMilliseconds);
                return single;
            }

            var raceCts = new CancellationTokenSource();
            var done = new ManualResetEventSlim(false);
            ParsedDns winner = null;
            int remaining = count;
            var tasks = new Task[count];
            CancellationToken raceTok = raceCts.Token;

            for (int i = 0; i < count; i++)
            {
                IPAddress srv = ordered[i];
                tasks[i] = Task.Run(() =>
                {
                    try
                    {
                        var sw = Stopwatch.StartNew();
                        ParsedDns res = QueryTcp(srv, qname, qtype, ecsPrefix, budget, raceTok);
                        sw.Stop();
                        if (res != null)
                        {
                            RecordNsOutcome(srv, true, sw.ElapsedMilliseconds);
                            if (Interlocked.CompareExchange(ref winner, res, null) == null)
                            {
                                try { raceCts.Cancel(); } catch { }
                                try { done.Set(); } catch { }
                            }
                        }
                        else if (!raceTok.IsCancellationRequested)
                        {
                            RecordNsOutcome(srv, false, sw.ElapsedMilliseconds);
                        }
                    }
                    catch { }
                    finally
                    {
                        if (Interlocked.Decrement(ref remaining) == 0)
                        {
                            try { done.Set(); } catch { }
                        }
                    }
                });
            }

            try
            {
                done.Wait(budget + 60);
                try { raceCts.Cancel(); } catch { }
                return Volatile.Read(ref winner);
            }
            finally
            {
                var _ = Task.WhenAll(tasks).ContinueWith(__ =>
                {
                    try { raceCts.Dispose(); } catch { }
                    try { done.Dispose(); } catch { }
                }, TaskScheduler.Default);
            }
        }

        private ParsedDns QueryUdp(IPAddress server, string qname, ushort qtype, byte[] ecsPrefix, int timeoutMs, out bool truncated)
        {
            ParsedDns res = QueryUdpOnce(server, qname, qtype, ecsPrefix, timeoutMs, out truncated, out bool retryNoEcs);
            if (res == null && retryNoEcs && ecsPrefix != null && !truncated)
                res = QueryUdpOnce(server, qname, qtype, null, timeoutMs, out truncated, out _);
            return res;
        }

        private ParsedDns QueryUdpOnce(IPAddress server, string qname, ushort qtype, byte[] ecsPrefix, int timeoutMs, out bool truncated, out bool retryNoEcs)
        {
            truncated = false;
            retryNoEcs = false;
            ushort txId = NextTxId();
            string normQ = NormalizeHost(qname);
            byte[] wire = BuildQueryWire(normQ, qtype, txId, ecsPrefix);
            Socket s = null;
            ushort localPort = 0;
            try
            {
                s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                s.Bind(new IPEndPoint(IPAddress.Any, 0));
                s.Ttl = OwnSocketTtl;
                s.ReceiveTimeout = timeoutMs;
                s.SendTimeout = timeoutMs;
                localPort = (ushort)((IPEndPoint)s.LocalEndPoint).Port;
                _ownUdpPorts[localPort] = 0;
                s.SendTo(wire, new IPEndPoint(server, 53));

                byte[] buf = new byte[2048];
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                int got = s.ReceiveFrom(buf, 0, buf.Length, SocketFlags.None, ref from);
                var fromIp = from as IPEndPoint;
                if (got < 12 || fromIp == null || !fromIp.Address.Equals(server)) return null;

                ParsedDns msg;
                if (!TryParseMessage(buf, 0, got, out msg) || !msg.IsResponse || msg.TxId != txId || msg.Qtype != qtype)
                    return null;
                if (!string.Equals(NormalizeHost(msg.Qname), normQ, StringComparison.OrdinalIgnoreCase))
                    return null;
                if (msg.IsTruncated) { truncated = true; return null; }
                if (msg.Rcode == 1 || msg.Rcode == 4 || msg.Rcode == 5)
                {
                    if (ecsPrefix != null) retryNoEcs = true;
                    return null;
                }
                if (msg.Rcode == 2) return null;
                if (msg.Rcode == 3 && msg.AnCount == 0 && msg.NsCount == 0) return null;
                return msg;
            }
            catch { return null; }
            finally
            {
                if (localPort != 0)
                {
                    long nowTicks = DateTime.UtcNow.Ticks;
                    _ownUdpPorts[localPort] = nowTicks + TimeSpan.FromSeconds(2).Ticks;
                    if (_ownUdpPorts.Count > 128 && Interlocked.CompareExchange(ref _pruningPorts, 1, 0) == 0)
                    {
                        try
                        {
                            foreach (var kv in _ownUdpPorts)
                            {
                                if (kv.Value != 0 && kv.Value < nowTicks)
                                {
                                    long ig;
                                    _ownUdpPorts.TryRemove(kv.Key, out ig);
                                }
                            }
                        }
                        finally { Interlocked.Exchange(ref _pruningPorts, 0); }
                    }
                }
                if (s != null) { try { s.Close(); } catch { } }
            }
        }

        private ParsedDns QueryTcp(IPAddress server, string qname, ushort qtype, byte[] ecsPrefix, int timeoutMs, CancellationToken ct = default(CancellationToken))
        {
            ParsedDns res = QueryTcpOnce(server, qname, qtype, ecsPrefix, timeoutMs, ct, out bool retryNoEcs);
            if (res == null && retryNoEcs && ecsPrefix != null && !ct.IsCancellationRequested)
                res = QueryTcpOnce(server, qname, qtype, null, timeoutMs, ct, out _);
            return res;
        }

        private ParsedDns QueryTcpOnce(IPAddress server, string qname, ushort qtype, byte[] ecsPrefix, int timeoutMs, CancellationToken ct, out bool retryNoEcs)
        {
            retryNoEcs = false;
            if (ct.IsCancellationRequested) return null;
            ushort txId = NextTxId();
            string normQ = NormalizeHost(qname);
            byte[] q = BuildQueryWire(normQ, qtype, txId, ecsPrefix);
            byte[] framed = new byte[q.Length + 2];
            IpUtil.WriteUInt16Be(framed, 0, (ushort)q.Length);
            Buffer.BlockCopy(q, 0, framed, 2, q.Length);

            using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            using (ct.Register(() => { try { s.Close(); } catch { } }))
            {
                try
                {
                    if (ct.IsCancellationRequested) return null;
                    s.NoDelay = true;
                    s.Ttl = OwnSocketTtl;
                    var ar = s.BeginConnect(server, 53, null, null);
                    try
                    {
                        if (!ar.AsyncWaitHandle.WaitOne(Math.Min(350, timeoutMs), false) || ct.IsCancellationRequested) return null;
                        s.EndConnect(ar);
                    }
                    finally
                    {
                        try { ar.AsyncWaitHandle.Close(); } catch { }
                    }
                    if (ct.IsCancellationRequested) return null;
                    s.SendTimeout = timeoutMs;
                    s.ReceiveTimeout = timeoutMs;
                    s.Send(framed, 0, framed.Length, SocketFlags.None);

                    byte[] hdr = new byte[2];
                    if (!ReadExact(s, hdr, 2)) return null;
                    int len = IpUtil.ToUInt16Be(hdr, 0);
                    if (len < 12 || len > 16384) return null;
                    byte[] resp = new byte[len];
                    if (!ReadExact(s, resp, len)) return null;

                    ParsedDns msg;
                    if (!TryParseMessage(resp, 0, len, out msg) || !msg.IsResponse || msg.TxId != txId || msg.Qtype != qtype)
                        return null;
                    if (!string.Equals(NormalizeHost(msg.Qname), normQ, StringComparison.OrdinalIgnoreCase))
                        return null;
                    if (msg.Rcode == 1 || msg.Rcode == 4 || msg.Rcode == 5)
                    {
                        if (ecsPrefix != null) retryNoEcs = true;
                        return null;
                    }
                    if (msg.Rcode == 2) return null;
                    if (msg.Rcode == 3 && msg.AnCount == 0 && msg.NsCount == 0 && !msg.IsAuthoritative) return null;
                    return msg;
                }
                catch { return null; }
            }
        }

        private static bool ReadExact(Socket s, byte[] buf, int count)
        {
            int pos = 0;
            while (pos < count)
            {
                int n = s.Receive(buf, pos, count - pos, SocketFlags.None);
                if (n <= 0) return false;
                pos += n;
            }
            return true;
        }

        internal static byte[] BuildQueryWire(string qname, ushort qtype, ushort txId, byte[] ecsPrefix3)
        {
            using (var ms = new MemoryStream(96))
            {
                ms.WriteByte((byte)(txId >> 8));
                ms.WriteByte((byte)txId);
                ms.WriteByte(0); ms.WriteByte(0); // RD=0
                ms.WriteByte(0); ms.WriteByte(1); // QD=1
                ms.WriteByte(0); ms.WriteByte(0); // AN=0
                ms.WriteByte(0); ms.WriteByte(0); // NS=0
                bool hasEcs = ecsPrefix3 != null && ecsPrefix3.Length == 3;
                ms.WriteByte(0); ms.WriteByte(1); // Always emit EDNS0 OPT (1232B) to avoid 512B UDP TC=1 truncations.

                string[] labels = qname.Trim('.').Split('.');
                for (int i = 0; i < labels.Length; i++)
                {
                    byte[] lb = Encoding.ASCII.GetBytes(labels[i]);
                    ms.WriteByte((byte)lb.Length);
                    ms.Write(lb, 0, lb.Length);
                }
                ms.WriteByte(0);
                ms.WriteByte((byte)(qtype >> 8)); ms.WriteByte((byte)qtype);
                ms.WriteByte(0); ms.WriteByte(1);

                ms.WriteByte(0);
                ms.WriteByte(0); ms.WriteByte(41); // OPT
                ms.WriteByte(4); ms.WriteByte(0xD0); // 1232
                ms.WriteByte(0); ms.WriteByte(0);
                ms.WriteByte(0); ms.WriteByte(0);
                if (hasEcs)
                {
                    ms.WriteByte(0); ms.WriteByte(11);
                    ms.WriteByte(0); ms.WriteByte(8); // ECS
                    ms.WriteByte(0); ms.WriteByte(7);
                    ms.WriteByte(0); ms.WriteByte(1); // IPv4
                    ms.WriteByte(24);
                    ms.WriteByte(0);
                    ms.Write(ecsPrefix3, 0, 3);
                }
                else
                {
                    ms.WriteByte(0); ms.WriteByte(0);
                }
                return ms.ToArray();
            }
        }

        private static byte[] BuildEmptyNoErrorWire(byte[] query, int qLen, ushort txId)
        {
            int pos = 12;
            while (pos < qLen)
            {
                int l = query[pos++];
                if (l == 0) break;
                if (l > 63 || pos + l > qLen) return null;
                pos += l;
            }
            if (pos + 4 > qLen) return null;
            int questionEnd = pos + 4;
            byte[] reply = new byte[questionEnd];
            Buffer.BlockCopy(query, 0, reply, 0, questionEnd);
            reply[0] = (byte)(txId >> 8);
            reply[1] = (byte)txId;
            reply[2] = 0x81; reply[3] = 0x80; // QR=1 RD=1 RA=1 NOERROR
            reply[4] = 0; reply[5] = 1;       // QD=1
            reply[6] = 0; reply[7] = 0;       // AN=0
            reply[8] = 0; reply[9] = 0;       // NS=0
            reply[10] = 0; reply[11] = 0;     // AR=0
            return reply;
        }

        private static byte[] BuildIpReplyWire(byte[] query, int qLen, ushort txId, ushort qtype, IPAddress[] ips, uint ttl)
        {
            int pos = 12;
            while (pos < qLen)
            {
                int l = query[pos++];
                if (l == 0) break;
                if (l > 63 || pos + l > qLen) return null;
                pos += l;
            }
            if (pos + 4 > qLen) return null;
            int questionEnd = pos + 4;
            AddressFamily fam = qtype == 28 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            int rdLen = qtype == 28 ? 16 : 4;
            var picked = new List<byte[]>(8);
            for (int i = 0; i < ips.Length && picked.Count < 8; i++)
            {
                if (ips[i] != null && ips[i].AddressFamily == fam)
                {
                    byte[] raw = ips[i].GetAddressBytes();
                    if (raw.Length == rdLen) picked.Add(raw);
                }
            }
            if (picked.Count == 0) return null;
            uint safeTtl = Math.Max(1u, Math.Min((uint)MaxSuccessTtlSec, ttl));

            using (var ms = new MemoryStream(questionEnd + picked.Count * (12 + rdLen)))
            {
                ms.Write(query, 0, questionEnd);
                byte[] buf = ms.GetBuffer();
                buf[0] = (byte)(txId >> 8);
                buf[1] = (byte)txId;
                buf[2] = 0x81; buf[3] = 0x80; // QR=1 RD=1 RA=1 NOERROR
                buf[4] = 0; buf[5] = 1;
                buf[6] = 0; buf[7] = (byte)picked.Count;
                buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;
                ms.Position = questionEnd;
                for (int i = 0; i < picked.Count; i++)
                {
                    ms.WriteByte(0xC0); ms.WriteByte(0x0C);
                    ms.WriteByte((byte)(qtype >> 8)); ms.WriteByte((byte)qtype);
                    ms.WriteByte(0); ms.WriteByte(1);
                    ms.WriteByte((byte)(safeTtl >> 24)); ms.WriteByte((byte)(safeTtl >> 16));
                    ms.WriteByte((byte)(safeTtl >> 8)); ms.WriteByte((byte)safeTtl);
                    ms.WriteByte((byte)(rdLen >> 8)); ms.WriteByte((byte)rdLen);
                    ms.Write(picked[i], 0, rdLen);
                }
                return ms.ToArray();
            }
        }

        private static bool TryParseMessage(byte[] buf, int off, int len, out ParsedDns msg)
        {
            msg = null;
            if (buf == null || len < 12 || off < 0 || off + len > buf.Length) return false;
            int end = off + len;
            ushort flags = IpUtil.ToUInt16Be(buf, off + 2);
            var m = new ParsedDns
            {
                TxId = IpUtil.ToUInt16Be(buf, off),
                IsResponse = (flags & 0x8000) != 0,
                IsAuthoritative = (flags & 0x0400) != 0,
                IsTruncated = (flags & 0x0200) != 0,
                Rcode = flags & 0x0F,
                QdCount = IpUtil.ToUInt16Be(buf, off + 4),
                AnCount = IpUtil.ToUInt16Be(buf, off + 6),
                NsCount = IpUtil.ToUInt16Be(buf, off + 8),
                ArCount = IpUtil.ToUInt16Be(buf, off + 10)
            };

            int pos = off + 12;
            for (int q = 0; q < m.QdCount; q++)
            {
                string qn;
                if (!TryReadName(buf, off, end, ref pos, out qn) || pos + 4 > end) return false;
                ushort qt = IpUtil.ToUInt16Be(buf, pos);
                pos += 4;
                if (q == 0) { m.Qname = qn; m.Qtype = qt; }
            }

            for (int a = 0; a < m.AnCount; a++)
            {
                string rn;
                if (!TryReadName(buf, off, end, ref pos, out rn) || pos + 10 > end) return false;
                ushort rt = IpUtil.ToUInt16Be(buf, pos);
                ushort rc = IpUtil.ToUInt16Be(buf, pos + 2);
                uint ttl = IpUtil.ToUInt32Be(buf, pos + 4);
                ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > end) return false;
                int rd = pos;
                pos += rdlen;
                if (rc != 1) continue;
                if (rt == 1 && rdlen == 4)
                    AddIp(m.A, m.ATtl, rn, new IPAddress(new byte[] { buf[rd], buf[rd + 1], buf[rd + 2], buf[rd + 3] }), ttl);
                else if (rt == 28 && rdlen == 16)
                {
                    byte[] v6 = new byte[16];
                    Buffer.BlockCopy(buf, rd, v6, 0, 16);
                    AddIp(m.Aaaa, m.AaaaTtl, rn, new IPAddress(v6), ttl);
                }
                else if (rt == 5)
                {
                    int tmp = rd;
                    string cname;
                    if (TryReadName(buf, off, end, ref tmp, out cname) && cname.Length > 0) m.Cnames[rn] = cname;
                }
            }

            for (int n = 0; n < m.NsCount; n++)
            {
                string rn;
                if (!TryReadName(buf, off, end, ref pos, out rn) || pos + 10 > end) return false;
                ushort rt = IpUtil.ToUInt16Be(buf, pos);
                uint ttl = IpUtil.ToUInt32Be(buf, pos + 4);
                ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > end) return false;
                int rd = pos;
                pos += rdlen;
                if (rt == 2)
                {
                    int tmp = rd;
                    string ns;
                    if (TryReadName(buf, off, end, ref tmp, out ns) && ns.Length > 0)
                    {
                        if (m.DelegatedZone.Length == 0) m.DelegatedZone = rn;
                        if (!m.NsNames.Contains(ns)) m.NsNames.Add(ns);
                    }
                }
                else if (rt == 6)
                {
                    m.HasSoa = true;
                    m.MinSoaTtl = m.MinSoaTtl == 0 ? ttl : Math.Min(m.MinSoaTtl, ttl);
                }
            }

            for (int r = 0; r < m.ArCount && pos < end; r++)
            {
                string rn;
                if (!TryReadName(buf, off, end, ref pos, out rn) || pos + 10 > end) break;
                ushort rt = IpUtil.ToUInt16Be(buf, pos);
                ushort rdlen = IpUtil.ToUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > end) break;
                if (rt == 1 && rdlen == 4)
                {
                    List<IPAddress> list;
                    if (!m.GlueV4.TryGetValue(rn, out list)) { list = new List<IPAddress>(2); m.GlueV4[rn] = list; }
                    list.Add(new IPAddress(new byte[] { buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3] }));
                }
                pos += rdlen;
            }

            msg = m;
            return true;
        }

        private static bool SkipName(byte[] buf, int off, int end, ref int offset)
        {
            int pos = offset;
            while (pos < end)
            {
                byte b = buf[pos];
                if (b == 0)
                {
                    offset = pos + 1;
                    return true;
                }
                int top = b & 0xC0;
                if (top == 0xC0)
                {
                    if (pos + 1 >= end) return false;
                    offset = pos + 2;
                    return true;
                }
                if (top != 0 || pos + 1 + b > end) return false;
                pos += 1 + b;
            }
            return false;
        }

        private static bool TryReadName(byte[] buf, int off, int end, ref int offset, out string name)
        {
            name = "";
            int pos = offset;
            int resume = -1;
            int minPtr = end;
            int jumps = 0;
            var sb = new StringBuilder(64);
            while (pos < end)
            {
                byte b = buf[pos];
                if (b == 0)
                {
                    offset = resume >= 0 ? resume : pos + 1;
                    name = sb.ToString();
                    return true;
                }
                int top = b & 0xC0;
                if (top == 0xC0)
                {
                    if (pos + 1 >= end) return false;
                    int relPtr = ((b & 0x3F) << 8) | buf[pos + 1];
                    int target = off + relPtr;
                    if (relPtr < 12 || target >= pos || target >= minPtr || ++jumps > 24) return false;
                    if (resume < 0) resume = pos + 2;
                    minPtr = target;
                    pos = target;
                    continue;
                }
                if (top != 0 || pos + 1 + b > end || sb.Length + b + 1 > 253) return false;
                if (sb.Length > 0) sb.Append('.');
                pos++;
                for (int i = 0; i < b; i++) sb.Append(char.ToLowerInvariant((char)buf[pos++]));
            }
            return false;
        }

        private static IPAddress[] ExtractAnswerChain(ParsedDns msg, string qname, ushort qtype, out uint minTtl, out string terminalCname)
        {
            minTtl = MinSuccessTtlSec;
            terminalCname = null;
            var map = qtype == 28 ? msg.Aaaa : msg.A;
            var ttlMap = qtype == 28 ? msg.AaaaTtl : msg.ATtl;
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string cur = qname;
            for (int hop = 0; hop <= 6 && visited.Add(cur); hop++)
            {
                List<IPAddress> list;
                if (map.TryGetValue(cur, out list) && list != null && list.Count > 0)
                {
                    var valid = new List<IPAddress>(list.Count);
                    for (int i = 0; i < list.Count; i++)
                    {
                        if (qtype == 28 || !IsSinkholeIp(list[i])) valid.Add(list[i]);
                    }
                    if (valid.Count > 0)
                    {
                        uint t;
                        if (ttlMap.TryGetValue(cur, out t)) minTtl = t;
                        return valid.ToArray();
                    }
                }
                string next;
                if (msg.Cnames.TryGetValue(cur, out next) && next.Length > 0)
                {
                    cur = next;
                    terminalCname = next;
                    continue;
                }
                break;
            }
            return null;
        }

        private bool IsCachedRealNx(string host, ushort qtype)
        {
            string key = host + ":" + qtype;
            long exp;
            if (!_realNxCache.TryGetValue(key, out exp)) return false;
            if (exp > DateTime.UtcNow.Ticks) return true;
            long ig;
            _realNxCache.TryRemove(key, out ig);
            return false;
        }

        private void StoreRealNx(string host, ushort qtype)
        {
            if (_realNxCache.Count >= MaxRealNxEntries) EvictOldestQuarterNx();
            _realNxCache[host + ":" + qtype] = DateTime.UtcNow.Ticks + TimeSpan.FromSeconds(RealNxTtlSec).Ticks;
        }

        private void EvictOldestQuarterNx()
        {
            if (Interlocked.CompareExchange(ref _evictingNx, 1, 0) != 0) return;
            try
            {
                long now = DateTime.UtcNow.Ticks;
                var snap = new List<KeyValuePair<string, long>>(_realNxCache.Count);
                foreach (var kv in _realNxCache)
                {
                    if (kv.Value <= now) { long ig; _realNxCache.TryRemove(kv.Key, out ig); }
                    else snap.Add(kv);
                }
                if (_realNxCache.Count >= MaxRealNxEntries && snap.Count > 0)
                {
                    snap.Sort((a, b) => a.Value.CompareTo(b.Value));
                    int drop = Math.Max(1, snap.Count / 4);
                    for (int i = 0; i < drop; i++) { long ig; _realNxCache.TryRemove(snap[i].Key, out ig); }
                }
            }
            finally { Interlocked.Exchange(ref _evictingNx, 0); }
        }

        internal void SeedCacheForTest(string host, ushort qtype, IPAddress[] ips, bool isRescued)
        {
            string clean = NormalizeHost(host);
            if (clean.Length == 0 || ips == null || ips.Length == 0) return;
            StoreCache(clean + ":" + qtype, ips, 120, false, false, isRescued);
        }

        internal void SeedStaleCacheForTest(string host, ushort qtype, IPAddress[] ips, bool isRescued)
        {
            string clean = NormalizeHost(host);
            if (clean.Length == 0 || ips == null || ips.Length == 0) return;
            long now = DateTime.UtcNow.Ticks;
            _cache[clean + ":" + qtype] = new CacheEntry
            {
                Addresses = ips,
                TtlSeconds = 120,
                ExpiresUtcTicks = now - TimeSpan.FromSeconds(5).Ticks,
                HardExpiresUtcTicks = now + TimeSpan.FromMinutes(SwrHardTtlMin).Ticks,
                LastUsedUtcTicks = now,
                IsFailed = false,
                IsAuthNx = false,
                IsNoData = false,
                IsRescued = isRescued
            };
        }

        /// <summary>
        /// Parses an RFC 5389 STUN Binding Success Response and extracts the public IPv4 address
        /// from XOR-MAPPED-ADDRESS (0x0020, preferred) or MAPPED-ADDRESS (0x0001).
        /// </summary>
        internal static bool TryParseStunXorMappedIpv4(byte[] resp, int len, byte[] txId12, out uint ipv4Be)
        {
            ipv4Be = 0;
            if (resp == null || len < 20 || len > resp.Length || txId12 == null || txId12.Length != 12)
                return false;
            if (resp[0] != 0x01 || resp[1] != 0x01) return false; // Binding Success Response
            int msgLen = IpUtil.ToUInt16Be(resp, 2);
            if ((msgLen & 3) != 0 || 20 + msgLen > len) return false;
            if (IpUtil.ToUInt32Be(resp, 4) != 0x2112A442u) return false; // Magic cookie
            for (int i = 0; i < 12; i++)
                if (resp[8 + i] != txId12[i]) return false;

            int end = 20 + msgLen;
            int pos = 20;
            uint mappedFallback = 0;
            while (pos + 4 <= end)
            {
                ushort attrType = IpUtil.ToUInt16Be(resp, pos);
                int attrLen = IpUtil.ToUInt16Be(resp, pos + 2);
                pos += 4;
                if (pos + attrLen > end) break;
                if (attrLen >= 8 && resp[pos + 1] == 0x01) // IPv4 family
                {
                    if (attrType == 0x0020) // XOR-MAPPED-ADDRESS
                    {
                        ipv4Be = IpUtil.ToUInt32Be(resp, pos + 4) ^ 0x2112A442u;
                        return true;
                    }
                    if (attrType == 0x0001 && mappedFallback == 0) // MAPPED-ADDRESS
                        mappedFallback = IpUtil.ToUInt32Be(resp, pos + 4);
                }
                pos += (attrLen + 3) & ~3;
            }
            if (mappedFallback != 0)
            {
                ipv4Be = mappedFallback;
                return true;
            }
            return false;
        }

        /// <summary>
        /// Asynchronously discovers the real public ISP IPv4 /24 behind NAT using a standard 20-byte
        /// RFC 5389 STUN Binding Request (TTL=117 so WinDivert ignores it; zero DNS, zero HTTP).
        /// </summary>
        public void DetectPublicIspPrefixAsync()
        {
            Interlocked.Exchange(ref _lastStunSw, Stopwatch.GetTimestamp());
            Task.Run(() =>
            {
                try
                {
                    int defIdx;
                    bool isVpn;
                    NetTuner.GetActiveDefaultInterfaceName(out defIdx, out isVpn);
                    if (isVpn) return; // Never cache a VPN tunnel exit /24 as the local ISP ECS prefix.
                }
                catch { }
                var endpoints = new IPEndPoint[]
                {
                    new IPEndPoint(IPAddress.Parse("74.125.250.129"), 19302),
                    new IPEndPoint(IPAddress.Parse("216.93.246.18"), 3478)
                };
                int found = 0;
                var tasks = new Task[endpoints.Length];
                for (int i = 0; i < endpoints.Length; i++)
                {
                    IPEndPoint ep = endpoints[i];
                    tasks[i] = Task.Run(() =>
                    {
                        if (_disposed || Volatile.Read(ref found) != 0) return;
                        try
                        {
                            byte[] tx = new byte[12];
                            lock (_rngLock) { _rng.GetBytes(tx); }
                            byte[] req = new byte[20];
                            req[0] = 0x00; req[1] = 0x01; // Binding Request
                            req[2] = 0x00; req[3] = 0x00; // len = 0
                            IpUtil.WriteUInt32Be(req, 4, 0x2112A442u);
                            Buffer.BlockCopy(tx, 0, req, 8, 12);

                            using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                            {
                                s.Ttl = OwnSocketTtl;
                                s.SendTimeout = 1200;
                                s.ReceiveTimeout = 1200;
                                s.SendTo(req, ep);
                                byte[] buf = new byte[512];
                                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                                int got = s.ReceiveFrom(buf, 0, buf.Length, SocketFlags.None, ref from);
                                uint pubIp;
                                if (TryParseStunXorMappedIpv4(buf, got, tx, out pubIp) && !IpUtil.IsPrivateOrLoopback(pubIp))
                                {
                                    if (Interlocked.CompareExchange(ref found, 1, 0) == 0)
                                    {
                                        SetLocalIspPrefix(new byte[]
                                        {
                                            (byte)((pubIp >> 24) & 0xFF),
                                            (byte)((pubIp >> 16) & 0xFF),
                                            (byte)((pubIp >> 8) & 0xFF),
                                            0
                                        });
                                    }
                                }
                            }
                        }
                        catch { }
                    });
                }
                try { Task.WaitAll(tasks, 1500); } catch { }
            });
        }

        private void StoreCache(string key, IPAddress[] ips, uint ttlSec, bool isAuthNx, bool isNoData, bool isRescued = false)
        {
            long now = DateTime.UtcNow.Ticks;
            if (_cache.Count >= MaxCacheEntries)
                EvictOldestQuarter(_cache, ref _evicting, MaxCacheEntries,
                    e => e != null ? e.LastUsedUtcTicks : 0L,
                    e => e != null ? (e.HardExpiresUtcTicks > 0 ? e.HardExpiresUtcTicks : e.ExpiresUtcTicks) : 0L,
                    e => e != null && e.IsPinnedSeed);
            bool ok = ips != null && ips.Length > 0;
            bool keepRescued = ok && isRescued;
            if (ok && !keepRescued)
            {
                CacheEntry prev;
                if (_cache.TryGetValue(key, out prev) && prev != null && prev.IsRescued && prev.ExpiresUtcTicks > now)
                    keepRescued = true;
            }
            uint safeTtl = ok ? ClampTtl(ttlSec) : (isAuthNx ? (uint)RealNxTtlSec : (isNoData ? ClampTtl(ttlSec) : (uint)FailCooldownSec));
            int colon = key.IndexOf(':');
            string keyHost = colon > 0 ? key.Substring(0, colon) : key;
            bool isGgcHost = ok && IpUtil.IsGoogleVideoHost(keyHost);
            if (isGgcHost) safeTtl = Math.Min(safeTtl, 60u);
            long hardExp = ok
                ? (now + (isGgcHost ? TimeSpan.FromMinutes(3).Ticks : TimeSpan.FromMinutes(SwrHardTtlMin).Ticks))
                : 0L;
            _cache[key] = new CacheEntry
            {
                Addresses = ok ? ips : new IPAddress[0],
                TtlSeconds = safeTtl,
                ExpiresUtcTicks = now + TimeSpan.FromSeconds(safeTtl).Ticks,
                HardExpiresUtcTicks = hardExp,
                LastUsedUtcTicks = now,
                IsFailed = !ok,
                IsAuthNx = isAuthNx,
                IsNoData = isNoData,
                IsRescued = keepRescued
            };
        }

        private void StoreNs(ConcurrentDictionary<string, NsEntry> map, string zone, IPAddress[] ips, long now)
        {
            if (map.Count >= MaxNsCacheEntries)
            {
                if (ReferenceEquals(map, _zoneNs))
                    EvictOldestQuarter(map, ref _evictingZoneNs, MaxNsCacheEntries, e => e != null ? e.LastUsedUtcTicks : 0L, e => e != null ? e.ExpiresUtcTicks : 0L);
                else
                    EvictOldestQuarter(map, ref _evictingNsIps, MaxNsCacheEntries, e => e != null ? e.LastUsedUtcTicks : 0L, e => e != null ? e.ExpiresUtcTicks : 0L);
            }
            map[zone] = new NsEntry { Addresses = ips, ExpiresUtcTicks = now + TimeSpan.FromHours(4).Ticks, LastUsedUtcTicks = now };
        }

        private static void EvictOldestQuarter<TVal>(
            ConcurrentDictionary<string, TVal> map, ref int evictFlag, int maxCap,
            Func<TVal, long> ts, Func<TVal, long> expiresTs = null, Func<TVal, bool> isProtected = null)
        {
            if (Interlocked.CompareExchange(ref evictFlag, 1, 0) != 0) return;
            try
            {
                if (expiresTs != null)
                {
                    long now = DateTime.UtcNow.Ticks;
                    foreach (var kv in map)
                    {
                        if (isProtected != null && isProtected(kv.Value)) continue;
                        long exp = expiresTs(kv.Value);
                        if (exp > 0 && exp <= now) { TVal ig; map.TryRemove(kv.Key, out ig); }
                    }
                }
                int count = map.Count;
                if (count < (maxCap * 3) / 4) return;
                var snap = new List<KeyValuePair<string, long>>(count);
                foreach (var kv in map)
                {
                    if (isProtected != null && isProtected(kv.Value)) continue;
                    snap.Add(new KeyValuePair<string, long>(kv.Key, ts(kv.Value)));
                }
                if (snap.Count == 0) return;
                snap.Sort((a, b) => a.Value.CompareTo(b.Value));
                int drop = Math.Max(1, snap.Count / 4);
                for (int i = 0; i < drop; i++) { TVal ig; map.TryRemove(snap[i].Key, out ig); }
            }
            finally { Interlocked.Exchange(ref evictFlag, 0); }
        }

        private static bool IsDeeperZone(string delegated, string current, string target)
        {
            if (string.IsNullOrEmpty(delegated) || !IpUtil.IsAsciiHostSuffix(target, delegated)) return false;
            if (current == ".") return true;
            return delegated.Length > current.Length && IpUtil.IsAsciiHostSuffix(delegated, current);
        }

        private static uint ClampTtl(uint raw)
        {
            if (raw < MinSuccessTtlSec) return MinSuccessTtlSec;
            if (raw > MaxSuccessTtlSec) return MaxSuccessTtlSec;
            return raw;
        }

        private static void AddIp(Dictionary<string, List<IPAddress>> map, Dictionary<string, uint> ttls, string host, IPAddress ip, uint ttl)
        {
            List<IPAddress> list;
            if (!map.TryGetValue(host, out list)) { list = new List<IPAddress>(4); map[host] = list; }
            if (!list.Contains(ip)) list.Add(ip);
            uint prev;
            ttls[host] = ttls.TryGetValue(host, out prev) ? Math.Min(prev, ttl) : ttl;
        }

        private static string NormalizeHost(string h)
        {
            return string.IsNullOrWhiteSpace(h) ? "" : h.Trim().TrimEnd('.').ToLowerInvariant();
        }

        private static int RemainingMs(long deadlineSw)
        {
            long diff = deadlineSw - Stopwatch.GetTimestamp();
            return diff <= 0 ? 0 : (int)(diff * 1000L / Stopwatch.Frequency);
        }

        private ushort NextTxId()
        {
            lock (_rngLock)
            {
                _rng.GetBytes(_rngBuf);
                ushort v = (ushort)((_rngBuf[0] << 8) | _rngBuf[1]);
                return v == 0 ? (ushort)1 : v;
            }
        }
    }
}
