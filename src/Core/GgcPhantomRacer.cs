using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.V6
{
    /// <summary>
    /// Zero-MITM, opaque-TCP multi-wave Happy-Eyeballs ECMP + pure Colexit HyperFlow racer for external GGC nodes
    /// (74.125.x.x, 173.194.x.x, 209.85.128.0/17, 87.245.192.0/18) and dynamically promoted/redirected edges.
    /// Colexit v14.5 HyperFlow upgrades:
    /// - Wins ONLY on genuine TLS ServerHello (never TLS Fatal Alert 0x15).
    /// - Zero L5 split-record mutation: MSS-safe (&lt;=1400B) chunked ClientHello with 4-way TTL-marked Mirage disorder waves.
    /// - ListenBacklog=2048, MaxConcurrentDials=1024, per-IP cap=64.
    /// - Windows TCP auto-tuning preserved (no 2 MB manual socket buffers); SOH-pooled 64 KB splice buffers.
    /// - Fast 500ms/750ms local ISP GGC failover, fresh-socket-only 3800ms external 0B blackhole eviction, and client-abort TTL eviction.
    /// </summary>
    public sealed class GgcPhantomRacer : IDisposable
    {
        private const int MinFallbackPort = 10811;
        private const int MaxFallbackPort = 10835;
        private const int ListenBacklog = 2048;
        private const int MaxInitialFlightBytes = 16384;
        private const int InitialReadTimeoutMs = 3000;
        private const int InitialIdleReadTimeoutMs = 30000;
        private const int MaxConcurrentDials = 1024;
        private const int MaxConcurrentDialsPerIp = 64;
        private const int SpliceBufBytes = ByteBufferPool.Bucket64K;
        private const int StallWatchMinBytes = 14500;
        private const int StallWatchMaxBytes = 24576;
        private const int StallWatchTimeoutMs = 3200;
        private const int MinClientPostFlightBytes = 2400;
        private const int PostReplyAckMinBytes = 450;
        private const int PostFailoverEstablishedCutoffBytes = 16384;
        internal const int LocalPostStallTimeoutMs = 500;
        internal const int LocalReusedH2PostStallTimeoutMs = 750;
        internal const int ExternalPostStallTimeoutMs = 3800;
        internal const int PartialTlsRecordStallTimeoutMs = 3200;
        internal static int ClientSilentAbortEvictMsForTest = 2000;
        private const int MaxClientHelloChunkBytes = 1400;
        private const int HalfCloseGraceMs = 15000;
        private const int TtlPenaltySeconds = 180;
        internal const int LocalGgcRttCutoffMs = 25;
        private const int PoolMaxIdleMs = 4500;
        private const int NonGgcPoolMaxIdleMs = 4000;
        private const int PoolMaintIntervalMs = 2000;
        private const int PoolPerIpTarget = 3;
        private const int PoolPinnedTarget = 2;
        private const int MaxActiveWarmIps = 16;
        private const int ActiveTargetTtlSec = 90;
        private const int MaxPinnedWarmIps = 4;
        private const int MaxTotalPooledSockets = 48;
        private const int MaxBgPoolConcurrentDials = 8;
        private const int BgPoolDialTimeoutMs = 1500;

        private static readonly short[] Wave1Ttls = { 118, 120 };
        private static readonly short[] Wave2Ttls = { 118, 122 };
        private static readonly short[] Wave3Ttls = { 120, 119 };

        private sealed class PooledTcpSocket
        {
            public Socket Sock;
            public short Ttl;
            public long ConnectRttMs;
            public long ConnectedTicks;
        }

        private sealed class WarmTargetState
        {
            public uint IpBe;
            public ushort Port;
            public bool IsPinned;
            public bool IsGgc = true;
            public long LastUsedTicks;
            public readonly ConcurrentStack<PooledTcpSocket> Stack = new ConcurrentStack<PooledTcpSocket>();
            public int InFlight;
            public int FailStreak;
            public long RetryAfterSw;
        }

        private sealed class WinningRecipe
        {
            public short Ttl;
            public long LastRttMs;
            public long ExpiresTicks;
        }

        private sealed class NatTarget
        {
            public uint OrigDstIp;
            public ushort OrigDstPort;
            public uint DialDstIp;
            public bool IsGgcFlow;
            public long CreatedTicks;
        }

        private sealed class WinResult
        {
            public Socket Sock;
            public byte[] FirstBuf;
            public int FirstLen;
            public long TcpConnectRttMs;
            public short WinTtl;
        }

        internal sealed class TlsRecordTracker
        {
            private readonly byte[] _hdr = new byte[5];
            private int _hdrPos;
            private int _rem;
            private byte _curType;
            private int _curLen;
            public byte LastCompleteType;
            public int LastCompleteLen;
            public int RecordsCompleted;
            public bool Desynced;

            public bool HasIncompleteRecord
            {
                get { return !Desynced && (_rem > 0 || _hdrPos > 0); }
            }

            public void Feed(byte[] buf, int off, int count)
            {
                if (Desynced || buf == null || count <= 0 || off < 0 || off + count > buf.Length) return;
                int pos = off;
                int end = off + count;
                while (pos < end)
                {
                    if (_rem > 0)
                    {
                        int take = Math.Min(_rem, end - pos);
                        _rem -= take;
                        pos += take;
                        if (_rem == 0)
                        {
                            LastCompleteType = _curType;
                            LastCompleteLen = _curLen;
                            RecordsCompleted++;
                        }
                    }
                    else
                    {
                        _hdr[_hdrPos++] = buf[pos++];
                        if (_hdrPos == 5)
                        {
                            byte t = _hdr[0];
                            bool typeOk = t == 0x14 || t == 0x15 || t == 0x16 || t == 0x17;
                            int rLen = (_hdr[3] << 8) | _hdr[4];
                            if (!typeOk || _hdr[1] != 0x03 || _hdr[2] > 0x04 || rLen <= 0 || rLen > 18432)
                            {
                                Desynced = true;
                                _hdrPos = 0;
                                _rem = 0;
                                return;
                            }
                            _curType = t;
                            _curLen = rLen;
                            _rem = rLen;
                            _hdrPos = 0;
                        }
                    }
                }
            }
        }

        private sealed class SpliceWatchState
        {
            public bool EnableGgcPostFailover;
            public bool TrackSilentExternalAbort;
            public bool AllowReusedH2PostWatch;
            public long ReusedLocalPostLimitMs;
            public long InitialServerBytes;
            public long ServerBytes;
            public long LastServerRxSw;
            public long LastServerChunkBytes;
            public long LastClientChunkBytes;
            public long ClientFlightBytes;
            public long LastClientTxSw;
            public long PostReplyBytes;
            public long PostArmedSw;
            public int PostWaiting;
            public readonly object TlsSync = new object();
            public TlsRecordTracker ServerTls;
            public int TlsMidRecord;
            public int TlsLastCompleteType;
            public int TlsLastCompleteLen;
            public int TlsRecordsCompleted;
            public int InitialTlsRecordsCompleted;
            public int TlsDesynced;
            public int ServerWriteBlocked;

            public void FeedServerTls(byte[] buf, int off, int count)
            {
                if (ServerTls == null || count <= 0 || Volatile.Read(ref TlsDesynced) != 0) return;
                lock (TlsSync)
                {
                    if (ServerTls.Desynced) { Volatile.Write(ref TlsDesynced, 1); return; }
                    ServerTls.Feed(buf, off, count);
                    Volatile.Write(ref TlsDesynced, ServerTls.Desynced ? 1 : 0);
                    Volatile.Write(ref TlsMidRecord, ServerTls.HasIncompleteRecord ? 1 : 0);
                    Volatile.Write(ref TlsLastCompleteType, ServerTls.LastCompleteType);
                    Volatile.Write(ref TlsLastCompleteLen, ServerTls.LastCompleteLen);
                    Volatile.Write(ref TlsRecordsCompleted, ServerTls.RecordsCompleted);
                }
            }
        }

        private readonly NetPulseConfig _config;
        private readonly ConcurrentDictionary<ulong, NatTarget> _natByKey = new ConcurrentDictionary<ulong, NatTarget>();
        private readonly ConcurrentDictionary<uint, int> _inFlightByIp = new ConcurrentDictionary<uint, int>();
        private readonly ConcurrentDictionary<uint, WinningRecipe> _winningRecipes = new ConcurrentDictionary<uint, WinningRecipe>();
        private readonly ConcurrentDictionary<uint, WinningRecipe> _winningRecipesBySlash24 = new ConcurrentDictionary<uint, WinningRecipe>();
        private readonly ConcurrentDictionary<uint, long> _postStallStrikeSw = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<ulong, long> _penalizedTtls = new ConcurrentDictionary<ulong, long>();
        private readonly ConcurrentDictionary<ulong, WarmTargetState> _warmTargets = new ConcurrentDictionary<ulong, WarmTargetState>();
        private readonly SemaphoreSlim _dialGate = new SemaphoreSlim(MaxConcurrentDials, MaxConcurrentDials);
        private readonly SemaphoreSlim _bgPoolDialGate = new SemaphoreSlim(MaxBgPoolConcurrentDials, MaxBgPoolConcurrentDials);
        private readonly object _lifecycleLock = new object();

        private TcpListener _listener;
        private CancellationTokenSource _cts;
        private Timer _poolTimer;
        private volatile bool _running;
        private volatile bool _vpnSymbiosisPaused;
        private volatile bool _paused;
        private bool _disposed;
        private int _activeOps;
        private int _totalPooledSockets;
        private long _warmPoolHits;
        private long _raceFlows;
        private long _raceWins;
        private long _activePipes;
        private long _stalledResets;
        private long _stalledPostResets;
        private long _stalledPartialTlsResets;
        private long _stalledWindowResets;

        public int ActiveNatPortCount { get { return _natByKey.Count; } }
        public bool IsRunning { get { return _running; } }
        public long RaceFlows { get { return Interlocked.Read(ref _raceFlows); } }
        public long RaceWins { get { return Interlocked.Read(ref _raceWins); } }
        public long ActivePipes { get { return Interlocked.Read(ref _activePipes); } }
        public long StalledResets { get { return Interlocked.Read(ref _stalledResets); } }
        public long StalledPostResets { get { return Interlocked.Read(ref _stalledPostResets); } }
        public long StalledPartialTlsResets { get { return Interlocked.Read(ref _stalledPartialTlsResets); } }
        public long StalledWindowResets { get { return Interlocked.Read(ref _stalledWindowResets); } }
        public int WarmPoolReady { get { return Math.Max(0, Volatile.Read(ref _totalPooledSockets)); } }
        public long WarmPoolHits { get { return Interlocked.Read(ref _warmPoolHits); } }

        internal static bool IsPooledSocketAlive(Socket s)
        {
            if (s == null) return false;
            try
            {
                return s.Connected &&
                       !s.Poll(0, SelectMode.SelectError) &&
                       !s.Poll(0, SelectMode.SelectRead);
            }
            catch { return false; }
        }

        private static ulong MakeWarmKey(uint ipBe, ushort port)
        {
            return ((ulong)ipBe << 16) | port;
        }

        public void SetVpnSymbiosisPaused(bool paused)
        {
            _vpnSymbiosisPaused = paused;
            if (paused) DrainWarmPool();
        }

        public void SetPaused(bool paused)
        {
            _paused = paused;
            if (paused) DrainWarmPool();
        }

        public void HintWarmTarget(uint ipBe, ushort port = 443)
        {
            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe)) return;
            if (port == 0) port = 443;
            ulong key = MakeWarmKey(ipBe, port);
            long now = DateTime.UtcNow.Ticks;
            WarmTargetState st;
            if (_warmTargets.TryGetValue(key, out st) && st != null)
            {
                Interlocked.Exchange(ref st.LastUsedTicks, now);
                if (_running && !_vpnSymbiosisPaused && !_paused)
                    TryReplenishTarget(st, _cts != null ? _cts.Token : CancellationToken.None);
                return;
            }
            int activeCount = 0;
            ulong oldestKey = 0;
            long oldestTicks = long.MaxValue;
            foreach (var kv in _warmTargets)
            {
                if (kv.Value == null || kv.Value.IsPinned) continue;
                activeCount++;
                long lu = Interlocked.Read(ref kv.Value.LastUsedTicks);
                if (lu < oldestTicks) { oldestTicks = lu; oldestKey = kv.Key; }
            }
            if (activeCount >= MaxActiveWarmIps && oldestKey != 0)
            {
                WarmTargetState evicted;
                if (_warmTargets.TryRemove(oldestKey, out evicted) && evicted != null)
                    DrainTargetStack(evicted);
            }
            st = _warmTargets.GetOrAdd(key, new WarmTargetState { IpBe = ipBe, Port = port, IsPinned = false, IsGgc = true, LastUsedTicks = now });
            Interlocked.Exchange(ref st.LastUsedTicks, now);
            if (_running && !_vpnSymbiosisPaused && !_paused)
                TryReplenishTarget(st, _cts != null ? _cts.Token : CancellationToken.None);
        }

        public void PinWarmTarget(uint ipBe, ushort port = 443, bool isGgc = true)
        {
            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe)) return;
            if (port == 0) port = 443;
            ulong key = MakeWarmKey(ipBe, port);
            long now = DateTime.UtcNow.Ticks;
            WarmTargetState st;
            if (_warmTargets.TryGetValue(key, out st) && st != null)
            {
                st.IsPinned = true;
                st.IsGgc = isGgc;
                Interlocked.Exchange(ref st.LastUsedTicks, now);
                if (_running && !_vpnSymbiosisPaused && !_paused)
                    TryReplenishTarget(st, _cts != null ? _cts.Token : CancellationToken.None);
                return;
            }
            int pinnedCount = 0;
            foreach (var kv in _warmTargets)
                if (kv.Value != null && kv.Value.IsPinned) pinnedCount++;
            if (pinnedCount >= MaxPinnedWarmIps) return;
            st = _warmTargets.GetOrAdd(key, new WarmTargetState { IpBe = ipBe, Port = port, IsPinned = true, IsGgc = isGgc, LastUsedTicks = now });
            st.IsPinned = true;
            st.IsGgc = isGgc;
            Interlocked.Exchange(ref st.LastUsedTicks, now);
            if (_running && !_vpnSymbiosisPaused && !_paused)
                TryReplenishTarget(st, _cts != null ? _cts.Token : CancellationToken.None);
        }

        public void DrainWarmPool()
        {
            foreach (var kv in _warmTargets)
            {
                if (kv.Value != null)
                    DrainTargetStack(kv.Value);
            }
            Interlocked.Exchange(ref _totalPooledSockets, 0);
        }

        private void DrainTargetStack(WarmTargetState st)
        {
            PooledTcpSocket item;
            while (st.Stack.TryPop(out item))
            {
                if (item != null && item.Sock != null)
                {
                    try { item.Sock.Close(); } catch { }
                }
                Interlocked.Decrement(ref _totalPooledSockets);
            }
        }

        private int TargetCountFor(WarmTargetState st, long nowTicks)
        {
            return st.IsPinned ? PoolPinnedTarget : PoolPerIpTarget;
        }

        private void MaintainWarmPool()
        {
            if (!_running || _disposed || _vpnSymbiosisPaused || _paused) return;
            var cts = _cts;
            if (cts == null || cts.IsCancellationRequested) return;
            long nowTicks = DateTime.UtcNow.Ticks;
            long activeCutoff = nowTicks - TimeSpan.FromSeconds(ActiveTargetTtlSec).Ticks;

            foreach (var pk in _penalizedTtls)
            {
                if (pk.Value < nowTicks) { long ig; _penalizedTtls.TryRemove(pk.Key, out ig); }
            }

            foreach (var kv in _warmTargets)
            {
                WarmTargetState st = kv.Value;
                if (st == null) continue;
                long maxIdleTicks = (st.IsGgc ? PoolMaxIdleMs : NonGgcPoolMaxIdleMs) * TimeSpan.TicksPerMillisecond;
                int kept = 0;
                var keepList = new List<PooledTcpSocket>(4);
                PooledTcpSocket p;
                while (st.Stack.TryPop(out p))
                {
                    if (p != null && p.Sock != null && (nowTicks - p.ConnectedTicks) <= maxIdleTicks && IsPooledSocketAlive(p.Sock))
                    {
                        keepList.Add(p);
                        kept++;
                    }
                    else
                    {
                        if (p != null && p.Sock != null) { try { p.Sock.Close(); } catch { } }
                        Interlocked.Decrement(ref _totalPooledSockets);
                    }
                }
                for (int i = keepList.Count - 1; i >= 0; i--) st.Stack.Push(keepList[i]);

                if (!st.IsPinned && Interlocked.Read(ref st.LastUsedTicks) < activeCutoff && kept == 0)
                {
                    WarmTargetState rem;
                    _warmTargets.TryRemove(kv.Key, out rem);
                    continue;
                }
                TryReplenishTarget(st, cts.Token);
            }
        }

        private WinningRecipe LookupRecipe(uint targetIpBe, long nowTicks)
        {
            WinningRecipe rec;
            if (_winningRecipes.TryGetValue(targetIpBe, out rec) && rec != null)
            {
                if (rec.ExpiresTicks > nowTicks) return rec;
                WinningRecipe ig;
                _winningRecipes.TryRemove(targetIpBe, out ig);
            }
            uint s24 = IpUtil.Slash24(targetIpBe);
            if (s24 != 0 && _winningRecipesBySlash24.TryGetValue(s24, out rec) && rec != null)
            {
                if (rec.ExpiresTicks > nowTicks) return rec;
                WinningRecipe ig;
                _winningRecipesBySlash24.TryRemove(s24, out ig);
            }
            return null;
        }

        internal void RecordWinningRecipeForTest(uint targetIpBe, short ttl, long rttMs)
        {
            SaveWinningRecipe(targetIpBe, ttl, rttMs);
        }

        internal bool TryGetRecipeForTest(uint targetIpBe, out short ttl, out long rttMs)
        {
            ttl = 0; rttMs = 0;
            WinningRecipe r = LookupRecipe(targetIpBe, DateTime.UtcNow.Ticks);
            if (r == null) return false;
            ttl = r.Ttl; rttMs = r.LastRttMs;
            return true;
        }

        private void SaveWinningRecipe(uint targetIpBe, short ttl, long tcpRttMs)
        {
            if (_winningRecipes.Count > 512)
            {
                long pruneNow = DateTime.UtcNow.Ticks;
                foreach (var kv in _winningRecipes)
                {
                    if (kv.Value == null || kv.Value.ExpiresTicks < pruneNow)
                    { WinningRecipe ig; _winningRecipes.TryRemove(kv.Key, out ig); }
                    if (_winningRecipes.Count <= 384) break;
                }
            }
            long exp = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
            WinningRecipe prev;
            long smoothed = tcpRttMs;
            if (_winningRecipes.TryGetValue(targetIpBe, out prev) && prev != null && prev.LastRttMs > 0 && tcpRttMs > 0)
                smoothed = (prev.LastRttMs * 3 + tcpRttMs) / 4;
            var rec = new WinningRecipe { Ttl = ttl, LastRttMs = smoothed, ExpiresTicks = exp };
            _winningRecipes[targetIpBe] = rec;
            long igStrike;
            _postStallStrikeSw.TryRemove(targetIpBe, out igStrike);
            uint s24 = IpUtil.Slash24(targetIpBe);
            if (s24 != 0)
            {
                WinningRecipe prev24;
                long sm24 = tcpRttMs;
                if (_winningRecipesBySlash24.TryGetValue(s24, out prev24) && prev24 != null && prev24.LastRttMs > 0 && tcpRttMs > 0)
                    sm24 = (prev24.LastRttMs * 3 + tcpRttMs) / 4;
                _winningRecipesBySlash24[s24] = new WinningRecipe { Ttl = ttl, LastRttMs = sm24, ExpiresTicks = exp };
            }
        }

        internal void OnPostStallCandidate(uint targetIpBe, ushort dstPort, short stalledTtl)
        {
            if (targetIpBe == 0) return;
            long nowSw = Stopwatch.GetTimestamp();
            long prevSw;
            if (_postStallStrikeSw.TryGetValue(targetIpBe, out prevSw) && prevSw > 0 &&
                ((nowSw - prevSw) * 1000L / Stopwatch.Frequency) <= 30000L)
            {
                long igStrike;
                _postStallStrikeSw.TryRemove(targetIpBe, out igStrike);
                OnFlowStalled(targetIpBe, dstPort, stalledTtl);
                return;
            }
            _postStallStrikeSw[targetIpBe] = nowSw;
        }

        private static readonly short[] AllGgcTtls = { 118, 120, 122, 119 };

        internal short[] SelectOrderedGgcTtls(uint targetIpBe, short preferredTtl, long nowTicks)
        {
            var good = new List<short>(4);
            var bad = new List<short>(4);
            bool hasPref = preferredTtl == 118 || preferredTtl == 119 || preferredTtl == 120 || preferredTtl == 122;
            if (hasPref)
            {
                long exp;
                bool penalized = _penalizedTtls.TryGetValue(((ulong)targetIpBe << 16) | (ushort)preferredTtl, out exp) && exp > nowTicks;
                if (penalized) bad.Add(preferredTtl);
                else good.Add(preferredTtl);
            }
            for (int i = 0; i < AllGgcTtls.Length; i++)
            {
                short t = AllGgcTtls[i];
                if (hasPref && t == preferredTtl) continue;
                long exp;
                bool penalized = _penalizedTtls.TryGetValue(((ulong)targetIpBe << 16) | (ushort)t, out exp) && exp > nowTicks;
                if (penalized) bad.Add(t);
                else good.Add(t);
            }
            good.AddRange(bad);
            return good.ToArray();
        }

        internal void OnFlowStalled(uint targetIpBe, ushort dstPort, short stalledTtl)
        {
            if (targetIpBe == 0) return;
            WinningRecipe ig;
            _winningRecipes.TryRemove(targetIpBe, out ig);
            uint s24 = IpUtil.Slash24(targetIpBe);
            if (s24 != 0)
            {
                WinningRecipe ig24;
                _winningRecipesBySlash24.TryRemove(s24, out ig24);
            }
            if (stalledTtl <= 0) return;
            _penalizedTtls[((ulong)targetIpBe << 16) | (ushort)stalledTtl] = DateTime.UtcNow.Ticks + TimeSpan.FromSeconds(TtlPenaltySeconds).Ticks;
            WarmTargetState st;
            if (_warmTargets.TryGetValue(MakeWarmKey(targetIpBe, dstPort), out st) && st != null)
            {
                var keep = new List<PooledTcpSocket>(4);
                PooledTcpSocket p;
                while (st.Stack.TryPop(out p))
                {
                    if (p == null || p.Sock == null)
                    {
                        Interlocked.Decrement(ref _totalPooledSockets);
                        continue;
                    }
                    if (p.Ttl == stalledTtl)
                    {
                        try { p.Sock.Close(); } catch { }
                        Interlocked.Decrement(ref _totalPooledSockets);
                    }
                    else
                    {
                        keep.Add(p);
                    }
                }
                for (int i = keep.Count - 1; i >= 0; i--) st.Stack.Push(keep[i]);
            }
        }

        private void TryReplenishTarget(WarmTargetState st, CancellationToken ct)
        {
            if (!_running || _disposed || _vpnSymbiosisPaused || _paused || ct.IsCancellationRequested || st == null) return;
            long nowTicks = DateTime.UtcNow.Ticks;
            int target = TargetCountFor(st, nowTicks);
            long retrySw = Interlocked.Read(ref st.RetryAfterSw);
            if (retrySw > 0 && Stopwatch.GetTimestamp() < retrySw) return;
            int curTotal = Volatile.Read(ref _totalPooledSockets);
            if (curTotal >= MaxTotalPooledSockets) return;
            int curInQ = st.Stack.Count;
            int curInFlight = Volatile.Read(ref st.InFlight);
            if (curInQ + curInFlight >= target) return;

            int need = Math.Min(target - (curInQ + curInFlight), MaxTotalPooledSockets - curTotal);
            WinningRecipe cachedRecipe = LookupRecipe(st.IpBe, nowTicks);
            short prefTtl = cachedRecipe != null ? cachedRecipe.Ttl : (short)118;
            short[] ord = st.IsGgc ? SelectOrderedGgcTtls(st.IpBe, prefTtl, nowTicks) : new short[] { 121, 121, 121 };
            short[] plan = st.IsGgc ? new[] { ord[0], ord[1], ord[2] } : ord;

            for (int i = 0; i < need; i++)
            {
                if (!_bgPoolDialGate.Wait(0)) break;
                int slot = Interlocked.Increment(ref st.InFlight);
                if (st.Stack.Count + slot > target)
                {
                    Interlocked.Decrement(ref st.InFlight);
                    try { _bgPoolDialGate.Release(); } catch { }
                    break;
                }
                short ttl = plan[(curInQ + i) % 3];
                Interlocked.Increment(ref _activeOps);
                Task.Run(async () =>
                {
                    Socket s = null;
                    bool pushed = false;
                    try
                    {
                        if (!_running || _vpnSymbiosisPaused || _paused || ct.IsCancellationRequested) return;
                        s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                        ConfigureSocket(s);
                        if (ttl > 0) { try { s.Ttl = ttl; } catch { } }
                        var addr = new IPAddress(new byte[] { (byte)(st.IpBe >> 24), (byte)(st.IpBe >> 16), (byte)(st.IpBe >> 8), (byte)st.IpBe });
                        long t0 = Stopwatch.GetTimestamp();
                        using (var dCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                        using (dCts.Token.Register(() => { try { s.Close(); } catch { } }))
                        {
                            dCts.CancelAfter(BgPoolDialTimeoutMs);
                            await ConnectAsync(s, addr, st.Port).ConfigureAwait(false);
                        }
                        if (!_running || _vpnSymbiosisPaused || _paused || ct.IsCancellationRequested || !IsPooledSocketAlive(s))
                            return;
                        long rttMs = Math.Max(1L, (Stopwatch.GetTimestamp() - t0) * 1000L / Stopwatch.Frequency);
                        Interlocked.Exchange(ref st.FailStreak, 0);
                        Interlocked.Exchange(ref st.RetryAfterSw, 0);
                        st.Stack.Push(new PooledTcpSocket { Sock = s, Ttl = ttl, ConnectRttMs = rttMs, ConnectedTicks = DateTime.UtcNow.Ticks });
                        Interlocked.Increment(ref _totalPooledSockets);
                        pushed = true;
                    }
                    catch
                    {
                        int fs = Interlocked.Increment(ref st.FailStreak);
                        int backoffSec = Math.Min(60, 2 << Math.Min(5, Math.Max(0, fs - 1)));
                        Interlocked.Exchange(ref st.RetryAfterSw, Stopwatch.GetTimestamp() + backoffSec * Stopwatch.Frequency);
                    }
                    finally
                    {
                        if (!pushed && s != null) { try { s.Close(); } catch { } }
                        Interlocked.Decrement(ref st.InFlight);
                        try { _bgPoolDialGate.Release(); } catch { }
                        Interlocked.Decrement(ref _activeOps);
                    }
                });
            }
        }

        private PooledTcpSocket TryCheckoutWarmSocket(uint targetIpBe, ushort dstPort, short preferredTtl)
        {
            WarmTargetState st;
            if (!_warmTargets.TryGetValue(MakeWarmKey(targetIpBe, dstPort), out st) || st == null) return null;
            Interlocked.Exchange(ref st.LastUsedTicks, DateTime.UtcNow.Ticks);
            long nowTicks = DateTime.UtcNow.Ticks;
            long maxIdleTicks = (st.IsGgc ? PoolMaxIdleMs : NonGgcPoolMaxIdleMs) * TimeSpan.TicksPerMillisecond;
            PooledTcpSocket best = null;
            PooledTcpSocket p;
            var putBack = new List<PooledTcpSocket>(3);
            while (st.Stack.TryPop(out p))
            {
                if (p == null || p.Sock == null || (nowTicks - p.ConnectedTicks) > maxIdleTicks || !IsPooledSocketAlive(p.Sock))
                {
                    if (p != null && p.Sock != null) { try { p.Sock.Close(); } catch { } }
                    Interlocked.Decrement(ref _totalPooledSockets);
                    continue;
                }
                if (best == null)
                {
                    best = p;
                    if (p.Ttl == preferredTtl) break;
                }
                else if (p.Ttl == preferredTtl)
                {
                    putBack.Add(best);
                    best = p;
                    break;
                }
                else
                {
                    putBack.Add(p);
                }
            }
            for (int i = putBack.Count - 1; i >= 0; i--) st.Stack.Push(putBack[i]);
            if (best != null)
            {
                Interlocked.Decrement(ref _totalPooledSockets);
                if (preferredTtl > 0 && best.Ttl != preferredTtl) { try { best.Sock.Ttl = preferredTtl; } catch { } }
            }
            if (_running && !_vpnSymbiosisPaused && !_paused && _cts != null)
                TryReplenishTarget(st, _cts.Token);
            return best;
        }

        internal void SeedWarmSocketForTest(uint ipBe, ushort port, Socket sock, short ttl, long connectRttMs)
        {
            ulong key = MakeWarmKey(ipBe, port);
            var st = _warmTargets.GetOrAdd(key, new WarmTargetState { IpBe = ipBe, Port = port, IsPinned = false, IsGgc = ttl > 0, LastUsedTicks = DateTime.UtcNow.Ticks });
            st.Stack.Push(new PooledTcpSocket { Sock = sock, Ttl = ttl, ConnectRttMs = connectRttMs, ConnectedTicks = DateTime.UtcNow.Ticks });
            Interlocked.Increment(ref _totalPooledSockets);
        }

        internal bool TryGetWarmTargetIsGgcForTest(uint ipBe, ushort port, out bool isGgc)
        {
            isGgc = false;
            WarmTargetState st;
            if (!_warmTargets.TryGetValue(MakeWarmKey(ipBe, port), out st) || st == null) return false;
            isGgc = st.IsGgc;
            return true;
        }

        internal bool TryCheckoutWarmForTest(uint ipBe, ushort port, short preferredTtl, out Socket sock, out long preservedRttMs)
        {
            sock = null; preservedRttMs = 0;
            PooledTcpSocket p = TryCheckoutWarmSocket(ipBe, port, preferredTtl);
            if (p == null) return false;
            sock = p.Sock; preservedRttMs = p.ConnectRttMs;
            return true;
        }

        public GgcPhantomRacer(NetPulseConfig config)
        {
            _config = config ?? new NetPulseConfig();
        }

        private static ulong MakeNatKey(uint origDstIp, ushort clientPort)
        {
            return ((ulong)origDstIp << 16) | clientPort;
        }

        public void RegisterNatClientPort(ushort clientPort, uint origDstIp, ushort origDstPort)
        {
            RegisterNatClientPort(clientPort, origDstIp, origDstPort, 0u);
        }

        public void RegisterNatClientPort(ushort clientPort, uint origDstIp, ushort origDstPort, uint overrideDstIp)
        {
            RegisterNatClientPort(clientPort, origDstIp, origDstPort, overrideDstIp, overrideDstIp == 0);
        }

        public void RegisterNatClientPort(ushort clientPort, uint origDstIp, ushort origDstPort, uint overrideDstIp, bool isGgcFlow)
        {
            if (clientPort == 0 || origDstIp == 0) return;
            _natByKey[MakeNatKey(origDstIp, clientPort)] = new NatTarget
            {
                OrigDstIp = origDstIp,
                OrigDstPort = origDstPort == 0 ? (ushort)443 : origDstPort,
                DialDstIp = overrideDstIp != 0 ? overrideDstIp : origDstIp,
                IsGgcFlow = isGgcFlow,
                CreatedTicks = DateTime.UtcNow.Ticks
            };
        }

        public bool TryGetNatTarget(uint remoteIpBe, ushort clientPort, out uint origDstIp, out ushort origDstPort)
        {
            uint dialDstIp;
            bool isGgcFlow;
            return TryGetNatTarget(remoteIpBe, clientPort, out origDstIp, out origDstPort, out dialDstIp, out isGgcFlow);
        }

        public bool TryGetNatTarget(uint remoteIpBe, ushort clientPort, out uint origDstIp, out ushort origDstPort, out uint dialDstIp)
        {
            bool isGgcFlow;
            return TryGetNatTarget(remoteIpBe, clientPort, out origDstIp, out origDstPort, out dialDstIp, out isGgcFlow);
        }

        public bool TryGetNatTarget(uint remoteIpBe, ushort clientPort, out uint origDstIp, out ushort origDstPort, out uint dialDstIp, out bool isGgcFlow)
        {
            origDstIp = 0;
            origDstPort = 0;
            dialDstIp = 0;
            isGgcFlow = false;
            if (remoteIpBe == 0 || clientPort == 0) return false;
            NatTarget entry;
            if (!_natByKey.TryGetValue(MakeNatKey(remoteIpBe, clientPort), out entry) || entry == null)
                return false;
            origDstIp = entry.OrigDstIp;
            origDstPort = entry.OrigDstPort;
            dialDstIp = entry.DialDstIp != 0 ? entry.DialDstIp : entry.OrigDstIp;
            isGgcFlow = entry.IsGgcFlow;
            return true;
        }

        public void RemoveNatClientPort(ushort clientPort, uint origDstIp)
        {
            NatTarget ignored;
            _natByKey.TryRemove(MakeNatKey(origDstIp, clientPort), out ignored);
        }

        internal static int ExpectedTlsRecordLen(byte[] buf, int got)
        {
            if (buf == null || got < 5) return got;
            if (buf[0] != 0x16 || buf[1] != 0x03) return got;
            return 5 + ((buf[3] << 8) | buf[4]);
        }

        /// <summary>
        /// Rejects TLS Alerts (0x15) and non-ServerHello garbage; accepts genuine TLS ServerHello (including CCS+SH).
        /// </summary>
        internal static bool IsWinningServerResponse(byte[] buf, int len)
        {
            if (buf == null || len < 6) return false;
            if (buf[0] == 0x15 && buf[1] == 0x03) return false;
            return TlsAndQuicParser.IsTlsServerHello(buf, 0, len);
        }

        public void Start()
        {
            lock (_lifecycleLock)
            {
                if (_running || _disposed) return;
                var cts = new CancellationTokenSource();
                int preferred = _config.GgcRacePort > 0 ? _config.GgcRacePort : MinFallbackPort;
                TcpListener listener = StartListenerResilient(preferred, cts.Token);
                if (listener == null)
                {
                    cts.Dispose();
                    RingLog.Info("GgcPhantomRacer: failed to bind listener port");
                    return;
                }
                _cts = cts;
                _listener = listener;
                _running = true;
                _poolTimer = new Timer(_ => MaintainWarmPool(), null, PoolMaintIntervalMs, PoolMaintIntervalMs);
                CancellationToken tok = cts.Token;
                Interlocked.Increment(ref _activeOps);
                Task.Run(async () =>
                {
                    try { await AcceptLoopAsync(listener, tok).ConfigureAwait(false); }
                    finally { Interlocked.Decrement(ref _activeOps); }
                });
            }
        }

        public void Stop()
        {
            CancellationTokenSource cts;
            TcpListener listener;
            Timer poolTimer;
            lock (_lifecycleLock)
            {
                if (!_running) return;
                _running = false;
                cts = _cts;
                _cts = null;
                listener = _listener;
                _listener = null;
                poolTimer = _poolTimer;
                _poolTimer = null;
            }
            try { poolTimer?.Dispose(); } catch { }
            try { cts?.Cancel(); } catch { }
            try { listener?.Stop(); } catch { }
            DrainWarmPool();
            _warmTargets.Clear();
            _postStallStrikeSw.Clear();
            _penalizedTtls.Clear();
            _natByKey.Clear();
            _inFlightByIp.Clear();
        }

        public void Dispose()
        {
            lock (_lifecycleLock)
            {
                if (_disposed) return;
                _disposed = true;
            }
            Stop();
            int waitMs = 0;
            while (Volatile.Read(ref _activeOps) > 0 && waitMs < 250)
            {
                Thread.Sleep(10);
                waitMs += 10;
            }
            if (Volatile.Read(ref _activeOps) == 0)
            {
                try { _dialGate.Dispose(); } catch { }
                try { _bgPoolDialGate.Dispose(); } catch { }
            }
        }

        private bool IsReservedPort(int port)
        {
            return port == _config.SocksPort || port == _config.HttpPort || port == _config.TgWssPort;
        }

        private TcpListener StartListenerResilient(int preferredPort, CancellationToken ct)
        {
            var candidates = new List<int>(MaxFallbackPort - MinFallbackPort + 2);
            if (preferredPort > 0 && preferredPort <= 65000 && !IsReservedPort(preferredPort))
                candidates.Add(preferredPort);
            for (int p = MinFallbackPort; p <= MaxFallbackPort; p++)
            {
                if (p != preferredPort && !IsReservedPort(p))
                    candidates.Add(p);
            }

            for (int i = 0; i < candidates.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                int p = candidates[i];
                try
                {
                    var l = new TcpListener(IPAddress.Any, p);
                    try { l.Server.NoDelay = true; } catch { }
                    l.Start(ListenBacklog);
                    int actual = ((IPEndPoint)l.LocalEndpoint).Port;
                    _config.GgcRacePort = actual;
                    if (actual != preferredPort)
                        RingLog.Info("GgcPhantomRacer port " + preferredPort + " busy -> bound on " + actual);
                    return l;
                }
                catch (SocketException) { }
                catch { }
            }
            return null;
        }

        private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient cli = null;
                try
                {
                    cli = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                }
                catch
                {
                    if (ct.IsCancellationRequested) break;
                    continue;
                }
                var captured = cli;
                Interlocked.Increment(ref _activeOps);
                var _ = Task.Run(async () =>
                {
                    try { await HandleClientAsync(captured, ct).ConfigureAwait(false); }
                    finally { Interlocked.Decrement(ref _activeOps); }
                });
            }
        }

        private sealed class ClientHelloFlight
        {
            public byte[] Raw;
            public bool IsTlsCh;
        }

        private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
        {
            Socket winner = null;
            bool pipeCounted = false;
            try
            {
                using (client)
                {
                    Socket cliSock = client.Client;
                    var remoteEp = cliSock.RemoteEndPoint as IPEndPoint;
                    if (remoteEp == null) return;

                    IPAddress remAddr = remoteEp.Address;
                    if (remAddr.IsIPv4MappedToIPv6) remAddr = remAddr.MapToIPv4();
                    if (remAddr.AddressFamily != AddressFamily.InterNetwork) return;

                    byte[] ipBytes = remAddr.GetAddressBytes();
                    if (ipBytes.Length != 4) return;
                    uint remoteIpBe = IpUtil.ToUInt32Be(ipBytes, 0);
                    ushort clientPort = (ushort)remoteEp.Port;

                    uint origDstIp;
                    ushort origDstPort;
                    uint dialDstIp;
                    bool isGgcFlow;
                    if (!TryGetNatTarget(remoteIpBe, clientPort, out origDstIp, out origDstPort, out dialDstIp, out isGgcFlow))
                        return; // Security gate: immediately drop any unregistered client.

                    ConfigureSocket(cliSock, true);

                    uint targetIp = dialDstIp != 0 ? dialDstIp : origDstIp;
                    if (isGgcFlow || IpUtil.IsGoogleVideoIp(targetIp) || _warmTargets.ContainsKey(MakeWarmKey(targetIp, origDstPort)))
                        HintWarmTarget(targetIp, origDstPort);
                    IPAddress dstAddr = new IPAddress(new byte[]
                    {
                        (byte)(targetIp >> 24),
                        (byte)(targetIp >> 16),
                        (byte)(targetIp >> 8),
                        (byte)targetIp
                    });

                    // Wait for ClientHello before counting _raceFlows or starting race wave timers (protects idle browser preconnects!).
                    byte[] firstFlight = await ReadInitialFlightAsync(cliSock, InitialIdleReadTimeoutMs, InitialReadTimeoutMs, ct).ConfigureAwait(false);
                    if (firstFlight == null || firstFlight.Length == 0) return;

                    Interlocked.Increment(ref _raceFlows);
                    WinResult win = await RaceUpstreamAsync(dstAddr, targetIp, origDstPort, isGgcFlow, Task.FromResult(firstFlight), ct).ConfigureAwait(false);
                    if (win == null || win.Sock == null) return;
                    winner = win.Sock;

                    Interlocked.Increment(ref _activePipes);
                    pipeCounted = true;

                    bool isTlsFlow = firstFlight.Length >= 2 && firstFlight[0] == 0x16 && firstFlight[1] == 0x03;
                    bool realGgcSni = isGgcFlow;
                    if (isTlsFlow && isGgcFlow)
                    {
                        string parsedSni;
                        int sniOff, sniLen, sidOff, sidLen, totalRecLen;
                        bool isPq;
                        if (TlsAndQuicParser.TryParseTlsClientHello(firstFlight, 0, firstFlight.Length,
                                out parsedSni, out sniOff, out sniLen, out sidOff, out sidLen, out totalRecLen, out isPq) &&
                            !string.IsNullOrEmpty(parsedSni) && !IpUtil.IsGoogleVideoHost(parsedSni))
                        {
                            realGgcSni = false;
                        }
                    }
                    using (ct.Register(() =>
                    {
                        try { cliSock.Close(); } catch { }
                        try { winner.Close(); } catch { }
                    }))
                    {
                        await SendAllAsync(cliSock, win.FirstBuf, win.FirstLen, ct).ConfigureAwait(false);
                        Interlocked.Increment(ref _raceWins);
                        short winTtl = win.WinTtl;
                        Action onStall = isGgcFlow ? (Action)(() => OnFlowStalled(targetIp, origDstPort, winTtl)) : null;
                        Action onPostStall = isGgcFlow ? (Action)(() => OnPostStallCandidate(targetIp, origDstPort, winTtl)) : null;
                        await SpliceBidirectionalAsync(
                            cliSock, winner, win.FirstLen, isTlsFlow && realGgcSni, isTlsFlow && realGgcSni, win.TcpConnectRttMs, ct,
                            0, 0, 0, win.FirstBuf, 0, 0, onStall, onPostStall).ConfigureAwait(false);
                    }
                }
            }
            catch { }
            finally
            {
                if (winner != null)
                {
                    try { winner.Close(); } catch { }
                }
                if (pipeCounted)
                    Interlocked.Decrement(ref _activePipes);
            }
        }

        private static void ConfigureSocket(Socket s, bool isLoopbackClient = false)
        {
            // Keep Windows TCP receive/send auto-tuning (do NOT pin 2 MB static socket buffers per flow!).
            try { s.NoDelay = true; } catch { }
            // Disable Windows 40ms Delayed ACK on upstream sockets only (skip loopback NAT client to halve ACK trips).
            if (!isLoopbackClient)
            {
                try { s.IOControl((IOControlCode)unchecked((int)0x98000017), BitConverter.GetBytes(1), null); } catch { }
            }
            try
            {
                s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                byte[] ka = new byte[12];
                BitConverter.GetBytes((uint)1).CopyTo(ka, 0);      // on/off
                BitConverter.GetBytes((uint)15000).CopyTo(ka, 4);  // idle 15s
                BitConverter.GetBytes((uint)2000).CopyTo(ka, 8);   // interval 2s
                s.IOControl(IOControlCode.KeepAliveValues, ka, null);
            }
            catch { }
        }

        private static void AbortWithRst(Socket s)
        {
            if (s == null) return;
            try { s.LingerState = new LingerOption(true, 0); } catch { }
            try { s.Close(); } catch { }
        }

        private static async Task<byte[]> ReadInitialFlightAsync(Socket sock, int idleFirstByteTimeoutMs, int afterFirstByteTimeoutMs, CancellationToken ct)
        {
            byte[] buf = ByteBufferPool.Rent(MaxInitialFlightBytes);
            int got = 0;
            bool timedOutOrCancelled = false;
            try
            {
                long deadlineTicks = DateTime.UtcNow.Ticks + idleFirstByteTimeoutMs * TimeSpan.TicksPerMillisecond;
                bool switchedDeadline = false;
                using (var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                using (readCts.Token.Register(() => { try { sock.Close(); } catch { } }))
                {
                    while (got < MaxInitialFlightBytes)
                    {
                        int remMs = (int)((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                        if (remMs <= 0) { timedOutOrCancelled = true; break; }
                        readCts.CancelAfter(remMs);

                        int n;
                        try
                        {
                            n = await ReceiveChunkAsync(sock, buf, got, MaxInitialFlightBytes - got).ConfigureAwait(false);
                        }
                        catch
                        {
                            if (readCts.IsCancellationRequested) timedOutOrCancelled = true;
                            break;
                        }
                        if (n <= 0) break;
                        got += n;
                        if (!switchedDeadline && got > 0)
                        {
                            switchedDeadline = true;
                            deadlineTicks = DateTime.UtcNow.Ticks + afterFirstByteTimeoutMs * TimeSpan.TicksPerMillisecond;
                        }

                        if (got >= 5)
                        {
                            if (buf[0] != 0x16 || buf[1] != 0x03) break;
                            int expected = ExpectedTlsRecordLen(buf, got);
                            if (expected > MaxInitialFlightBytes) return null;
                            if (expected <= got) break;
                        }
                        else if (buf[0] != 0x16)
                        {
                            break;
                        }
                    }
                    if (readCts.IsCancellationRequested) timedOutOrCancelled = true;
                }

                if (got <= 0 || timedOutOrCancelled) return null;
                if (got >= 5 && buf[0] == 0x16 && buf[1] == 0x03)
                {
                    int expected = ExpectedTlsRecordLen(buf, got);
                    if (expected > MaxInitialFlightBytes || got < expected) return null;
                }
                byte[] outBuf = new byte[got];
                Buffer.BlockCopy(buf, 0, outBuf, 0, got);
                return outBuf;
            }
            finally
            {
                ByteBufferPool.Return(buf);
            }
        }

        private async Task<WinResult> RaceUpstreamAsync(IPAddress dstAddr, uint targetIpBe, ushort dstPort, bool isGgcFlow, Task<byte[]> chTask, CancellationToken ct)
        {
            var loseCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task<ClientHelloFlight> chInfoTask = chTask.ContinueWith(t =>
            {
                if (t.IsFaulted || t.IsCanceled || t.Result == null || t.Result.Length == 0)
                {
                    try { loseCts.Cancel(); } catch { }
                    return null;
                }
                byte[] raw = t.Result;
                bool isTlsCh = raw.Length >= 6 && raw[0] == 0x16 && raw[1] == 0x03 && raw[5] == 0x01;
                return new ClientHelloFlight { Raw = raw, IsTlsCh = isTlsCh };
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

            var tcs = new TaskCompletionSource<WinResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            var allTasks = new List<Task>(8);
            Socket winnerSock = null;
            int winnerClaimed = 0;

            WinningRecipe cachedRecipe = isGgcFlow ? LookupRecipe(targetIpBe, DateTime.UtcNow.Ticks) : null;
            int wave1PoolHits = 0;

            Action<short, bool> launchOne = (ttl, isWave1) =>
            {
                if (tcs.Task.IsCompleted || loseCts.IsCancellationRequested) return;
                PooledTcpSocket prePooled = TryCheckoutWarmSocket(targetIpBe, dstPort, ttl);
                if (prePooled != null)
                {
                    if (isWave1) Interlocked.Increment(ref wave1PoolHits);
                    Interlocked.Increment(ref _warmPoolHits);
                }
                allTasks.Add(Task.Run(() => TryDialOneAsync(
                    dstAddr, targetIpBe, dstPort, chInfoTask, ttl, prePooled, loseCts,
                    () => Volatile.Read(ref winnerSock),
                    (s, resp, n, tcpRttMs) =>
                    {
                        if (loseCts.IsCancellationRequested || ct.IsCancellationRequested)
                            return false;
                        if (Interlocked.CompareExchange(ref winnerClaimed, 1, 0) != 0)
                            return false;
                        Volatile.Write(ref winnerSock, s);
                        if (!tcs.TrySetResult(new WinResult { Sock = s, FirstBuf = resp, FirstLen = n, TcpConnectRttMs = tcpRttMs, WinTtl = ttl }))
                        {
                            Volatile.Write(ref winnerSock, null);
                            return false;
                        }
                        if (isGgcFlow && (ttl == 118 || ttl == 119 || ttl == 120 || ttl == 122))
                            SaveWinningRecipe(targetIpBe, ttl, tcpRttMs);
                        try { loseCts.Cancel(); } catch { }
                        return true;
                    })));
            };

            try
            {
                if (!isGgcFlow)
                {
                    // Non-GGC EdgeRedirect (e.g. Instagram): TTL=121 hits Plane 1 HostFakeSplitBadAck directly (zero ttl=0 NAT loopback!).
                    launchOne(121, true);
                    int edgeDelayMs = Volatile.Read(ref wave1PoolHits) > 0 ? 130 : 200;
                    await WaitWaveAsync(tcs.Task, edgeDelayMs, loseCts.Token).ConfigureAwait(false);
                    if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                    {
                        launchOne(121, false);
                        launchOne(119, false);
                        await WaitWaveAsync(tcs.Task, 200, loseCts.Token).ConfigureAwait(false);
                    }
                    if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                    {
                        launchOne(118, false);
                        Task allDoneEdge = allTasks.Count > 0 ? Task.WhenAll(allTasks.ToArray()) : Task.FromResult(0);
                        using (var delayCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                        {
                            Task timeout = Task.Delay(1400, delayCts.Token);
                            await Task.WhenAny(tcs.Task, allDoneEdge, timeout).ConfigureAwait(false);
                            try { delayCts.Cancel(); } catch { }
                        }
                    }
                }
                else
                {
                    // Pure Colexit HyperFlow GGC Wave 1 (t = 0 ms): 4 parallel dials across ECMP paths & top Mirage TTLs (118, 120)
                    short prefTtl = cachedRecipe != null ? cachedRecipe.Ttl : (short)118;
                    short[] ord = SelectOrderedGgcTtls(targetIpBe, prefTtl, DateTime.UtcNow.Ticks);
                    launchOne(ord[0], true);
                    launchOne(ord[0], true);
                    launchOne(ord[1], true);
                    launchOne(ord[1], true);

                    int wave2DelayMs;
                    if (Volatile.Read(ref wave1PoolHits) > 0)
                    {
                        long baseRtt = (cachedRecipe != null && cachedRecipe.LastRttMs > 0) ? cachedRecipe.LastRttMs : 80;
                        wave2DelayMs = (int)Math.Max(110L, Math.Min(220L, baseRtt + 50));
                    }
                    else
                    {
                        wave2DelayMs = (cachedRecipe != null && cachedRecipe.LastRttMs > 0)
                            ? (int)Math.Max(160L, Math.Min(300L, cachedRecipe.LastRttMs * 2 + 40))
                            : 190;
                    }
                    await WaitWaveAsync(tcs.Task, wave2DelayMs, loseCts.Token).ConfigureAwait(false);

                    // Wave 2: 3 parallel fallback dials
                    if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                    {
                        launchOne(ord[0], false);
                        launchOne(ord[1], false);
                        launchOne(ord[2], false);
                        await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                    }

                    // Wave 3: final 3-dial diversity sweep with 1800ms wait
                    if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                    {
                        launchOne(ord[0], false);
                        launchOne(ord[2], false);
                        launchOne(ord[3], false);
                        Task allDone = allTasks.Count > 0 ? Task.WhenAll(allTasks.ToArray()) : Task.FromResult(0);
                        using (var delayCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                        {
                            Task timeout = Task.Delay(1800, delayCts.Token);
                            await Task.WhenAny(tcs.Task, allDone, timeout).ConfigureAwait(false);
                            try { delayCts.Cancel(); } catch { }
                        }
                    }
                }

                if (tcs.Task.Status == TaskStatus.RanToCompletion)
                {
                    WinResult wr = tcs.Task.Result;
                    if (ct.IsCancellationRequested && wr != null && wr.Sock != null)
                    {
                        try { wr.Sock.Close(); } catch { }
                        return null;
                    }
                    return wr;
                }
                return null;
            }
            catch
            {
                if (tcs.Task.Status == TaskStatus.RanToCompletion && tcs.Task.Result != null && tcs.Task.Result.Sock != null)
                {
                    if (!ct.IsCancellationRequested) return tcs.Task.Result;
                    try { tcs.Task.Result.Sock.Close(); } catch { }
                }
                return null;
            }
            finally
            {
                try { loseCts.Cancel(); } catch { }
                if (allTasks.Count > 0)
                {
                    var _ = Task.WhenAll(allTasks.ToArray()).ContinueWith(__ =>
                    {
                        try { loseCts.Dispose(); } catch { }
                    }, TaskScheduler.Default);
                }
                else
                {
                    try { loseCts.Dispose(); } catch { }
                }
            }
        }

        private static async Task WaitWaveAsync(Task winTask, int delayMs, CancellationToken ct)
        {
            if (winTask.IsCompleted || ct.IsCancellationRequested) return;
            using (var delayCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                try
                {
                    await Task.WhenAny(winTask, Task.Delay(delayMs, delayCts.Token)).ConfigureAwait(false);
                }
                catch { }
                finally
                {
                    try { delayCts.Cancel(); } catch { }
                }
            }
        }

        private bool TryAcquireIpPermit(uint targetIpBe)
        {
            while (true)
            {
                int cur = _inFlightByIp.GetOrAdd(targetIpBe, 0);
                if (cur >= MaxConcurrentDialsPerIp) return false;
                if (_inFlightByIp.TryUpdate(targetIpBe, cur + 1, cur)) return true;
            }
        }

        private void ReleaseIpPermit(uint targetIpBe)
        {
            while (true)
            {
                int cur;
                if (!_inFlightByIp.TryGetValue(targetIpBe, out cur)) return;
                if (cur <= 1)
                {
                    if (_inFlightByIp.TryUpdate(targetIpBe, 0, cur))
                    {
                        int ig;
                        _inFlightByIp.TryRemove(targetIpBe, out ig);
                        return;
                    }
                }
                else if (_inFlightByIp.TryUpdate(targetIpBe, cur - 1, cur))
                {
                    return;
                }
            }
        }

        private async Task TryDialOneAsync(
            IPAddress dstAddr,
            uint targetIpBe,
            ushort dstPort,
            Task<ClientHelloFlight> chInfoTask,
            short ttl,
            PooledTcpSocket pooled,
            CancellationTokenSource loseCts,
            Func<Socket> getWinner,
            Func<Socket, byte[], int, long, bool> tryClaimWin)
        {
            bool acquired = false;
            bool ipAcquired = false;
            Socket s = null;
            bool won = false;
            try
            {
                await _dialGate.WaitAsync(loseCts.Token).ConfigureAwait(false);
                acquired = true;
                if (!TryAcquireIpPermit(targetIpBe))
                {
                    if (pooled != null && pooled.Sock != null) { try { pooled.Sock.Close(); } catch { } }
                    return;
                }
                ipAcquired = true;
                if (loseCts.IsCancellationRequested)
                {
                    if (pooled != null && pooled.Sock != null) { try { pooled.Sock.Close(); } catch { } }
                    return;
                }

                for (int attempt = 0; attempt < 2; attempt++)
                {
                    bool usedPool = (attempt == 0 && pooled != null && pooled.Sock != null);
                    long tcpRttMs;
                    if (usedPool)
                    {
                        s = pooled.Sock;
                        tcpRttMs = pooled.ConnectRttMs;
                        pooled = null;
                    }
                    else
                    {
                        if (pooled != null && pooled.Sock != null) { try { pooled.Sock.Close(); } catch { } pooled = null; }
                        s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                        ConfigureSocket(s);
                        if (ttl > 0) { try { s.Ttl = ttl; } catch { } }
                        tcpRttMs = 0;
                    }

                    Socket captured = s;
                    bool retryCold = false;
                    using (loseCts.Token.Register(() =>
                    {
                        if (!ReferenceEquals(captured, getWinner()))
                        {
                            try { captured.Close(); } catch { }
                        }
                    }))
                    {
                        if (loseCts.IsCancellationRequested) return;

                        if (!usedPool)
                        {
                            long tConn0 = Stopwatch.GetTimestamp();
                            await ConnectAsync(s, dstAddr, dstPort).ConfigureAwait(false);
                            tcpRttMs = Math.Max(1L, (Stopwatch.GetTimestamp() - tConn0) * 1000L / Stopwatch.Frequency);
                            if (loseCts.IsCancellationRequested) return;
                        }

                        ClientHelloFlight flight = await chInfoTask.ConfigureAwait(false);
                        if (flight == null || flight.Raw == null || flight.Raw.Length == 0)
                        {
                            try { loseCts.Cancel(); } catch { }
                            return;
                        }
                        if (loseCts.IsCancellationRequested) return;

                        byte[] clientHello = flight.Raw;
                        bool isTlsCh = flight.IsTlsCh;

                        try
                        {
                            await SendClientHelloNoLsoAsync(s, clientHello, clientHello.Length, loseCts.Token).ConfigureAwait(false);
                        }
                        catch
                        {
                            if (usedPool && !loseCts.IsCancellationRequested)
                            {
                                try { s.Close(); } catch { }
                                s = null;
                                retryCold = true;
                            }
                            else throw;
                        }
                        if (!retryCold && loseCts.IsCancellationRequested) return;

                        if (!retryCold)
                        {
                            byte[] resp = ByteBufferPool.Rent(MaxInitialFlightBytes);
                            try
                            {
                                int total = 0;
                                while (total < MaxInitialFlightBytes && !loseCts.IsCancellationRequested)
                                {
                                    int n;
                                    try { n = await ReceiveChunkAsync(s, resp, total, MaxInitialFlightBytes - total).ConfigureAwait(false); }
                                    catch { n = 0; }
                                    if (n <= 0)
                                    {
                                        if (usedPool && total == 0 && !loseCts.IsCancellationRequested)
                                        {
                                            try { s.Close(); } catch { }
                                            s = null;
                                            retryCold = true;
                                        }
                                        break;
                                    }
                                    total += n;

                                    if (!isTlsCh)
                                    {
                                        byte[] winBytes = new byte[total];
                                        Buffer.BlockCopy(resp, 0, winBytes, 0, total);
                                        won = tryClaimWin(s, winBytes, total, tcpRttMs);
                                        break;
                                    }

                                    if (total >= 2 && resp[0] == 0x15 && resp[1] == 0x03)
                                    {
                                        if (usedPool && !loseCts.IsCancellationRequested)
                                        {
                                            try { s.Close(); } catch { }
                                            s = null;
                                            retryCold = true;
                                        }
                                        break;
                                    }

                                    if (IsWinningServerResponse(resp, total))
                                    {
                                        byte[] winBytes = new byte[total];
                                        Buffer.BlockCopy(resp, 0, winBytes, 0, total);
                                        won = tryClaimWin(s, winBytes, total, tcpRttMs);
                                        break;
                                    }

                                    if (total >= 1024)
                                        break;
                                }
                            }
                            finally
                            {
                                ByteBufferPool.Return(resp);
                            }
                        }
                    }

                    if (!retryCold) break;
                }
            }
            catch { }
            finally
            {
                if (pooled != null && pooled.Sock != null)
                {
                    try { pooled.Sock.Close(); } catch { }
                }
                if (!won && s != null && !ReferenceEquals(s, getWinner()))
                {
                    try { s.Close(); } catch { }
                }
                if (ipAcquired)
                    ReleaseIpPermit(targetIpBe);
                if (acquired)
                {
                    try { _dialGate.Release(); } catch { }
                }
            }
        }

        private static Task ConnectAsync(Socket s, IPAddress dstAddr, ushort dstPort)
        {
            return Task.Factory.FromAsync(
                (cb, st) => s.BeginConnect(dstAddr, dstPort, cb, st),
                ar => s.EndConnect(ar),
                null);
        }

        private static Task<int> ReceiveChunkAsync(Socket s, byte[] buf, int off, int len)
        {
            return Task.Factory.FromAsync(
                (cb, st) => s.BeginReceive(buf, off, len, SocketFlags.None, cb, st),
                ar => s.EndReceive(ar),
                null);
        }

        internal static int ComputeSafeFirstChunkLen(byte[] buf, int len)
        {
            if (buf == null || len <= 0) return 0;
            if (len <= MaxClientHelloChunkBytes) return len;
            string sni;
            int sniOff, sniLen, sidOff, sidLen, totalRecLen;
            bool isMultiPq;
            if (TlsAndQuicParser.TryParseTlsClientHello(buf, 0, len, out sni, out sniOff, out sniLen, out sidOff, out sidLen, out totalRecLen, out isMultiPq) &&
                sniOff >= 0 && sniLen > 0 && sniOff < MaxClientHelloChunkBytes && sniOff + sniLen > MaxClientHelloChunkBytes)
            {
                return Math.Max(900, Math.Min(MaxClientHelloChunkBytes, sniOff - 16));
            }
            return MaxClientHelloChunkBytes;
        }

        internal static async Task SendClientHelloNoLsoAsync(Socket s, byte[] buf, int len, CancellationToken ct)
        {
            if (len <= 0) return;
            int firstTake = ComputeSafeFirstChunkLen(buf, len);
            await SendAllRangeAsync(s, buf, 0, firstTake, ct).ConfigureAwait(false);
            int off = firstTake;
            while (off < len)
            {
                int take = Math.Min(MaxClientHelloChunkBytes, len - off);
                await SendAllRangeAsync(s, buf, off, take, ct).ConfigureAwait(false);
                off += take;
            }
        }

        private static Task SendAllAsync(Socket s, byte[] buf, int len, CancellationToken ct)
        {
            return SendAllRangeAsync(s, buf, 0, len, ct);
        }

        private static async Task SendAllRangeAsync(Socket s, byte[] buf, int startOff, int len, CancellationToken ct)
        {
            int sent = 0;
            while (sent < len)
            {
                ct.ThrowIfCancellationRequested();
                int offset = startOff + sent;
                int remain = len - sent;
                int n = await Task.Factory.FromAsync(
                    (cb, st) => s.BeginSend(buf, offset, remain, SocketFlags.None, cb, st),
                    ar => s.EndSend(ar),
                    null).ConfigureAwait(false);
                if (n <= 0) throw new SocketException((int)SocketError.ConnectionReset);
                sent += n;
            }
        }

        internal Task SpliceBidirectionalAsync(
            Socket client,
            Socket server,
            int initialServerBytes,
            bool enableStallWatchdog,
            bool enableGgcPostFailover,
            long winTcpRttMs,
            CancellationToken ct,
            int localPostTimeoutMsOverride = 0,
            int extPostTimeoutMsOverride = 0)
        {
            return SpliceBidirectionalAsync(
                client, server, initialServerBytes, enableStallWatchdog, enableGgcPostFailover,
                winTcpRttMs, ct, localPostTimeoutMsOverride, extPostTimeoutMsOverride, 0);
        }

        internal Task SpliceBidirectionalAsync(
            Socket client,
            Socket server,
            int initialServerBytes,
            bool enableStallWatchdog,
            bool enableGgcPostFailover,
            long winTcpRttMs,
            CancellationToken ct,
            int localPostTimeoutMsOverride,
            int extPostTimeoutMsOverride,
            int stallWatchTimeoutMsOverride)
        {
            return SpliceBidirectionalAsync(
                client, server, initialServerBytes, enableStallWatchdog, enableGgcPostFailover,
                winTcpRttMs, ct, localPostTimeoutMsOverride, extPostTimeoutMsOverride,
                stallWatchTimeoutMsOverride, null, 0, 0);
        }

        internal async Task SpliceBidirectionalAsync(
            Socket client,
            Socket server,
            int initialServerBytes,
            bool enableStallWatchdog,
            bool enableGgcPostFailover,
            long winTcpRttMs,
            CancellationToken ct,
            int localPostTimeoutMsOverride,
            int extPostTimeoutMsOverride,
            int stallWatchTimeoutMsOverride,
            byte[] initialServerBuf,
            int partialTlsTimeoutMsOverride,
            int fullTlsBoundaryTimeoutMsOverride,
            Action onStall = null,
            Action onPostStall = null)
        {
            bool isLocalRtt = winTcpRttMs > 0 && winTcpRttMs <= LocalGgcRttCutoffMs;
            bool effectiveStallWatchdog = enableStallWatchdog && !isLocalRtt && initialServerBytes <= StallWatchMaxBytes;
            long stallLimitMs = stallWatchTimeoutMsOverride > 0 ? stallWatchTimeoutMsOverride : StallWatchTimeoutMs;
            long localLimit = localPostTimeoutMsOverride > 0 ? localPostTimeoutMsOverride : LocalPostStallTimeoutMs;
            long extLimit = extPostTimeoutMsOverride > 0 ? extPostTimeoutMsOverride : ExternalPostStallTimeoutMs;
            long postLimitMs = isLocalRtt ? localLimit : extLimit;
            long partialTlsLimitMs = partialTlsTimeoutMsOverride > 0 ? partialTlsTimeoutMsOverride : PartialTlsRecordStallTimeoutMs;
            bool activePostFailover = enableGgcPostFailover && postLimitMs > 0;
            bool activePartialTlsWatch = enableGgcPostFailover && partialTlsLimitMs > 0;
            bool trackSilentExternalAbort = enableGgcPostFailover && !isLocalRtt;

            var watch = new SpliceWatchState
            {
                EnableGgcPostFailover = activePostFailover,
                TrackSilentExternalAbort = trackSilentExternalAbort,
                AllowReusedH2PostWatch = isLocalRtt,
                ReusedLocalPostLimitMs = isLocalRtt ? Math.Max(LocalReusedH2PostStallTimeoutMs, postLimitMs) : 0,
                InitialServerBytes = Math.Max(0, initialServerBytes),
                ServerBytes = Math.Max(0, initialServerBytes),
                LastServerRxSw = Stopwatch.GetTimestamp(),
                ServerTls = (enableStallWatchdog || activePostFailover || activePartialTlsWatch || trackSilentExternalAbort) ? new TlsRecordTracker() : null
            };
            if (watch.ServerTls != null && initialServerBuf != null && initialServerBytes > 0)
            {
                watch.FeedServerTls(initialServerBuf, 0, Math.Min(initialServerBytes, initialServerBuf.Length));
                watch.InitialTlsRecordsCompleted = Volatile.Read(ref watch.TlsRecordsCompleted);
            }
            int stalled = 0;
            Timer stallTimer = null;

            using (var pairCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            using (pairCts.Token.Register(() =>
            {
                if (Volatile.Read(ref stalled) != 0)
                {
                    AbortWithRst(server);
                    AbortWithRst(client);
                }
                else
                {
                    try { client.Close(); } catch { }
                    try { server.Close(); } catch { }
                }
            }))
            {
                if (effectiveStallWatchdog || activePostFailover || activePartialTlsWatch)
                {
                    stallTimer = new Timer(_ =>
                    {
                        try
                        {
                            long nowSw = Stopwatch.GetTimestamp();
                            long lastRxSw = Interlocked.Read(ref watch.LastServerRxSw);
                            long silenceMs = (nowSw - lastRxSw) * 1000L / Stopwatch.Frequency;

                            if (watch.EnableGgcPostFailover && Volatile.Read(ref watch.PostWaiting) != 0)
                            {
                                long armedSw = Interlocked.Read(ref watch.PostArmedSw);
                                long curSrvBytes = Interlocked.Read(ref watch.ServerBytes);
                                if (!isLocalRtt && curSrvBytes > watch.InitialServerBytes + 2048)
                                    goto skipPostWatch;
                                bool isProven = curSrvBytes > watch.InitialServerBytes + PostFailoverEstablishedCutoffBytes;
                                long effPostLimitMs = (isProven && watch.ReusedLocalPostLimitMs > postLimitMs)
                                    ? watch.ReusedLocalPostLimitMs
                                    : postLimitMs;
                                if (armedSw > 0 && ((nowSw - armedSw) * 1000L / Stopwatch.Frequency) >= effPostLimitMs &&
                                    Interlocked.CompareExchange(ref stalled, 1, 0) == 0)
                                {
                                    Interlocked.Increment(ref _stalledPostResets);
                                    Interlocked.Increment(ref _stalledResets);
                                    if (!isLocalRtt)
                                    {
                                        Action postCb = onStall ?? onPostStall;
                                        if (postCb != null) { try { postCb(); } catch { } }
                                    }
                                    AbortWithRst(server);
                                    AbortWithRst(client);
                                    try { pairCts.Cancel(); } catch { }
                                    return;
                                }
                            }
                            skipPostWatch:

                            if (activePartialTlsWatch && Volatile.Read(ref watch.TlsDesynced) == 0 &&
                                Volatile.Read(ref watch.TlsMidRecord) != 0 &&
                                Volatile.Read(ref watch.ServerWriteBlocked) == 0 &&
                                silenceMs >= partialTlsLimitMs &&
                                Interlocked.CompareExchange(ref stalled, 1, 0) == 0)
                            {
                                Interlocked.Increment(ref _stalledPartialTlsResets);
                                Interlocked.Increment(ref _stalledResets);
                                if (onStall != null) { try { onStall(); } catch { } }
                                AbortWithRst(server);
                                AbortWithRst(client);
                                try { pairCts.Cancel(); } catch { }
                                return;
                            }

                            if (effectiveStallWatchdog)
                            {
                                long got = Interlocked.Read(ref watch.ServerBytes);
                                if (got >= StallWatchMinBytes && got <= StallWatchMaxBytes)
                                {
                                    bool tlsDesynced = Volatile.Read(ref watch.TlsDesynced) != 0;
                                    bool midFlightOrPending =
                                        (!tlsDesynced && Volatile.Read(ref watch.TlsMidRecord) != 0) ||
                                        (tlsDesynced && Interlocked.Read(ref watch.LastServerChunkBytes) >= 1300) ||
                                        (Interlocked.Read(ref watch.LastClientTxSw) > lastRxSw && Volatile.Read(ref watch.LastClientChunkBytes) >= 128);
                                    if (midFlightOrPending && silenceMs >= stallLimitMs &&
                                        Interlocked.CompareExchange(ref stalled, 1, 0) == 0)
                                    {
                                        Interlocked.Increment(ref _stalledWindowResets);
                                        Interlocked.Increment(ref _stalledResets);
                                        if (onStall != null) { try { onStall(); } catch { } }
                                        AbortWithRst(server);
                                        AbortWithRst(client);
                                        try { pairCts.Cancel(); } catch { }
                                    }
                                }
                            }
                        }
                        catch { }
                    }, null, 100, 100);
                }

                try
                {
                    Action onClientSilentAbort = (trackSilentExternalAbort && onStall != null)
                        ? (Action)(() =>
                        {
                            if (Volatile.Read(ref stalled) == 0)
                            {
                                try { onStall(); } catch { }
                            }
                        })
                        : null;
                    Task t1 = Task.Run(() => PumpAsync(client, server, true, watch, pairCts, onClientSilentAbort));
                    Task t2 = Task.Run(() => PumpAsync(server, client, false, watch, pairCts, null));
                    await Task.WhenAll(t1, t2).ConfigureAwait(false);
                }
                finally
                {
                    if (stallTimer != null)
                    {
                        try { stallTimer.Dispose(); } catch { }
                    }
                }
            }
        }

        private static async Task PumpAsync(Socket src, Socket dst, bool isClientToServer, SpliceWatchState watch, CancellationTokenSource pairCts, Action onClientSilentAbort)
        {
            byte[] buf = ByteBufferPool.Rent(SpliceBufBytes);
            int cap = Math.Min(SpliceBufBytes, buf.Length);
            bool failed = false;
            CancellationToken ct = pairCts.Token;
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    int n = await ReceiveChunkAsync(src, buf, 0, cap).ConfigureAwait(false);
                    if (n <= 0) break;
                    if (watch != null)
                    {
                        bool trackPost = watch.EnableGgcPostFailover || watch.TrackSilentExternalAbort;
                        if (isClientToServer)
                        {
                            Volatile.Write(ref watch.LastClientChunkBytes, n);
                            long nowSw = Stopwatch.GetTimestamp();
                            long prevTx = Interlocked.Exchange(ref watch.LastClientTxSw, nowSw);
                            if (trackPost)
                            {
                                bool flowProven = !watch.AllowReusedH2PostWatch &&
                                    Interlocked.Read(ref watch.ServerBytes) > watch.InitialServerBytes + PostFailoverEstablishedCutoffBytes;
                                if (flowProven)
                                {
                                    Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                }
                                else
                                {
                                    if (Volatile.Read(ref watch.PostWaiting) == 0 && prevTx > 0 &&
                                        ((nowSw - prevTx) * 1000L / Stopwatch.Frequency) >= 400)
                                    {
                                        Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                    }
                                    long curFlight = Interlocked.Add(ref watch.ClientFlightBytes, n);
                                    if (curFlight >= MinClientPostFlightBytes && Volatile.Read(ref watch.PostWaiting) == 0)
                                    {
                                        Interlocked.Exchange(ref watch.PostReplyBytes, 0);
                                        Interlocked.Exchange(ref watch.PostArmedSw, nowSw);
                                        Interlocked.Exchange(ref watch.PostWaiting, 1);
                                    }
                                    else if (Volatile.Read(ref watch.PostWaiting) != 0 && n >= 512)
                                    {
                                        Interlocked.Exchange(ref watch.PostArmedSw, nowSw);
                                    }
                                }
                            }
                        }
                        else
                        {
                            long totalSrv = Interlocked.Add(ref watch.ServerBytes, n);
                            Interlocked.Exchange(ref watch.LastServerChunkBytes, n);
                            Interlocked.Exchange(ref watch.LastServerRxSw, Stopwatch.GetTimestamp());
                            watch.FeedServerTls(buf, 0, n);
                            if (trackPost)
                            {
                                bool flowProven = !watch.AllowReusedH2PostWatch &&
                                    totalSrv > watch.InitialServerBytes + PostFailoverEstablishedCutoffBytes;
                                if (flowProven)
                                {
                                    Interlocked.Exchange(ref watch.PostWaiting, 0);
                                    Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                    Interlocked.Exchange(ref watch.PostReplyBytes, 0);
                                }
                                else if (Volatile.Read(ref watch.PostWaiting) != 0)
                                {
                                    long rep = Interlocked.Add(ref watch.PostReplyBytes, n);
                                    long prevSrv = totalSrv - n;
                                    bool established = (prevSrv > watch.InitialServerBytes + 1024) ||
                                                       (Volatile.Read(ref watch.TlsRecordsCompleted) >= watch.InitialTlsRecordsCompleted + 2);
                                    int ackThreshold = established ? 64 : PostReplyAckMinBytes;
                                    if (rep >= ackThreshold)
                                    {
                                        Interlocked.Exchange(ref watch.PostWaiting, 0);
                                        Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                        Interlocked.Exchange(ref watch.PostReplyBytes, 0);
                                    }
                                }
                                else
                                {
                                    // Reset flight counter when small keep-alive requests receive replies so they never accumulate to 2400B.
                                    Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                }
                            }
                        }
                    }
                    if (!isClientToServer && watch != null) Volatile.Write(ref watch.ServerWriteBlocked, 1);
                    try { await SendAllAsync(dst, buf, n, ct).ConfigureAwait(false); }
                    finally { if (!isClientToServer && watch != null) Volatile.Write(ref watch.ServerWriteBlocked, 0); }
                }
            }
            catch
            {
                failed = true;
            }
            finally
            {
                ByteBufferPool.Return(buf);
                if (isClientToServer && watch != null && watch.TrackSilentExternalAbort &&
                    onClientSilentAbort != null &&
                    Volatile.Read(ref watch.PostWaiting) != 0 &&
                    Interlocked.Read(ref watch.ServerBytes) <= watch.InitialServerBytes + 2048)
                {
                    long armedSw = Interlocked.Read(ref watch.PostArmedSw);
                    if (armedSw > 0)
                    {
                        long waitMs = (Stopwatch.GetTimestamp() - armedSw) * 1000L / Stopwatch.Frequency;
                        if (waitMs >= ClientSilentAbortEvictMsForTest)
                            onClientSilentAbort();
                    }
                }
                if (failed)
                {
                    try { pairCts.Cancel(); } catch { }
                }
                else
                {
                    try { dst.Shutdown(SocketShutdown.Send); } catch { }
                    try { pairCts.CancelAfter(HalfCloseGraceMs); } catch { }
                }
            }
        }
    }
}
