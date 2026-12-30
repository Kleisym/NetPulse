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
    /// Colexit v14.6 HyperFlow upgrades:
    /// - Wins ONLY on genuine TLS ServerHello (never TLS Fatal Alert 0x15).
    /// - Zero L5 split-record mutation: MSS-safe (&lt;=1400B) chunked ClientHello with 4-way TTL-marked Mirage disorder waves.
    /// - ListenBacklog=2048, MaxConcurrentDials=1024, per-IP cap=64.
    /// - Windows TCP auto-tuning preserved (no 2 MB manual socket buffers); SOH-pooled 64 KB splice buffers.
    /// - Fast 500ms/700ms local ISP GGC failover, fresh-socket-only 1800ms external 0B blackhole eviction, zero-leak warm pool &amp; client-abort TTL eviction.
    /// </summary>
    public sealed class GgcPhantomRacer : IDisposable
    {
        private const int MinFallbackPort = 10811;
        private const int MaxFallbackPort = 10835;
        private const int ListenBacklog = 2048;
        private const int MaxInitialFlightBytes = 16384;
        private const int InitialReadTimeoutMs = 3000;
        private const int InitialIdleReadTimeoutMs = 120000;
        private const int MaxConcurrentDials = 1024;
        private const int MaxConcurrentDialsPerIp = 64;
        private const int SpliceBufBytes = ByteBufferPool.Bucket64K;
        private const int StallWatchMinBytes = 14500;
        private const int StallWatchMaxBytes = 24576;
        private const int StallWatchTimeoutMs = 3200;
        private const int MinClientPostFlightBytes = 1150;
        private const int PostReplyAckMinBytes = 96;
        private const int PostFailoverEstablishedCutoffBytes = 16384;
        internal const int CleanPortConfirmBytes = 32768;
        internal const int LocalPostStallTimeoutMs = 950;
        internal const int LocalReusedH2PostStallTimeoutMs = 1100;
        internal const int ExternalPostStallTimeoutMs = 3600;
        internal const int PartialTlsRecordStallTimeoutMs = 4500;

        internal static long ComputeAdaptiveExternalPostStallMs(long winTcpRttMs)
        {
            if (winTcpRttMs <= 0) return ExternalPostStallTimeoutMs;
            long adapt = winTcpRttMs * 10L + 2800L;
            if (adapt < 3000L) return 3000L;
            if (adapt > 4200L) return 4200L;
            return adapt;
        }
        internal static int ClientSilentAbortEvictMsForTest = 2000;
        internal static int IdleExternalBlackholeIdleMsForTest = 3000;
        internal static int IdleExternalBlackholeAbortMsForTest = 3500;
        internal static int ExternalKeepAliveIdleCloseMsForTest = 45000;
        internal static int CleanPortIdlePreemptMsForTest = 15000;
        internal const int MaxClientHelloChunkBytes = 1380;
        private const int HalfCloseGraceMs = 15000;
        internal const int TtlPenaltySeconds = 45;
        internal const int LocalGgcRttCutoffMs = 35;
        private const int PoolMaxIdleMs = 4500;
        private const int NonGgcPoolMaxIdleMs = 5000;
        private const int PoolMaintIntervalMs = 2000;
        private const int PoolPerIpTarget = 2;
        private const int PoolPinnedTarget = 2;
        private const int PoolPinnedGgcTarget = 2;
        private const int MaxActiveWarmIps = 10;
        private const int ActiveTargetTtlSec = 90;
        private const int MaxPinnedWarmIps = 8;
        private const int MaxTotalPooledSockets = 32;
        private const int MaxBgPoolConcurrentDials = 8;
        private const int BgPoolDialTimeoutMs = 1500;
        internal const int MaxCleanPortsPerIp = 8;
        private const int MaxCleanPortIps = 128;
        internal const int CleanPortTtlMinutes = 1440;
        private const int BadSrcPortTtlMinutes = 10;
        private const int MaxBadSrcPorts = 1024;
        internal const int CleanPortRecycleDelayMs = 110;
        internal const int CleanPortCoolingWaitCapMs = 180;
        internal const int CleanPortSynFailCooldownMs = 30000;
        private const int ActiveCleanPrewarmWindowSec = 15;
        internal const int SiblingSpeculativeHeadStartMs = 120;
        private const int CleanPortBusyCooldownMs = 3000;
        private const int CleanPortLeaseSafetySec = 300;
        internal const int CleanPortWarmHeadStartMs = 260;
        internal const int CleanPortColdHeadStartMs = 480;

        private static readonly short[] Wave1Ttls = { 118, 120 };
        private static readonly short[] Wave2Ttls = { 118, 122 };
        private static readonly short[] Wave3Ttls = { 120, 119 };

        private sealed class CleanPortEntry
        {
            public ushort Port;
            public short Ttl;
            public long ExpiresTicks;
            public long LastUsedTicks;
            public int Wins;
            public int ConsecutiveStalls;
            public int ConsecutiveSynFails;
        }

        internal sealed class CleanPortLease
        {
            public long LeasedSw;
            public Func<bool> TryPreemptIfIdle;
        }

        private sealed class PooledTcpSocket
        {
            public Socket Sock;
            public short Ttl;
            public long ConnectRttMs;
            public long ConnectedTicks;
            public ushort BoundCleanPort;
            public CleanPortLease Lease;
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
            public int Evicted;
        }

        private sealed class WinningRecipe
        {
            public short Ttl;
            public long LastRttMs;
            public long ExpiresTicks;
            public uint SourceIp;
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
            public ushort LocalSrcPort;
            public bool UsedLeasedCleanPort;
            public CleanPortLease Lease;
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
            public long AppDataBytesCompleted;
            public int LastAppDataRecordLen;
            public int PostRealAppBytes;
            public int PostRealMaxRecLen;
            public bool Desynced;

            public bool HasIncompleteRecord
            {
                get { return !Desynced && (_rem > 0 || _hdrPos > 0); }
            }

            public void ResetPostAppData()
            {
                PostRealAppBytes = 0;
                PostRealMaxRecLen = 0;
            }

            public void Feed(byte[] buf, int off, int count)
            {
                Feed(buf, off, count, false);
            }

            public void Feed(byte[] buf, int off, int count, bool trackPost)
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
                        if (trackPost && _curType == 0x17 && _curLen > 80)
                        {
                            PostRealAppBytes += take;
                            if (_curLen > PostRealMaxRecLen)
                                PostRealMaxRecLen = _curLen;
                        }
                        if (_rem == 0)
                        {
                            LastCompleteType = _curType;
                            LastCompleteLen = _curLen;
                            RecordsCompleted++;
                            if (_curType == 0x17)
                            {
                                AppDataBytesCompleted += _curLen;
                                LastAppDataRecordLen = _curLen;
                            }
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
            public bool AbortServerOnClose;
            public bool IsLocalRtt;
            public bool AllowReusedH2PostWatch;
            public long ReusedLocalPostLimitMs;
            public long ExtPostLimitMs;
            public long InitialServerBytes;
            public long ServerBytes;
            public long LastServerRxSw;
            public long LastServerChunkBytes;
            public long LastClientChunkBytes;
            public long ClientFlightBytes;
            public long LastClientTxSw;
            public long PostReplyBytes;
            public long PostArmedSw;
            public long PostFirstArmedSw;
            public long IdleBlackholeArmedSw;
            public int PostWaiting;
            public readonly object TlsSync = new object();
            public TlsRecordTracker ServerTls;
            public int TlsMidRecord;
            public int TlsLastCompleteType;
            public int TlsLastCompleteLen;
            public int TlsRecordsCompleted;
            public int InitialTlsRecordsCompleted;
            public int PostRealAppBytes;
            public int PostRealMaxRecLen;
            public int TlsDesynced;
            public int ServerWriteBlocked;
            public int ClientClosed;
            public int RecipeConfirmed;
            public int CleanPortConfirmed;
            public int FlowProven;
            public int FirstClientPostSeen;
            public long ServerBytesAtFirstPost;
            public long ProvenFlightBytes;
            public Action WakeTimer;

            public bool IsFlowProven(long curSrvBytes)
            {
                if (Volatile.Read(ref FlowProven) != 0) return true;
                if (AllowReusedH2PostWatch) return false;
                long minAfterFirstPost = Volatile.Read(ref TlsDesynced) == 0 ? 2048L : 512L;
                return (Volatile.Read(ref FirstClientPostSeen) != 0 &&
                        curSrvBytes > Interlocked.Read(ref ServerBytesAtFirstPost) + minAfterFirstPost) ||
                       curSrvBytes > InitialServerBytes + PostFailoverEstablishedCutoffBytes;
            }

            public void ResetPostAppData()
            {
                if (ServerTls == null) return;
                lock (TlsSync)
                {
                    ServerTls.ResetPostAppData();
                    Volatile.Write(ref PostRealAppBytes, 0);
                    Volatile.Write(ref PostRealMaxRecLen, 0);
                }
            }

            public void FeedServerTls(byte[] buf, int off, int count)
            {
                FeedServerTls(buf, off, count, false);
            }

            public void FeedServerTls(byte[] buf, int off, int count, bool trackPost)
            {
                if (ServerTls == null || count <= 0 || Volatile.Read(ref TlsDesynced) != 0) return;
                lock (TlsSync)
                {
                    if (ServerTls.Desynced) { Volatile.Write(ref TlsDesynced, 1); return; }
                    ServerTls.Feed(buf, off, count, trackPost);
                    Volatile.Write(ref TlsDesynced, ServerTls.Desynced ? 1 : 0);
                    Volatile.Write(ref TlsMidRecord, ServerTls.HasIncompleteRecord ? 1 : 0);
                    Volatile.Write(ref TlsLastCompleteType, ServerTls.LastCompleteType);
                    Volatile.Write(ref TlsLastCompleteLen, ServerTls.LastCompleteLen);
                    Volatile.Write(ref TlsRecordsCompleted, ServerTls.RecordsCompleted);
                    if (trackPost)
                    {
                        Volatile.Write(ref PostRealAppBytes, ServerTls.PostRealAppBytes);
                        Volatile.Write(ref PostRealMaxRecLen, ServerTls.PostRealMaxRecLen);
                    }
                }
            }
        }

        private readonly NetPulseConfig _config;
        private readonly ConcurrentDictionary<ulong, NatTarget> _natByKey = new ConcurrentDictionary<ulong, NatTarget>();
        private readonly ConcurrentDictionary<ulong, int> _activePipesByNatKey = new ConcurrentDictionary<ulong, int>();
        private readonly ConcurrentDictionary<uint, int> _inFlightByIp = new ConcurrentDictionary<uint, int>();
        private readonly ConcurrentDictionary<uint, WinningRecipe> _winningRecipes = new ConcurrentDictionary<uint, WinningRecipe>();
        private readonly ConcurrentDictionary<uint, WinningRecipe> _winningRecipesBySlash24 = new ConcurrentDictionary<uint, WinningRecipe>();
        private readonly ConcurrentDictionary<uint, long> _postStallStrikeSw = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, int> _postStallStrikeCount = new ConcurrentDictionary<uint, int>();
        private readonly ConcurrentDictionary<uint, long> _extFastStallSwByIp = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, int> _extFastStallBurstByIp = new ConcurrentDictionary<uint, int>();
        private readonly ConcurrentDictionary<uint, long> _localRecentStallSw = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<ulong, long> _penalizedTtls = new ConcurrentDictionary<ulong, long>();
        private readonly ConcurrentDictionary<ulong, WarmTargetState> _warmTargets = new ConcurrentDictionary<ulong, WarmTargetState>();
        private readonly object _cleanPortsLock = new object();
        private IPAddress _cachedOutboundBindIp;
        private long _cachedOutboundBindIpSw;
        private readonly ConcurrentDictionary<uint, List<CleanPortEntry>> _cleanPortsByIp = new ConcurrentDictionary<uint, List<CleanPortEntry>>();
        private readonly ConcurrentDictionary<ulong, CleanPortLease> _leasedCleanPorts = new ConcurrentDictionary<ulong, CleanPortLease>();
        private readonly ConcurrentDictionary<ulong, long> _cleanPortBusyUntilSw = new ConcurrentDictionary<ulong, long>();
        private readonly ConcurrentDictionary<ulong, long> _badSrcPorts = new ConcurrentDictionary<ulong, long>();
        private readonly SemaphoreSlim _dialGate = new SemaphoreSlim(MaxConcurrentDials, MaxConcurrentDials);
        private readonly SemaphoreSlim _bgPoolDialGate = new SemaphoreSlim(MaxBgPoolConcurrentDials, MaxBgPoolConcurrentDials);
        private readonly object _lifecycleLock = new object();

        public Action<uint, ushort, short> OnCleanPortLearned;
        public Action<uint, ushort> OnCleanPortEvicted;

        private TcpListener _listener;
        private CancellationTokenSource _cts;
        private Timer _poolTimer;
        private GgcCleanPortRadar _radar;
        private volatile bool _running;
        private volatile bool _vpnSymbiosisPaused;
        private volatile bool _paused;
        internal bool IsPausedOrVpnSymbiosis { get { return !_running || _paused || _vpnSymbiosisPaused; } }
        private bool _disposed;
        private int _activeOps;
        private int _totalPooledSockets;
        private int _poolMaintRunning;
        private CancellationTokenSource _lastCts;
        private long _warmPoolHits;
        private long _cleanPortHits;
        private long _cleanPortLearned;
        private long _cleanPortBindFails;
        private long _cleanPortPreempts;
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
        public long CleanPortHits { get { return Interlocked.Read(ref _cleanPortHits); } }
        public long CleanPortLearned { get { return Interlocked.Read(ref _cleanPortLearned); } }
        public long CleanPortBindFails { get { return Interlocked.Read(ref _cleanPortBindFails); } }
        public long CleanPortPreempts { get { return Interlocked.Read(ref _cleanPortPreempts); } }
        public int CleanPortCount
        {
            get
            {
                long nowTicks = DateTime.UtcNow.Ticks;
                int total = 0;
                lock (_cleanPortsLock)
                {
                    foreach (var kv in _cleanPortsByIp)
                    {
                        var list = kv.Value;
                        if (list == null) continue;
                        for (int i = 0; i < list.Count; i++)
                        {
                            if (list[i].ExpiresTicks > nowTicks) total++;
                        }
                    }
                }
                return total;
            }
        }

        private static ulong MakeCleanPortKey(uint ipBe, ushort port)
        {
            return ((ulong)ipBe << 16) | port;
        }

        private static ushort TryGetLocalPort(Socket s)
        {
            if (s == null) return 0;
            try
            {
                var ep = s.LocalEndPoint as IPEndPoint;
                if (ep != null && ep.Port >= 1024 && ep.Port <= 65535)
                    return (ushort)ep.Port;
            }
            catch { }
            return 0;
        }

        private static bool IsBindConflict(SocketException ex)
        {
            return ex != null &&
                   (ex.SocketErrorCode == SocketError.AddressAlreadyInUse ||
                    ex.SocketErrorCode == SocketError.AccessDenied);
        }

        internal IPAddress ResolveOutboundBindIp(IPAddress dstAddr, bool forceRefresh = false)
        {
            if (dstAddr == null) return IPAddress.Any;
            if (IPAddress.IsLoopback(dstAddr)) return IPAddress.Loopback;
            long nowSw = Stopwatch.GetTimestamp();
            IPAddress cached = Volatile.Read(ref _cachedOutboundBindIp);
            if (!forceRefresh && cached != null && (nowSw - Interlocked.Read(ref _cachedOutboundBindIpSw)) < 15L * Stopwatch.Frequency)
                return cached;
            try
            {
                using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    probe.Connect(dstAddr, 443);
                    var lep = probe.LocalEndPoint as IPEndPoint;
                    if (lep != null && lep.Address != null &&
                        lep.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !IPAddress.Any.Equals(lep.Address))
                    {
                        Volatile.Write(ref _cachedOutboundBindIp, lep.Address);
                        Interlocked.Exchange(ref _cachedOutboundBindIpSw, nowSw);
                        return lep.Address;
                    }
                }
            }
            catch { }
            return forceRefresh ? IPAddress.Any : (cached ?? IPAddress.Any);
        }

        internal void BindSpecificLocalPort(Socket s, IPAddress dstAddr, ushort port)
        {
            IPAddress bindIp = ResolveOutboundBindIp(dstAddr, forceRefresh: false);
            try
            {
                s.Bind(new IPEndPoint(bindIp, port));
            }
            catch (SocketException sex)
            {
                if (sex.SocketErrorCode == SocketError.AddressNotAvailable && !IPAddress.Any.Equals(bindIp))
                {
                    Volatile.Write(ref _cachedOutboundBindIp, null);
                    Interlocked.Exchange(ref _cachedOutboundBindIpSw, 0L);
                    IPAddress freshIp = ResolveOutboundBindIp(dstAddr, forceRefresh: true);
                    s.Bind(new IPEndPoint(freshIp, port));
                }
                else
                {
                    throw;
                }
            }
        }

        private static short NormalizeGgcTtl(short ttl)
        {
            return (ttl == 118 || ttl == 119 || ttl == 120 || ttl == 122) ? ttl : (short)118;
        }

        internal bool IsBadSrcPort(uint targetIpBe, ushort port, long nowTicks)
        {
            if (targetIpBe == 0 || port < 1024) return false;
            long exp;
            return _badSrcPorts.TryGetValue(MakeCleanPortKey(targetIpBe, port), out exp) && exp > nowTicks;
        }

        internal void MarkBadSrcPort(uint targetIpBe, ushort port)
        {
            if (targetIpBe == 0 || port < 1024) return;
            long nowTicks = DateTime.UtcNow.Ticks;
            if (_badSrcPorts.Count >= MaxBadSrcPorts)
            {
                foreach (var kv in _badSrcPorts)
                {
                    if (kv.Value <= nowTicks)
                    {
                        long ig;
                        _badSrcPorts.TryRemove(kv.Key, out ig);
                    }
                }
                if (_badSrcPorts.Count >= MaxBadSrcPorts)
                {
                    int dropped = 0;
                    foreach (var kv in _badSrcPorts)
                    {
                        long ig;
                        if (_badSrcPorts.TryRemove(kv.Key, out ig) && ++dropped >= MaxBadSrcPorts / 4)
                            break;
                    }
                }
            }
            _badSrcPorts[MakeCleanPortKey(targetIpBe, port)] = nowTicks + TimeSpan.FromMinutes(BadSrcPortTtlMinutes).Ticks;
        }

        internal bool RecordCleanSrcPort(uint targetIpBe, ushort port, short winTtl, bool notifyPersistence = true, int initialWins = 1)
        {
            if (targetIpBe == 0 || port < 1024 || IpUtil.IsPrivateOrLoopback(targetIpBe)) return false;
            short normTtl = NormalizeGgcTtl(winTtl);
            ulong portKey = MakeCleanPortKey(targetIpBe, port);
            long igBad;
            _badSrcPorts.TryRemove(portKey, out igBad);
            long igBusy;
            _cleanPortBusyUntilSw.TryRemove(portKey, out igBusy);

            long nowTicks = DateTime.UtcNow.Ticks;
            long expTicks = nowTicks + TimeSpan.FromMinutes(CleanPortTtlMinutes).Ticks;
            bool newlyAdded = false;

            lock (_cleanPortsLock)
            {
                if (_cleanPortsByIp.Count >= MaxCleanPortIps && !_cleanPortsByIp.ContainsKey(targetIpBe))
                {
                    uint victimIp = 0;
                    long oldestTick = long.MaxValue;
                    var emptyIps = new List<uint>();
                    foreach (var kv in _cleanPortsByIp)
                    {
                        var l = kv.Value;
                        if (l == null || l.Count == 0) { emptyIps.Add(kv.Key); continue; }
                        long ipNewest = 0;
                        for (int i = l.Count - 1; i >= 0; i--)
                        {
                            if (l[i].ExpiresTicks <= nowTicks) { l.RemoveAt(i); continue; }
                            if (l[i].LastUsedTicks > ipNewest) ipNewest = l[i].LastUsedTicks;
                        }
                        if (l.Count == 0) { emptyIps.Add(kv.Key); continue; }
                        if (ipNewest < oldestTick) { oldestTick = ipNewest; victimIp = kv.Key; }
                    }
                    for (int i = 0; i < emptyIps.Count; i++)
                    {
                        List<CleanPortEntry> igL;
                        _cleanPortsByIp.TryRemove(emptyIps[i], out igL);
                    }
                    if (_cleanPortsByIp.Count >= MaxCleanPortIps && victimIp != 0)
                    {
                        List<CleanPortEntry> igL;
                        _cleanPortsByIp.TryRemove(victimIp, out igL);
                    }
                }

                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null)
                {
                    list = new List<CleanPortEntry>(MaxCleanPortsPerIp);
                    _cleanPortsByIp[targetIpBe] = list;
                }
                for (int i = list.Count - 1; i >= 0; i--)
                {
                    if (list[i].ExpiresTicks <= nowTicks)
                        list.RemoveAt(i);
                }

                CleanPortEntry existing = null;
                for (int i = 0; i < list.Count; i++)
                {
                    if (list[i].Port == port) { existing = list[i]; break; }
                }

                if (existing != null)
                {
                    existing.Ttl = normTtl;
                    existing.ExpiresTicks = expTicks;
                    existing.LastUsedTicks = nowTicks;
                    existing.ConsecutiveStalls = 0;
                    existing.ConsecutiveSynFails = 0;
                    existing.Wins = Math.Min(1000000, Math.Max(existing.Wins + 1, initialWins));
                }
                else
                {
                    list.Add(new CleanPortEntry
                    {
                        Port = port,
                        Ttl = normTtl,
                        ExpiresTicks = expTicks,
                        LastUsedTicks = nowTicks,
                        Wins = Math.Max(1, initialWins)
                    });
                    newlyAdded = true;
                    Interlocked.Increment(ref _cleanPortLearned);
                }

                list.Sort((a, b) =>
                {
                    int cmp = b.Wins.CompareTo(a.Wins);
                    if (cmp != 0) return cmp;
                    return b.LastUsedTicks.CompareTo(a.LastUsedTicks);
                });
                if (list.Count > MaxCleanPortsPerIp)
                    list.RemoveRange(MaxCleanPortsPerIp, list.Count - MaxCleanPortsPerIp);
            }

            if (newlyAdded && notifyPersistence)
            {
                Action<uint, ushort, short> cb = OnCleanPortLearned;
                if (cb != null) { try { cb(targetIpBe, port, normTtl); } catch { } }
            }
            return newlyAdded;
        }

        internal void RecordCleanPortSynSuccess(uint targetIpBe, ushort port)
        {
            if (targetIpBe == 0 || port < 1024) return;
            long expTicks = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(CleanPortTtlMinutes).Ticks;
            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null)
                    return;
                for (int i = 0; i < list.Count; i++)
                {
                    if (list[i].Port == port)
                    {
                        list[i].ConsecutiveSynFails = 0;
                        if (list[i].ExpiresTicks < expTicks)
                            list[i].ExpiresTicks = expTicks;
                        return;
                    }
                }
            }
        }

        internal void SetCleanPortExpiryForTest(uint targetIpBe, ushort port, long expiresTicks)
        {
            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null)
                    return;
                for (int i = 0; i < list.Count; i++)
                {
                    if (list[i].Port == port)
                    {
                        list[i].ExpiresTicks = expiresTicks;
                        return;
                    }
                }
            }
        }

        internal long GetCleanPortExpiryForTest(uint targetIpBe, ushort port)
        {
            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null)
                    return 0;
                for (int i = 0; i < list.Count; i++)
                {
                    if (list[i].Port == port) return list[i].ExpiresTicks;
                }
            }
            return 0;
        }

        internal bool RecordCleanPortSynFailAndShouldEvict(uint targetIpBe, ushort port, bool hardTimeout = false)
        {
            if (targetIpBe == 0 || port < 1024) return false;
            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null)
                    return true;
                for (int i = 0; i < list.Count; i++)
                {
                    CleanPortEntry entry = list[i];
                    if (entry.Port == port)
                    {
                        entry.ConsecutiveSynFails++;
                        return hardTimeout || entry.ConsecutiveSynFails >= 2;
                    }
                }
            }
            return true;
        }

        internal List<Tuple<uint, ushort, short>> GetSnapshotOfCleanPorts()
        {
            long nowTicks = DateTime.UtcNow.Ticks;
            var snap = new List<Tuple<uint, ushort, short>>();
            lock (_cleanPortsLock)
            {
                foreach (var kv in _cleanPortsByIp)
                {
                    var list = kv.Value;
                    if (list == null) continue;
                    for (int i = 0; i < list.Count; i++)
                    {
                        CleanPortEntry entry = list[i];
                        if (entry.ExpiresTicks > nowTicks && entry.Port >= 1024)
                            snap.Add(Tuple.Create(kv.Key, entry.Port, NormalizeGgcTtl(entry.Ttl)));
                    }
                }
            }
            return snap;
        }

        internal bool RecordCleanPortStallAndShouldEvict(uint targetIpBe, ushort port)
        {
            if (targetIpBe == 0 || port < 1024) return false;
            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null)
                    return true;
                for (int i = 0; i < list.Count; i++)
                {
                    CleanPortEntry entry = list[i];
                    if (entry.Port == port)
                    {
                        entry.ConsecutiveStalls++;
                        if (entry.Wins >= 2 && entry.ConsecutiveStalls < 2)
                            return false;
                        return true;
                    }
                }
            }
            return true;
        }

        internal bool EvictCleanSrcPort(uint targetIpBe, ushort port, bool notifyPersistence = true)
        {
            if (targetIpBe == 0 || port < 1024) return false;
            MarkBadSrcPort(targetIpBe, port);
            long igBusy;
            _cleanPortBusyUntilSw.TryRemove(MakeCleanPortKey(targetIpBe, port), out igBusy);
            bool removed = false;
            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (_cleanPortsByIp.TryGetValue(targetIpBe, out list) && list != null)
                {
                    for (int i = list.Count - 1; i >= 0; i--)
                    {
                        if (list[i].Port == port)
                        {
                            list.RemoveAt(i);
                            removed = true;
                        }
                    }
                    if (list.Count == 0)
                    {
                        List<CleanPortEntry> igL;
                        _cleanPortsByIp.TryRemove(targetIpBe, out igL);
                    }
                }
            }
            if (removed && notifyPersistence)
            {
                Action<uint, ushort> cb = OnCleanPortEvicted;
                if (cb != null) { try { cb(targetIpBe, port); } catch { } }
                GgcCleanPortRadar radar = _radar;
                if (radar != null && CountLiveCleanPortsForIp(targetIpBe) < 2)
                {
                    try { radar.NotifyIpNeedsReplenish(targetIpBe); } catch { }
                }
            }
            return removed;
        }

        internal bool TryLeaseCleanSrcPort(uint targetIpBe, out ushort port, out short preferredTtl)
        {
            CleanPortLease igLease;
            return TryLeaseCleanSrcPort(targetIpBe, out port, out preferredTtl, out igLease);
        }

        internal bool TryLeaseCleanSrcPort(uint targetIpBe, out ushort port, out short preferredTtl, out CleanPortLease lease)
        {
            port = 0;
            preferredTtl = 118;
            lease = null;
            if (targetIpBe == 0) return false;
            long nowTicks = DateTime.UtcNow.Ticks;
            long nowSw = Stopwatch.GetTimestamp();
            long leaseSafetyTicks = CleanPortLeaseSafetySec * Stopwatch.Frequency;

            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null || list.Count == 0)
                    return false;
                for (int i = list.Count - 1; i >= 0; i--)
                {
                    if (list[i].ExpiresTicks <= nowTicks)
                        list.RemoveAt(i);
                }
                if (list.Count == 0)
                {
                    List<CleanPortEntry> igL;
                    _cleanPortsByIp.TryRemove(targetIpBe, out igL);
                    return false;
                }
                for (int i = 0; i < list.Count; i++)
                {
                    CleanPortEntry entry = list[i];
                    if (IsBadSrcPort(targetIpBe, entry.Port, nowTicks)) continue;
                    ulong key = MakeCleanPortKey(targetIpBe, entry.Port);
                    long busyUntilSw;
                    if (_cleanPortBusyUntilSw.TryGetValue(key, out busyUntilSw))
                    {
                        if (busyUntilSw > nowSw) continue;
                        long igBusy;
                        _cleanPortBusyUntilSw.TryRemove(key, out igBusy);
                    }
                    var newLease = new CleanPortLease { LeasedSw = nowSw };
                    CleanPortLease existingLease;
                    if (_leasedCleanPorts.TryGetValue(key, out existingLease))
                    {
                        if (existingLease != null && (nowSw - existingLease.LeasedSw) >= leaseSafetyTicks &&
                            _leasedCleanPorts.TryUpdate(key, newLease, existingLease))
                        {
                            // reclaimed expired lease
                        }
                        else
                        {
                            continue;
                        }
                    }
                    else if (!_leasedCleanPorts.TryAdd(key, newLease))
                    {
                        continue;
                    }
                    port = entry.Port;
                    preferredTtl = NormalizeGgcTtl(entry.Ttl);
                    lease = newLease;
                    entry.LastUsedTicks = nowTicks;
                    return true;
                }
            }
            return false;
        }

        internal bool TryLeaseCoolingCleanSrcPort(uint targetIpBe, out ushort port, out short preferredTtl, out CleanPortLease lease, out int waitMs)
        {
            port = 0;
            preferredTtl = 118;
            lease = null;
            waitMs = 0;
            if (targetIpBe == 0) return false;
            long nowTicks = DateTime.UtcNow.Ticks;
            long nowSw = Stopwatch.GetTimestamp();
            long leaseSafetyTicks = CleanPortLeaseSafetySec * Stopwatch.Frequency;

            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null || list.Count == 0)
                    return false;
                for (int i = list.Count - 1; i >= 0; i--)
                {
                    if (list[i].ExpiresTicks <= nowTicks)
                        list.RemoveAt(i);
                }
                if (list.Count == 0)
                {
                    List<CleanPortEntry> igL;
                    _cleanPortsByIp.TryRemove(targetIpBe, out igL);
                    return false;
                }

                var candidates = new List<KeyValuePair<CleanPortEntry, long>>(list.Count);
                for (int i = 0; i < list.Count; i++)
                {
                    CleanPortEntry entry = list[i];
                    if (IsBadSrcPort(targetIpBe, entry.Port, nowTicks)) continue;
                    ulong key = MakeCleanPortKey(targetIpBe, entry.Port);
                    long busyUntilSw;
                    if (!_cleanPortBusyUntilSw.TryGetValue(key, out busyUntilSw)) continue;
                    long remTicks = busyUntilSw - nowSw;
                    if (remTicks <= 0) continue;
                    long remMs = (remTicks * 1000L + Stopwatch.Frequency - 1L) / Stopwatch.Frequency;
                    if (remMs > CleanPortCoolingWaitCapMs) continue;
                    CleanPortLease existingLease;
                    if (_leasedCleanPorts.TryGetValue(key, out existingLease) &&
                        (existingLease == null || (nowSw - existingLease.LeasedSw) < leaseSafetyTicks))
                        continue;
                    candidates.Add(new KeyValuePair<CleanPortEntry, long>(entry, remMs));
                }

                if (candidates.Count == 0) return false;
                candidates.Sort((a, b) =>
                {
                    int cmp = a.Value.CompareTo(b.Value);
                    if (cmp != 0) return cmp;
                    int wc = b.Key.Wins.CompareTo(a.Key.Wins);
                    if (wc != 0) return wc;
                    return b.Key.LastUsedTicks.CompareTo(a.Key.LastUsedTicks);
                });

                for (int i = 0; i < candidates.Count; i++)
                {
                    CleanPortEntry entry = candidates[i].Key;
                    long remMs = candidates[i].Value;
                    ulong key = MakeCleanPortKey(targetIpBe, entry.Port);
                    var newLease = new CleanPortLease { LeasedSw = nowSw };
                    CleanPortLease existingLease;
                    if (_leasedCleanPorts.TryGetValue(key, out existingLease))
                    {
                        if (existingLease != null && (nowSw - existingLease.LeasedSw) >= leaseSafetyTicks &&
                            _leasedCleanPorts.TryUpdate(key, newLease, existingLease))
                        {
                            // reclaimed expired lease
                        }
                        else
                        {
                            continue;
                        }
                    }
                    else if (!_leasedCleanPorts.TryAdd(key, newLease))
                    {
                        continue;
                    }
                    long igBusy;
                    _cleanPortBusyUntilSw.TryRemove(key, out igBusy);
                    port = entry.Port;
                    preferredTtl = NormalizeGgcTtl(entry.Ttl);
                    lease = newLease;
                    waitMs = Math.Max(5, (int)remMs + 5);
                    entry.LastUsedTicks = nowTicks;
                    return true;
                }
            }
            return false;
        }

        internal bool TryClaimExistingPortLease(uint targetIpBe, ushort port, out CleanPortLease lease)
        {
            lease = null;
            if (targetIpBe == 0 || port < 1024) return false;
            var candidate = new CleanPortLease { LeasedSw = Stopwatch.GetTimestamp() };
            if (!_leasedCleanPorts.TryAdd(MakeCleanPortKey(targetIpBe, port), candidate))
                return false;
            lease = candidate;
            return true;
        }

        internal bool TryPreemptIdleCleanPort(uint targetIpBe, out ushort port, out short preferredTtl, out CleanPortLease newLease)
        {
            port = 0;
            preferredTtl = 118;
            newLease = null;
            if (targetIpBe == 0) return false;
            long nowTicks = DateTime.UtcNow.Ticks;
            List<CleanPortEntry> snapshot = null;
            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null || list.Count == 0)
                    return false;
                snapshot = new List<CleanPortEntry>(list.Count);
                for (int i = 0; i < list.Count; i++)
                {
                    CleanPortEntry e = list[i];
                    if (e.ExpiresTicks > nowTicks && !IsBadSrcPort(targetIpBe, e.Port, nowTicks))
                        snapshot.Add(new CleanPortEntry { Port = e.Port, Ttl = e.Ttl, Wins = e.Wins, LastUsedTicks = e.LastUsedTicks, ExpiresTicks = e.ExpiresTicks });
                }
            }
            if (snapshot == null || snapshot.Count == 0) return false;

            for (int i = 0; i < snapshot.Count; i++)
            {
                CleanPortEntry entry = snapshot[i];
                ulong key = MakeCleanPortKey(targetIpBe, entry.Port);
                CleanPortLease curLease;
                if (!_leasedCleanPorts.TryGetValue(key, out curLease) || curLease == null)
                    continue;
                Func<bool> preemptFn = curLease.TryPreemptIfIdle;
                if (preemptFn == null) continue;
                bool preempted;
                try { preempted = preemptFn(); }
                catch { preempted = false; }
                if (!preempted) continue;

                var nextLease = new CleanPortLease { LeasedSw = Stopwatch.GetTimestamp() };
                bool acquired = _leasedCleanPorts.TryUpdate(key, nextLease, curLease);
                if (!acquired)
                    acquired = _leasedCleanPorts.TryAdd(key, nextLease);
                if (!acquired) continue;

                long igBusy;
                _cleanPortBusyUntilSw.TryRemove(key, out igBusy);
                Interlocked.Increment(ref _cleanPortPreempts);
                port = entry.Port;
                preferredTtl = NormalizeGgcTtl(entry.Ttl);
                newLease = nextLease;
                return true;
            }
            return false;
        }

        internal struct CleanPortAcquisition
        {
            public ushort Port;
            public short Ttl;
            public CleanPortLease Lease;
            public int WaitMs;
        }

        internal async Task<CleanPortAcquisition> TryAcquireCleanPortForRaceAsync(uint targetIpBe, CancellationToken ct)
        {
            ushort port;
            short ttl;
            CleanPortLease lease;
            int waitMs;
            if (TryLeaseCleanSrcPort(targetIpBe, out port, out ttl, out lease))
                return new CleanPortAcquisition { Port = port, Ttl = ttl, Lease = lease, WaitMs = 0 };
            if (TryLeaseCoolingCleanSrcPort(targetIpBe, out port, out ttl, out lease, out waitMs))
                return new CleanPortAcquisition { Port = port, Ttl = ttl, Lease = lease, WaitMs = waitMs };
            if (TryPreemptIdleCleanPort(targetIpBe, out port, out ttl, out lease))
                return new CleanPortAcquisition { Port = port, Ttl = ttl, Lease = lease, WaitMs = CleanPortRecycleDelayMs + 10 };
            if (CountLiveCleanPortsForIp(targetIpBe) > 0)
            {
                for (int w = 0; w < 2 && !ct.IsCancellationRequested; w++)
                {
                    try { await Task.Delay(15, ct).ConfigureAwait(false); }
                    catch { break; }
                    if (ct.IsCancellationRequested) break;
                    if (TryLeaseCleanSrcPort(targetIpBe, out port, out ttl, out lease))
                        return new CleanPortAcquisition { Port = port, Ttl = ttl, Lease = lease, WaitMs = 0 };
                    if (TryLeaseCoolingCleanSrcPort(targetIpBe, out port, out ttl, out lease, out waitMs))
                        return new CleanPortAcquisition { Port = port, Ttl = ttl, Lease = lease, WaitMs = waitMs };
                }
            }
            return default(CleanPortAcquisition);
        }

        internal void ApplyCleanPortRecycleCooldown(uint targetIpBe, ushort port)
        {
            if (targetIpBe == 0 || port < 1024) return;
            ulong key = MakeCleanPortKey(targetIpBe, port);
            _cleanPortBusyUntilSw[key] = Stopwatch.GetTimestamp() + (CleanPortRecycleDelayMs * Stopwatch.Frequency / 1000L);
        }

        internal void ReleaseCleanSrcPort(uint targetIpBe, ushort port, bool stalled, bool addressInUse, bool applyRecycleDelay = true, CleanPortLease expectedLease = null, int customCooldownMs = 0)
        {
            if (targetIpBe == 0 || port < 1024) return;
            ulong key = MakeCleanPortKey(targetIpBe, port);
            bool removed;
            if (expectedLease != null)
            {
                removed = ((ICollection<KeyValuePair<ulong, CleanPortLease>>)_leasedCleanPorts)
                    .Remove(new KeyValuePair<ulong, CleanPortLease>(key, expectedLease));
            }
            else
            {
                CleanPortLease igLease;
                removed = _leasedCleanPorts.TryRemove(key, out igLease);
            }
            if (stalled)
            {
                EvictCleanSrcPort(targetIpBe, port, notifyPersistence: true);
            }
            else if (removed || expectedLease == null)
            {
                if (customCooldownMs > 0)
                    _cleanPortBusyUntilSw[key] = Stopwatch.GetTimestamp() + (customCooldownMs * Stopwatch.Frequency / 1000L);
                else if (addressInUse)
                    _cleanPortBusyUntilSw[key] = Stopwatch.GetTimestamp() + (CleanPortBusyCooldownMs * Stopwatch.Frequency / 1000L);
                else if (applyRecycleDelay)
                    _cleanPortBusyUntilSw[key] = Stopwatch.GetTimestamp() + (CleanPortRecycleDelayMs * Stopwatch.Frequency / 1000L);
            }
        }

        internal ushort[] GetSiblingSpeculativePorts(uint targetIpBe)
        {
            if (targetIpBe == 0) return new ushort[0];
            uint targetS24 = IpUtil.Slash24(targetIpBe);
            if (targetS24 == 0) return new ushort[0];
            long nowTicks = DateTime.UtcNow.Ticks;
            long nowSw = Stopwatch.GetTimestamp();
            uint bestSibIp = 0;
            ushort bestPort = 0;
            int bestWins = -1;
            long bestLastUsed = -1;

            lock (_cleanPortsLock)
            {
                foreach (var kv in _cleanPortsByIp)
                {
                    if (kv.Key == 0 || kv.Key == targetIpBe || IpUtil.Slash24(kv.Key) != targetS24)
                        continue;
                    var list = kv.Value;
                    if (list == null) continue;
                    for (int i = 0; i < list.Count; i++)
                    {
                        CleanPortEntry entry = list[i];
                        if (entry.ExpiresTicks <= nowTicks || entry.Port < 1024) continue;
                        if (entry.Wins > bestWins || (entry.Wins == bestWins && entry.LastUsedTicks > bestLastUsed))
                        {
                            bestWins = entry.Wins;
                            bestLastUsed = entry.LastUsedTicks;
                            bestSibIp = kv.Key;
                            bestPort = entry.Port;
                        }
                    }
                }
            }

            if (bestSibIp == 0 || bestPort < 1024) return new ushort[0];
            uint xorByte = (bestSibIp ^ targetIpBe) & 0xFFu;
            ushort[] raw =
            {
                (ushort)(bestPort ^ xorByte),
                (ushort)(bestPort ^ (xorByte << 8))
            };
            var res = new List<ushort>(2);
            for (int i = 0; i < raw.Length; i++)
            {
                ushort cand = raw[i];
                if (cand < 1024 || res.Contains(cand)) continue;
                if (IsBadSrcPort(targetIpBe, cand, nowTicks)) continue;
                ulong key = MakeCleanPortKey(targetIpBe, cand);
                if (_leasedCleanPorts.ContainsKey(key)) continue;
                long busyUntilSw;
                if (_cleanPortBusyUntilSw.TryGetValue(key, out busyUntilSw) && busyUntilSw > nowSw) continue;
                res.Add(cand);
            }
            return res.ToArray();
        }

        private struct SiblingCleanItem
        {
            public uint IpBe;
            public ushort Port;
            public int Wins;
            public long LastUsedTicks;
        }

        internal ushort[] GetEnhancedSiblingCandidates(uint targetIpBe)
        {
            if (targetIpBe == 0) return new ushort[0];
            uint targetS24 = IpUtil.Slash24(targetIpBe);
            if (targetS24 == 0) return new ushort[0];
            long nowTicks = DateTime.UtcNow.Ticks;
            long nowSw = Stopwatch.GetTimestamp();
            var sibs = new List<SiblingCleanItem>(8);

            lock (_cleanPortsLock)
            {
                foreach (var kv in _cleanPortsByIp)
                {
                    if (kv.Key == 0 || kv.Key == targetIpBe || IpUtil.Slash24(kv.Key) != targetS24)
                        continue;
                    var list = kv.Value;
                    if (list == null) continue;
                    for (int i = 0; i < list.Count; i++)
                    {
                        CleanPortEntry entry = list[i];
                        if (entry.ExpiresTicks <= nowTicks || entry.Port < 1024) continue;
                        sibs.Add(new SiblingCleanItem
                        {
                            IpBe = kv.Key,
                            Port = entry.Port,
                            Wins = entry.Wins,
                            LastUsedTicks = entry.LastUsedTicks
                        });
                    }
                }
            }

            if (sibs.Count == 0) return new ushort[0];
            sibs.Sort((a, b) =>
            {
                int wc = b.Wins.CompareTo(a.Wins);
                if (wc != 0) return wc;
                return b.LastUsedTicks.CompareTo(a.LastUsedTicks);
            });

            var res = new List<ushort>(4);
            for (int pass = 0; pass < 3 && res.Count < 4; pass++)
            {
                for (int i = 0; i < sibs.Count && res.Count < 4; i++)
                {
                    SiblingCleanItem s = sibs[i];
                    uint xorByte = (s.IpBe ^ targetIpBe) & 0xFFu;
                    ushort cand;
                    if (pass == 0) cand = s.Port;
                    else if (pass == 1) cand = (ushort)(s.Port ^ xorByte);
                    else cand = (ushort)(s.Port ^ (xorByte << 8));

                    if (cand < 1024 || res.Contains(cand)) continue;
                    if (IsBadSrcPort(targetIpBe, cand, nowTicks)) continue;
                    ulong key = MakeCleanPortKey(targetIpBe, cand);
                    if (_leasedCleanPorts.ContainsKey(key)) continue;
                    long busyUntilSw;
                    if (_cleanPortBusyUntilSw.TryGetValue(key, out busyUntilSw) && busyUntilSw > nowSw) continue;
                    res.Add(cand);
                }
            }
            return res.ToArray();
        }

        internal int CountLiveCleanPortsForIp(uint targetIpBe)
        {
            if (targetIpBe == 0) return 0;
            long nowTicks = DateTime.UtcNow.Ticks;
            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null) return 0;
                int cnt = 0;
                for (int i = 0; i < list.Count; i++)
                {
                    if (list[i].ExpiresTicks > nowTicks && !IsBadSrcPort(targetIpBe, list[i].Port, nowTicks))
                        cnt++;
                }
                return cnt;
            }
        }

        private static bool HasWarmCleanSocket(WarmTargetState st)
        {
            if (st == null) return false;
            foreach (PooledTcpSocket p in st.Stack)
            {
                if (p != null && p.BoundCleanPort != 0)
                    return true;
            }
            return false;
        }

        public void SeedCleanSrcPorts(IEnumerable<string> entries)
        {
            if (entries == null) return;
            var hintedIps = new HashSet<uint>();
            foreach (string raw in entries)
            {
                uint ipBe;
                ushort port;
                short ttl;
                if (!StrategyBandit.TryParseCleanGgcPortEntry(raw, out ipBe, out port, out ttl))
                    continue;
                RecordCleanSrcPort(ipBe, port, ttl, notifyPersistence: false);
                if (hintedIps.Count < 4 && hintedIps.Add(ipBe))
                    HintWarmTarget(ipBe, 443);
            }
        }

        internal int CleanPortCountForIpForTest(uint targetIpBe)
        {
            long nowTicks = DateTime.UtcNow.Ticks;
            lock (_cleanPortsLock)
            {
                List<CleanPortEntry> list;
                if (!_cleanPortsByIp.TryGetValue(targetIpBe, out list) || list == null) return 0;
                int cnt = 0;
                for (int i = 0; i < list.Count; i++)
                {
                    if (list[i].ExpiresTicks > nowTicks) cnt++;
                }
                return cnt;
            }
        }

        internal bool IsCleanPortLeasedForTest(uint targetIpBe, ushort port)
        {
            return _leasedCleanPorts.ContainsKey(MakeCleanPortKey(targetIpBe, port));
        }

        internal void SeedWarmCleanSocketForTest(uint ipBe, ushort port, Socket sock, short ttl, long connectRttMs, ushort boundCleanPort)
        {
            ulong key = MakeWarmKey(ipBe, port);
            var st = _warmTargets.GetOrAdd(key, new WarmTargetState { IpBe = ipBe, Port = port, IsPinned = false, IsGgc = ttl > 0, LastUsedTicks = DateTime.UtcNow.Ticks });
            CleanPortLease seededLease = null;
            if (boundCleanPort >= 1024)
                TryClaimExistingPortLease(ipBe, boundCleanPort, out seededLease);
            st.Stack.Push(new PooledTcpSocket
            {
                Sock = sock,
                Ttl = ttl,
                ConnectRttMs = connectRttMs,
                ConnectedTicks = DateTime.UtcNow.Ticks,
                BoundCleanPort = boundCleanPort,
                Lease = seededLease
            });
            Interlocked.Increment(ref _totalPooledSockets);
        }

        internal bool TryCheckoutWarmWithCleanPortForTest(uint ipBe, ushort port, short preferredTtl, out Socket sock, out long preservedRttMs, out ushort boundCleanPort)
        {
            sock = null;
            preservedRttMs = 0;
            boundCleanPort = 0;
            PooledTcpSocket p = TryCheckoutWarmSocket(ipBe, port, preferredTtl);
            if (p == null) return false;
            sock = p.Sock;
            preservedRttMs = p.ConnectRttMs;
            boundCleanPort = p.BoundCleanPort;
            return true;
        }

        private void ClosePooledSocket(uint ipBe, PooledTcpSocket p)
        {
            if (p == null) return;
            if (p.BoundCleanPort != 0)
            {
                AbortWithRst(p.Sock);
                ReleaseCleanSrcPort(ipBe, p.BoundCleanPort, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: p.Lease);
            }
            else if (p.Sock != null)
            {
                try { p.Sock.Close(); } catch { }
            }
        }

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
                {
                    Interlocked.Exchange(ref evicted.Evicted, 1);
                    DrainTargetStack(evicted);
                }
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
            ulong oldestPinnedKey = 0;
            long oldestPinnedTicks = long.MaxValue;
            foreach (var kv in _warmTargets)
            {
                if (kv.Value != null && kv.Value.IsPinned)
                {
                    pinnedCount++;
                    long lu = Interlocked.Read(ref kv.Value.LastUsedTicks);
                    if (lu < oldestPinnedTicks) { oldestPinnedTicks = lu; oldestPinnedKey = kv.Key; }
                }
            }
            if (pinnedCount >= MaxPinnedWarmIps && oldestPinnedKey != 0)
            {
                WarmTargetState evictedPinned;
                if (_warmTargets.TryRemove(oldestPinnedKey, out evictedPinned) && evictedPinned != null)
                {
                    Interlocked.Exchange(ref evictedPinned.Evicted, 1);
                    DrainTargetStack(evictedPinned);
                }
            }
            st = _warmTargets.GetOrAdd(key, new WarmTargetState { IpBe = ipBe, Port = port, IsPinned = true, IsGgc = isGgc, LastUsedTicks = now });
            st.IsPinned = true;
            st.IsGgc = isGgc;
            Interlocked.Exchange(ref st.Evicted, 0);
            Interlocked.Exchange(ref st.LastUsedTicks, now);
            if (_running && !_vpnSymbiosisPaused && !_paused)
                TryReplenishTarget(st, _cts != null ? _cts.Token : CancellationToken.None);
        }

        public void DrainWarmPool()
        {
            Volatile.Write(ref _cachedOutboundBindIp, null);
            Interlocked.Exchange(ref _cachedOutboundBindIpSw, 0L);
            foreach (var kv in _warmTargets)
            {
                if (kv.Value != null)
                    DrainTargetStack(kv.Value);
            }
        }

        private void DrainTargetStack(WarmTargetState st)
        {
            PooledTcpSocket item;
            while (st.Stack.TryPop(out item))
            {
                ClosePooledSocket(st.IpBe, item);
                Interlocked.Decrement(ref _totalPooledSockets);
            }
        }

        private int TargetCountFor(WarmTargetState st, long nowTicks)
        {
            return st.IsPinned ? (st.IsGgc ? PoolPinnedGgcTarget : PoolPinnedTarget) : PoolPerIpTarget;
        }

        internal void MaintainWarmPoolForTest()
        {
            bool prevRunning = _running;
            CancellationTokenSource prevCts = _cts;
            bool createdCts = false;
            try
            {
                if (prevCts == null)
                {
                    _cts = new CancellationTokenSource();
                    createdCts = true;
                }
                _running = true;
                MaintainWarmPool();
            }
            finally
            {
                _running = prevRunning;
                if (createdCts)
                {
                    CancellationTokenSource tmp = _cts;
                    _cts = prevCts;
                    try { tmp.Dispose(); } catch { }
                }
            }
        }

        internal void SetWarmTargetLastUsedForTest(uint ipBe, ushort port, long ticks)
        {
            WarmTargetState st;
            if (_warmTargets.TryGetValue(MakeWarmKey(ipBe, port), out st) && st != null)
                Interlocked.Exchange(ref st.LastUsedTicks, ticks);
        }

        internal int WarmTargetCountForTest { get { return _warmTargets.Count; } }
        internal int TotalPooledSocketsForTest { get { return Volatile.Read(ref _totalPooledSockets); } }

        private void MaintainWarmPool()
        {
            if (!_running || _disposed || _vpnSymbiosisPaused || _paused) return;
            if (Interlocked.CompareExchange(ref _poolMaintRunning, 1, 0) != 0) return;
            try
            {
                var cts = _cts;
                if (cts == null || cts.IsCancellationRequested) return;
                long nowTicks = DateTime.UtcNow.Ticks;
                long nowSw = Stopwatch.GetTimestamp();
                long activeCutoff = nowTicks - TimeSpan.FromSeconds(ActiveTargetTtlSec).Ticks;
                bool gameActive = GameActivityMonitor.IsGameActive;

                foreach (var pk in _penalizedTtls)
                {
                    if (pk.Value < nowTicks) { long ig; _penalizedTtls.TryRemove(pk.Key, out ig); }
                }
                foreach (var rk in _winningRecipes)
                {
                    if (rk.Value == null || rk.Value.ExpiresTicks < nowTicks)
                    { WinningRecipe ig; _winningRecipes.TryRemove(rk.Key, out ig); }
                }
                foreach (var rk in _winningRecipesBySlash24)
                {
                    if (rk.Value == null || rk.Value.ExpiresTicks < nowTicks)
                    { WinningRecipe ig; _winningRecipesBySlash24.TryRemove(rk.Key, out ig); }
                }
                foreach (var sk in _postStallStrikeSw)
                {
                    if (sk.Value <= 0 || ((nowSw - sk.Value) * 1000L / Stopwatch.Frequency) > 60000L)
                    {
                        long ig; _postStallStrikeSw.TryRemove(sk.Key, out ig);
                        int igCnt; _postStallStrikeCount.TryRemove(sk.Key, out igCnt);
                    }
                }
                foreach (var bk in _badSrcPorts)
                {
                    if (bk.Value <= nowTicks)
                    {
                        long ig; _badSrcPorts.TryRemove(bk.Key, out ig);
                    }
                }
                foreach (var ck in _cleanPortBusyUntilSw)
                {
                    if (ck.Value <= nowSw)
                    {
                        long ig; _cleanPortBusyUntilSw.TryRemove(ck.Key, out ig);
                    }
                }
                long leaseSafetyTicks = CleanPortLeaseSafetySec * Stopwatch.Frequency;
                foreach (var lk in _leasedCleanPorts)
                {
                    if (lk.Value == null || (nowSw - lk.Value.LeasedSw) >= leaseSafetyTicks)
                    {
                        ((ICollection<KeyValuePair<ulong, CleanPortLease>>)_leasedCleanPorts)
                            .Remove(new KeyValuePair<ulong, CleanPortLease>(lk.Key, lk.Value));
                    }
                }
                lock (_cleanPortsLock)
                {
                    var emptyCleanIps = new List<uint>();
                    foreach (var kv in _cleanPortsByIp)
                    {
                        var l = kv.Value;
                        if (l == null) { emptyCleanIps.Add(kv.Key); continue; }
                        for (int i = l.Count - 1; i >= 0; i--)
                        {
                            if (l[i].ExpiresTicks <= nowTicks)
                            {
                                // Never wipe the last 2 proven clean ports on an IP while GameShield prevents radar re-discovery.
                                if (gameActive && l[i].Wins >= 1 && l.Count <= 2)
                                {
                                    l[i].ExpiresTicks = nowTicks + TimeSpan.FromMinutes(30).Ticks;
                                    continue;
                                }
                                l.RemoveAt(i);
                            }
                        }
                        if (l.Count == 0) emptyCleanIps.Add(kv.Key);
                    }
                    for (int i = 0; i < emptyCleanIps.Count; i++)
                    {
                        List<CleanPortEntry> igL;
                        _cleanPortsByIp.TryRemove(emptyCleanIps[i], out igL);
                    }
                }
                if (_inFlightByIp.Count > 512)
                {
                    foreach (var ik in _inFlightByIp)
                    {
                        if (ik.Value == 0 && _inFlightByIp.TryUpdate(ik.Key, -1, 0))
                        { int ig; _inFlightByIp.TryRemove(ik.Key, out ig); }
                    }
                }

                foreach (var kv in _warmTargets)
                {
                    WarmTargetState st = kv.Value;
                    if (st == null) continue;
                    // Evict stale non-pinned targets unconditionally (fixes staggered-expiration immortal targets).
                    if (!st.IsPinned && Interlocked.Read(ref st.LastUsedTicks) < activeCutoff)
                    {
                        if (Volatile.Read(ref st.InFlight) == 0)
                        {
                            Interlocked.Exchange(ref st.Evicted, 1);
                            WarmTargetState rem;
                            _warmTargets.TryRemove(kv.Key, out rem);
                            DrainTargetStack(st);
                        }
                        else
                        {
                            DrainTargetStack(st);
                        }
                        continue;
                    }

                    long maxIdleTicks = (st.IsGgc ? PoolMaxIdleMs : NonGgcPoolMaxIdleMs) * TimeSpan.TicksPerMillisecond;
                    var keepList = new List<PooledTcpSocket>(4);
                    PooledTcpSocket p;
                    while (st.Stack.TryPop(out p))
                    {
                        if (p != null && p.Sock != null && (nowTicks - p.ConnectedTicks) <= maxIdleTicks && IsPooledSocketAlive(p.Sock))
                        {
                            keepList.Add(p);
                        }
                        else
                        {
                            ClosePooledSocket(st.IpBe, p);
                            Interlocked.Decrement(ref _totalPooledSockets);
                        }
                    }
                    for (int i = keepList.Count - 1; i >= 0; i--)
                    {
                        if (Volatile.Read(ref st.Evicted) != 0)
                        {
                            ClosePooledSocket(st.IpBe, keepList[i]);
                            Interlocked.Decrement(ref _totalPooledSockets);
                            continue;
                        }
                        st.Stack.Push(keepList[i]);
                        if (Volatile.Read(ref st.Evicted) != 0)
                            DrainTargetStack(st);
                    }

                    if (gameActive && (nowTicks - Interlocked.Read(ref st.LastUsedTicks)) > TimeSpan.FromSeconds(10).Ticks)
                        continue;
                    TryReplenishTarget(st, cts.Token);
                }
            }
            finally
            {
                Interlocked.Exchange(ref _poolMaintRunning, 0);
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
            SaveWinningRecipe(targetIpBe, ttl, rttMs, promoteSlash24: true);
        }

        internal bool TryGetRecipeForTest(uint targetIpBe, out short ttl, out long rttMs)
        {
            ttl = 0; rttMs = 0;
            WinningRecipe r = LookupRecipe(targetIpBe, DateTime.UtcNow.Ticks);
            if (r == null) return false;
            ttl = r.Ttl; rttMs = r.LastRttMs;
            return true;
        }

        private void SaveWinningRecipe(uint targetIpBe, short ttl, long tcpRttMs, bool promoteSlash24 = true)
        {
            long nowTicks = DateTime.UtcNow.Ticks;
            if (!promoteSlash24)
            {
                int sc;
                if (_postStallStrikeCount.TryGetValue(targetIpBe, out sc) && sc > 0)
                    return;
                long penExp;
                if (_penalizedTtls.TryGetValue(((ulong)targetIpBe << 16) | (ushort)ttl, out penExp) && penExp > nowTicks)
                    return;
            }
            if (_winningRecipes.Count > 512)
            {
                foreach (var kv in _winningRecipes)
                {
                    if (kv.Value == null || kv.Value.ExpiresTicks < nowTicks)
                    { WinningRecipe ig; _winningRecipes.TryRemove(kv.Key, out ig); }
                }
            }
            long exp = nowTicks + TimeSpan.FromMinutes(promoteSlash24 ? 30 : 2).Ticks;
            WinningRecipe prev;
            long smoothed = tcpRttMs;
            if (_winningRecipes.TryGetValue(targetIpBe, out prev) && prev != null && prev.LastRttMs > 0 && tcpRttMs > 0)
                smoothed = (prev.LastRttMs * 3 + tcpRttMs) / 4;
            var rec = new WinningRecipe { Ttl = ttl, LastRttMs = smoothed, ExpiresTicks = exp, SourceIp = targetIpBe };
            _winningRecipes[targetIpBe] = rec;
            if (!promoteSlash24) return;
            long igPen;
            _penalizedTtls.TryRemove(((ulong)targetIpBe << 16) | (ushort)ttl, out igPen);
            long igStrike;
            _postStallStrikeSw.TryRemove(targetIpBe, out igStrike);
            int igStrikeCnt;
            _postStallStrikeCount.TryRemove(targetIpBe, out igStrikeCnt);
            uint s24 = IpUtil.Slash24(targetIpBe);
            if (s24 != 0)
            {
                WinningRecipe prev24;
                long sm24 = tcpRttMs;
                if (_winningRecipesBySlash24.TryGetValue(s24, out prev24) && prev24 != null && prev24.LastRttMs > 0 && tcpRttMs > 0)
                    sm24 = (prev24.LastRttMs * 3 + tcpRttMs) / 4;
                _winningRecipesBySlash24[s24] = new WinningRecipe
                {
                    Ttl = ttl,
                    LastRttMs = sm24,
                    ExpiresTicks = nowTicks + TimeSpan.FromMinutes(30).Ticks,
                    SourceIp = targetIpBe
                };
            }
        }

        internal static long ComputeFastExternalFirstPostMs(long winTcpRttMs)
        {
            if (winTcpRttMs <= 0) return 750L;
            long fast = winTcpRttMs * 4L + 380L;
            if (fast < 650L) return 650L;
            if (fast > 950L) return 950L;
            return fast;
        }

        private static void PruneStallTrackingIfNeeded(ConcurrentDictionary<uint, long> swMap, ConcurrentDictionary<uint, int> countMap, long maxAgeMs)
        {
            if (swMap.Count <= 512) return;
            long nowSw = Stopwatch.GetTimestamp();
            long maxTicks = (maxAgeMs * Stopwatch.Frequency) / 1000L;
            foreach (var kv in swMap)
            {
                if (nowSw - kv.Value > maxTicks)
                {
                    long igSw;
                    swMap.TryRemove(kv.Key, out igSw);
                    if (countMap != null)
                    {
                        int igCnt;
                        countMap.TryRemove(kv.Key, out igCnt);
                    }
                }
            }
        }

        internal int ComputeEffectiveExternalFirstPostMs(uint targetIpBe, long winTcpRttMs)
        {
            if (targetIpBe != 0)
            {
                long sw;
                int burst;
                if (_extFastStallSwByIp.TryGetValue(targetIpBe, out sw) && sw > 0 &&
                    ((Stopwatch.GetTimestamp() - sw) * 1000L / Stopwatch.Frequency) <= 15000L &&
                    _extFastStallBurstByIp.TryGetValue(targetIpBe, out burst) && burst >= 3)
                {
                    return (int)ComputeAdaptiveExternalPostStallMs(winTcpRttMs);
                }
            }
            return (int)ComputeFastExternalFirstPostMs(winTcpRttMs);
        }

        internal void RecordExternalFastPostStall(uint targetIpBe)
        {
            if (targetIpBe == 0) return;
            PruneStallTrackingIfNeeded(_extFastStallSwByIp, _extFastStallBurstByIp, 15000L);
            long nowSw = Stopwatch.GetTimestamp();
            long prevSw;
            if (_extFastStallSwByIp.TryGetValue(targetIpBe, out prevSw) && prevSw > 0 &&
                ((nowSw - prevSw) * 1000L / Stopwatch.Frequency) <= 15000L)
            {
                int next = _extFastStallBurstByIp.AddOrUpdate(targetIpBe, 1, (_, cur) => cur + 1);
                if (next >= 4)
                    _extFastStallBurstByIp[targetIpBe] = 0;
                _extFastStallSwByIp[targetIpBe] = nowSw;
            }
            else
            {
                _extFastStallBurstByIp[targetIpBe] = 1;
                _extFastStallSwByIp[targetIpBe] = nowSw;
            }
        }

        internal int ComputeEffectiveLocalPostMs(uint targetIpBe)
        {
            if (targetIpBe == 0) return 0;
            long prevSw;
            if (_localRecentStallSw.TryGetValue(targetIpBe, out prevSw) && prevSw > 0 &&
                ((Stopwatch.GetTimestamp() - prevSw) * 1000L / Stopwatch.Frequency) <= 30000L)
                return 450;
            return 0;
        }

        internal void RecordLocalPostStall(uint targetIpBe)
        {
            if (targetIpBe == 0) return;
            PruneStallTrackingIfNeeded(_localRecentStallSw, null, 30000L);
            _localRecentStallSw[targetIpBe] = Stopwatch.GetTimestamp();
        }

        internal void ClearFastStallTracking(uint targetIpBe)
        {
            if (targetIpBe == 0) return;
            long igSw;
            int igCnt;
            _extFastStallSwByIp.TryRemove(targetIpBe, out igSw);
            _extFastStallBurstByIp.TryRemove(targetIpBe, out igCnt);
            _localRecentStallSw.TryRemove(targetIpBe, out igSw);
        }

        internal void OnPostStallCandidate(uint targetIpBe, ushort dstPort, short stalledTtl, bool penalizeTtl = true)
        {
            if (targetIpBe == 0) return;
            if (penalizeTtl && stalledTtl > 0)
                _penalizedTtls[((ulong)targetIpBe << 16) | (ushort)stalledTtl] = DateTime.UtcNow.Ticks + TimeSpan.FromSeconds(30).Ticks;
            long nowSw = Stopwatch.GetTimestamp();
            long prevSw;
            int strikes;
            if (_postStallStrikeSw.TryGetValue(targetIpBe, out prevSw) && prevSw > 0 &&
                ((nowSw - prevSw) * 1000L / Stopwatch.Frequency) <= 30000L)
            {
                strikes = _postStallStrikeCount.AddOrUpdate(targetIpBe, 2, (_, cur) => cur < 1 ? 2 : cur + 1);
                if (strikes >= 4)
                {
                    long igStrike;
                    _postStallStrikeSw.TryRemove(targetIpBe, out igStrike);
                    int igCnt;
                    _postStallStrikeCount.TryRemove(targetIpBe, out igCnt);
                    OnFlowStalled(targetIpBe, dstPort, stalledTtl, drainPool: false);
                    return;
                }
                _postStallStrikeSw[targetIpBe] = nowSw;
                return;
            }
            _postStallStrikeCount[targetIpBe] = 1;
            _postStallStrikeSw[targetIpBe] = nowSw;
        }

        private static readonly short[] AllGgcTtls = { 118, 119, 122, 120 };

        internal bool IsTtlPenalized(uint targetIpBe, short ttl, long nowTicks)
        {
            if (targetIpBe == 0 || ttl <= 0) return false;
            long exp;
            return _penalizedTtls.TryGetValue(((ulong)targetIpBe << 16) | (ushort)ttl, out exp) && exp > nowTicks;
        }

        internal short[] SelectOrderedGgcTtls(uint targetIpBe, short preferredTtl, long nowTicks)
        {
            var good = new List<short>(4);
            var bad = new List<short>(4);
            bool hasPref = preferredTtl == 118 || preferredTtl == 119 || preferredTtl == 120 || preferredTtl == 122;
            if (hasPref)
            {
                if (IsTtlPenalized(targetIpBe, preferredTtl, nowTicks)) bad.Add(preferredTtl);
                else good.Add(preferredTtl);
            }
            for (int i = 0; i < AllGgcTtls.Length; i++)
            {
                short t = AllGgcTtls[i];
                if (hasPref && t == preferredTtl) continue;
                if (IsTtlPenalized(targetIpBe, t, nowTicks)) bad.Add(t);
                else good.Add(t);
            }
            good.AddRange(bad);
            return good.ToArray();
        }

        internal void OnFlowStalled(uint targetIpBe, ushort dstPort, short stalledTtl, bool drainPool = true)
        {
            if (targetIpBe == 0) return;
            WinningRecipe ig;
            _winningRecipes.TryRemove(targetIpBe, out ig);
            uint s24 = IpUtil.Slash24(targetIpBe);
            if (s24 != 0)
            {
                WinningRecipe rec24;
                bool wipe24 = false;
                if (_winningRecipesBySlash24.TryGetValue(s24, out rec24) && rec24 != null &&
                    (rec24.SourceIp == targetIpBe || rec24.SourceIp == 0))
                {
                    wipe24 = true;
                }
                else
                {
                    long nowSw = Stopwatch.GetTimestamp();
                    long prevSw;
                    if (_postStallStrikeSw.TryGetValue(s24, out prevSw) && prevSw > 0 &&
                        ((nowSw - prevSw) * 1000L / Stopwatch.Frequency) <= 30000L)
                    {
                        long igStrike;
                        _postStallStrikeSw.TryRemove(s24, out igStrike);
                        wipe24 = true;
                    }
                    else
                    {
                        _postStallStrikeSw[s24] = nowSw;
                    }
                }
                if (wipe24)
                {
                    WinningRecipe ig24;
                    _winningRecipesBySlash24.TryRemove(s24, out ig24);
                }
            }
            if (stalledTtl <= 0) return;
            _penalizedTtls[((ulong)targetIpBe << 16) | (ushort)stalledTtl] = DateTime.UtcNow.Ticks + TimeSpan.FromSeconds(TtlPenaltySeconds).Ticks;
            if (!drainPool) return;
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
                    if (p.BoundCleanPort == 0 && p.Ttl == stalledTtl)
                    {
                        ClosePooledSocket(st.IpBe, p);
                        Interlocked.Decrement(ref _totalPooledSockets);
                    }
                    else
                    {
                        keep.Add(p);
                    }
                }
                for (int i = keep.Count - 1; i >= 0; i--)
                {
                    if (Volatile.Read(ref st.Evicted) != 0)
                    {
                        ClosePooledSocket(st.IpBe, keep[i]);
                        Interlocked.Decrement(ref _totalPooledSockets);
                        continue;
                    }
                    st.Stack.Push(keep[i]);
                    if (Volatile.Read(ref st.Evicted) != 0)
                        DrainTargetStack(st);
                }
            }
        }

        private void TryReplenishTarget(WarmTargetState st, CancellationToken ct)
        {
            if (!_running || _disposed || _vpnSymbiosisPaused || _paused || ct.IsCancellationRequested || st == null) return;
            if (Volatile.Read(ref st.Evicted) != 0) return;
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
            short[] plan;
            if (st.IsGgc)
            {
                var unpen = new List<short>(3);
                for (int k = 0; k < ord.Length && unpen.Count < 3; k++)
                {
                    if (!IsTtlPenalized(st.IpBe, ord[k], nowTicks))
                        unpen.Add(ord[k]);
                }
                plan = unpen.Count > 0 ? unpen.ToArray() : new[] { ord[0], ord[1], ord[2] };
            }
            else
            {
                plan = ord;
            }

            int liveCleanCnt = (st.IsGgc && IpUtil.IsGoogleVideoIp(st.IpBe)) ? CountLiveCleanPortsForIp(st.IpBe) : 0;
            bool recentlyActive = (nowTicks - Interlocked.Read(ref st.LastUsedTicks)) <= TimeSpan.FromSeconds(ActiveCleanPrewarmWindowSec).Ticks;
            bool allowCleanPrewarm = st.IsGgc && IpUtil.IsGoogleVideoIp(st.IpBe) &&
                                     !HasWarmCleanSocket(st) && liveCleanCnt >= 2 && recentlyActive;
            bool triedCleanPrewarm = false;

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
                ushort warmCleanPort = 0;
                short warmCleanTtl = 118;
                CleanPortLease warmCleanLease = null;
                if (allowCleanPrewarm && !triedCleanPrewarm)
                {
                    triedCleanPrewarm = true;
                    if (TryLeaseCleanSrcPort(st.IpBe, out warmCleanPort, out warmCleanTtl, out warmCleanLease))
                    {
                        // Leave remaining clean ports unleased for foreground requests.
                    }
                    else
                    {
                        warmCleanPort = 0;
                        warmCleanLease = null;
                    }
                }
                if (st.IsGgc && IpUtil.IsGoogleVideoIp(st.IpBe) && liveCleanCnt >= 1 && warmCleanPort == 0)
                {
                    Interlocked.Decrement(ref st.InFlight);
                    try { _bgPoolDialGate.Release(); } catch { }
                    break;
                }
                short ttl = warmCleanPort != 0 ? warmCleanTtl : plan[(curInQ + i) % plan.Length];
                Interlocked.Increment(ref _activeOps);
                Task.Run(async () =>
                {
                    Socket s = null;
                    bool pushed = false;
                    bool isBindConflict = false;
                    bool tcpConnected = false;
                    long dialStartSw = Stopwatch.GetTimestamp();
                    try
                    {
                        if (!_running || _vpnSymbiosisPaused || _paused || ct.IsCancellationRequested) return;
                        s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                        ConfigureSocket(s);
                        var addr = new IPAddress(new byte[] { (byte)(st.IpBe >> 24), (byte)(st.IpBe >> 16), (byte)(st.IpBe >> 8), (byte)st.IpBe });
                        if (warmCleanPort != 0)
                        {
                            try { s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true); } catch { }
                            try
                            {
                                BindSpecificLocalPort(s, addr, warmCleanPort);
                            }
                            catch (SocketException sex)
                            {
                                if (IsBindConflict(sex)) isBindConflict = true;
                                throw;
                            }
                        }
                        if (ttl > 0) { try { s.Ttl = ttl; } catch { } }
                        long t0 = Stopwatch.GetTimestamp();
                        dialStartSw = t0;
                        using (var dCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                        using (dCts.Token.Register(() => { try { s.Close(); } catch { } }))
                        {
                            dCts.CancelAfter(BgPoolDialTimeoutMs);
                            try
                            {
                                await ConnectAsync(s, addr, st.Port).ConfigureAwait(false);
                                tcpConnected = true;
                                if (warmCleanPort != 0)
                                    RecordCleanPortSynSuccess(st.IpBe, warmCleanPort);
                            }
                            catch (SocketException sex)
                            {
                                if (warmCleanPort != 0 && IsBindConflict(sex)) isBindConflict = true;
                                throw;
                            }
                        }
                        if (!_running || _vpnSymbiosisPaused || _paused || ct.IsCancellationRequested ||
                            Volatile.Read(ref st.Evicted) != 0 ||
                            !_warmTargets.ContainsKey(MakeWarmKey(st.IpBe, st.Port)) ||
                            !IsPooledSocketAlive(s))
                            return;
                        long rttMs = Math.Max(1L, (Stopwatch.GetTimestamp() - t0) * 1000L / Stopwatch.Frequency);
                        Interlocked.Exchange(ref st.FailStreak, 0);
                        Interlocked.Exchange(ref st.RetryAfterSw, 0);
                        st.Stack.Push(new PooledTcpSocket
                        {
                            Sock = s,
                            Ttl = ttl,
                            ConnectRttMs = rttMs,
                            ConnectedTicks = DateTime.UtcNow.Ticks,
                            BoundCleanPort = warmCleanPort,
                            Lease = warmCleanLease
                        });
                        Interlocked.Increment(ref _totalPooledSockets);
                        if (Volatile.Read(ref st.Evicted) != 0)
                            DrainTargetStack(st);
                        pushed = true;
                    }
                    catch
                    {
                        if (!isBindConflict)
                        {
                            int fs = Interlocked.Increment(ref st.FailStreak);
                            int backoffSec = Math.Min(60, 2 << Math.Min(5, Math.Max(0, fs - 1)));
                            Interlocked.Exchange(ref st.RetryAfterSw, Stopwatch.GetTimestamp() + backoffSec * Stopwatch.Frequency);
                        }
                    }
                    finally
                    {
                        if (!pushed)
                        {
                            if (warmCleanPort != 0)
                            {
                                long elapsedMs = (Stopwatch.GetTimestamp() - dialStartSw) * 1000L / Stopwatch.Frequency;
                                bool synHardDead = !tcpConnected && !isBindConflict && !ct.IsCancellationRequested &&
                                                   elapsedMs >= 900 &&
                                                   RecordCleanPortSynFailAndShouldEvict(st.IpBe, warmCleanPort, hardTimeout: true);
                                AbortWithRst(s);
                                s = null;
                                if (synHardDead)
                                {
                                    ReleaseCleanSrcPort(st.IpBe, warmCleanPort, stalled: true, addressInUse: false, applyRecycleDelay: false, expectedLease: warmCleanLease);
                                    GgcCleanPortRadar radar = _radar;
                                    if (radar != null) { try { radar.NotifyIpNeedsReplenish(st.IpBe); } catch { } }
                                }
                                else
                                {
                                    ReleaseCleanSrcPort(st.IpBe, warmCleanPort, stalled: false, addressInUse: isBindConflict, applyRecycleDelay: !isBindConflict, expectedLease: warmCleanLease);
                                }
                            }
                            else if (s != null)
                            {
                                try { s.Close(); } catch { }
                            }
                        }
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
            var alive = new List<PooledTcpSocket>(4);
            while (st.Stack.TryPop(out p))
            {
                if (p == null || p.Sock == null || (nowTicks - p.ConnectedTicks) > maxIdleTicks ||
                    (p.BoundCleanPort == 0 && IsTtlPenalized(targetIpBe, p.Ttl, nowTicks)) || !IsPooledSocketAlive(p.Sock))
                {
                    ClosePooledSocket(targetIpBe, p);
                    Interlocked.Decrement(ref _totalPooledSockets);
                    continue;
                }
                alive.Add(p);
            }
            int bestIdx = -1;
            for (int i = 0; i < alive.Count; i++)
            {
                if (alive[i].BoundCleanPort != 0 && alive[i].Ttl == preferredTtl) { bestIdx = i; break; }
            }
            if (bestIdx < 0)
            {
                for (int i = 0; i < alive.Count; i++)
                {
                    if (alive[i].BoundCleanPort != 0) { bestIdx = i; break; }
                }
            }
            if (bestIdx < 0)
            {
                for (int i = 0; i < alive.Count; i++)
                {
                    if (alive[i].Ttl == preferredTtl) { bestIdx = i; break; }
                }
            }
            if (bestIdx < 0 && alive.Count > 0)
                bestIdx = 0;

            if (bestIdx >= 0)
                best = alive[bestIdx];

            for (int i = alive.Count - 1; i >= 0; i--)
            {
                if (i == bestIdx) continue;
                if (Volatile.Read(ref st.Evicted) != 0)
                {
                    ClosePooledSocket(targetIpBe, alive[i]);
                    Interlocked.Decrement(ref _totalPooledSockets);
                    continue;
                }
                st.Stack.Push(alive[i]);
                if (Volatile.Read(ref st.Evicted) != 0)
                    DrainTargetStack(st);
            }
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

        internal bool HasActivePipe(uint origDstIp, ushort clientPort)
        {
            int c;
            return _activePipesByNatKey.TryGetValue(MakeNatKey(origDstIp, clientPort), out c) && c > 0;
        }

        public void RegisterNatClientPort(ushort clientPort, uint origDstIp, ushort origDstPort)
        {
            RegisterNatClientPort(clientPort, origDstIp, origDstPort, 0u, true, 0L);
        }

        public void RegisterNatClientPort(ushort clientPort, uint origDstIp, ushort origDstPort, uint overrideDstIp)
        {
            RegisterNatClientPort(clientPort, origDstIp, origDstPort, overrideDstIp, overrideDstIp == 0, 0L);
        }

        public void RegisterNatClientPort(ushort clientPort, uint origDstIp, ushort origDstPort, uint overrideDstIp, bool isGgcFlow, long createdTicks = 0L)
        {
            if (clientPort == 0 || origDstIp == 0) return;
            _natByKey[MakeNatKey(origDstIp, clientPort)] = new NatTarget
            {
                OrigDstIp = origDstIp,
                OrigDstPort = origDstPort == 0 ? (ushort)443 : origDstPort,
                DialDstIp = overrideDstIp != 0 ? overrideDstIp : origDstIp,
                IsGgcFlow = isGgcFlow,
                CreatedTicks = createdTicks > 0 ? createdTicks : DateTime.UtcNow.Ticks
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

        public void RemoveNatClientPort(ushort clientPort, uint origDstIp, long expectedCreatedTicks = 0L)
        {
            ulong key = MakeNatKey(origDstIp, clientPort);
            if (expectedCreatedTicks > 0)
            {
                NatTarget cur;
                if (!_natByKey.TryGetValue(key, out cur) || cur == null || cur.CreatedTicks != expectedCreatedTicks)
                    return;
            }
            NatTarget ignored;
            _natByKey.TryRemove(key, out ignored);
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
            return IsWinningServerResponse(buf, len, null, 0);
        }

        internal static bool IsWinningServerResponse(byte[] buf, int len, byte[] clientHello, int clientHelloLen)
        {
            if (buf == null || len < 6) return false;
            if (buf[0] == 0x15 && buf[1] == 0x03) return false;
            if (!TlsAndQuicParser.IsTlsServerHello(buf, 0, len)) return false;

            // Reject a ServerHello generated in reply to a low-TTL fake ClientHello (mismatched session_id echo).
            int shOff = 0;
            while (shOff + 6 <= len && buf[shOff] == 0x14 && buf[shOff + 1] == 0x03 &&
                   buf[shOff + 3] == 0 && buf[shOff + 4] == 1)
            {
                shOff += 6;
            }
            if (clientHello != null && clientHelloLen >= 44 && shOff + 6 <= len &&
                buf[shOff] == 0x16 && buf[shOff + 1] == 0x03 && buf[shOff + 5] == 0x02)
            {
                int recEnd = shOff + 5 + ((buf[shOff + 3] << 8) | buf[shOff + 4]);
                if (len < Math.Min(shOff + 76, recEnd))
                    return false;
                if (len >= shOff + 76 && buf[shOff + 43] == 32)
                {
                    string sni;
                    int sniOff, sniLen, sidOff, sidLen, totalRecLen;
                    bool isMultiPq;
                    if (TlsAndQuicParser.TryParseTlsClientHello(clientHello, 0, clientHelloLen,
                            out sni, out sniOff, out sniLen, out sidOff, out sidLen, out totalRecLen, out isMultiPq) &&
                        sidLen == 32 && sidOff >= 0 && sidOff + 32 <= clientHelloLen)
                    {
                        for (int i = 0; i < 32; i++)
                        {
                            if (buf[shOff + 44 + i] != clientHello[sidOff + i])
                                return false;
                        }
                    }
                }
            }
            return true;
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

        public void StartCleanPortRadar()
        {
            lock (_lifecycleLock)
            {
                if (!_running || _disposed) return;
                if (_radar == null)
                    _radar = new GgcCleanPortRadar(this);
                _radar.Start();
            }
        }

        public void Stop()
        {
            CancellationTokenSource cts;
            TcpListener listener;
            Timer poolTimer;
            GgcCleanPortRadar radar;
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
                radar = _radar;
            }
            try { radar?.Stop(); } catch { }
            try { poolTimer?.Dispose(); } catch { }
            try { cts?.Cancel(); } catch { }
            if (cts != null)
            {
                if (Volatile.Read(ref _activeOps) == 0)
                {
                    try { cts.Dispose(); } catch { }
                }
                else
                {
                    _lastCts = cts;
                }
            }
            try { listener?.Stop(); } catch { }
            foreach (var kv in _warmTargets)
            {
                if (kv.Value != null)
                    Interlocked.Exchange(ref kv.Value.Evicted, 1);
            }
            DrainWarmPool();
            _warmTargets.Clear();
            Interlocked.Exchange(ref _totalPooledSockets, 0);
            _postStallStrikeSw.Clear();
            _postStallStrikeCount.Clear();
            _extFastStallSwByIp.Clear();
            _extFastStallBurstByIp.Clear();
            _localRecentStallSw.Clear();
            _penalizedTtls.Clear();
            lock (_cleanPortsLock) { _cleanPortsByIp.Clear(); }
            _leasedCleanPorts.Clear();
            _cleanPortBusyUntilSw.Clear();
            _badSrcPorts.Clear();
            _natByKey.Clear();
            _activePipesByNatKey.Clear();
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
            GgcCleanPortRadar radarToDispose;
            lock (_lifecycleLock)
            {
                radarToDispose = _radar;
                _radar = null;
            }
            try { radarToDispose?.Dispose(); } catch { }
            int waitMs = 0;
            while (Volatile.Read(ref _activeOps) > 0 && waitMs < 250)
            {
                Thread.Sleep(10);
                waitMs += 10;
            }
            if (Volatile.Read(ref _activeOps) == 0)
            {
                if (_lastCts != null) { try { _lastCts.Dispose(); } catch { } _lastCts = null; }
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
            ulong natKey = 0;
            bool natPipeTracked = false;
            uint targetIp = 0;
            ushort origDstPort = 0;
            bool isLocalGgcIp = false;
            ushort winSrcPort = 0;
            int flowProvenFlag = 0;
            int flowStalledFlag = 0;
            int flowSoftCooldownFlag = 0;
            int ownsCleanLeaseFlag = 0;
            int cleanLeaseReleased = 0;
            CleanPortLease activeCleanLease = null;
            Func<bool> splicePreemptFn = null;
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
                    uint dialDstIp;
                    bool isGgcFlow;
                    if (!TryGetNatTarget(remoteIpBe, clientPort, out origDstIp, out origDstPort, out dialDstIp, out isGgcFlow))
                        return; // Security gate: immediately drop any unregistered client.

                    natKey = MakeNatKey(origDstIp, clientPort);
                    _activePipesByNatKey.AddOrUpdate(natKey, 1, (_, prev) => prev + 1);
                    natPipeTracked = true;

                    ConfigureSocket(cliSock, true);

                    targetIp = dialDstIp != 0 ? dialDstIp : origDstIp;
                    IPAddress dstAddr = new IPAddress(new byte[]
                    {
                        (byte)(targetIp >> 24),
                        (byte)(targetIp >> 16),
                        (byte)(targetIp >> 8),
                        (byte)targetIp
                    });

                    // Wait for ClientHello before hinting warm pool, counting _raceFlows, or starting race wave timers.
                    byte[] firstFlight = await ReadInitialFlightAsync(cliSock, InitialIdleReadTimeoutMs, InitialReadTimeoutMs, ct).ConfigureAwait(false);
                    if (firstFlight == null || firstFlight.Length == 0) return;

                    bool isTlsFlow = firstFlight.Length >= 2 && firstFlight[0] == 0x16 && firstFlight[1] == 0x03;
                    bool realGgcSni = isGgcFlow;
                    string parsedSni = null;
                    if (isTlsFlow && isGgcFlow)
                    {
                        int sniOff, sniLen, sidOff, sidLen, totalRecLen;
                        bool isPq;
                        if (TlsAndQuicParser.TryParseTlsClientHello(firstFlight, 0, firstFlight.Length,
                                out parsedSni, out sniOff, out sniLen, out sidOff, out sidLen, out totalRecLen, out isPq) &&
                            dialDstIp == origDstIp &&
                            !string.IsNullOrEmpty(parsedSni) && !IpUtil.IsGoogleVideoHost(parsedSni))
                        {
                            realGgcSni = false;
                        }
                    }

                    bool skipWarmHint = isGgcFlow && !realGgcSni && dialDstIp == origDstIp;
                    bool raceAsGgc = isGgcFlow && (realGgcSni || dialDstIp != origDstIp);
                    if (!skipWarmHint && (raceAsGgc || IpUtil.IsGoogleVideoIp(targetIp) || _warmTargets.ContainsKey(MakeWarmKey(targetIp, origDstPort))))
                        HintWarmTarget(targetIp, origDstPort);

                    Interlocked.Increment(ref _raceFlows);
                    WinResult win = await RaceUpstreamAsync(dstAddr, targetIp, origDstPort, raceAsGgc, Task.FromResult(firstFlight), ct, parsedSni).ConfigureAwait(false);
                    if (win == null || win.Sock == null) return;
                    winner = win.Sock;
                    winSrcPort = win.LocalSrcPort;
                    Volatile.Write(ref activeCleanLease, win.Lease);
                    Volatile.Write(ref ownsCleanLeaseFlag, win.UsedLeasedCleanPort ? 1 : 0);

                    Interlocked.Increment(ref _activePipes);
                    pipeCounted = true;

                    using (ct.Register(() =>
                    {
                        try { cliSock.Close(); } catch { }
                        try { winner.Close(); } catch { }
                    }))
                    {
                        await SendAllAsync(cliSock, win.FirstBuf, win.FirstLen, ct).ConfigureAwait(false);
                        Interlocked.Increment(ref _raceWins);
                        short winTtl = win.WinTtl;
                        long winRtt = win.TcpConnectRttMs;
                        isLocalGgcIp = raceAsGgc && realGgcSni && (!IpUtil.IsGoogleVideoIp(targetIp) || (winRtt > 0 && winRtt <= 12));
                        Action onStall = (isGgcFlow && realGgcSni)
                            ? (Action)(() =>
                            {
                                if (!isLocalGgcIp && Volatile.Read(ref flowProvenFlag) == 0)
                                {
                                    if (IpUtil.IsGoogleVideoIp(targetIp) && winSrcPort >= 1024)
                                    {
                                        if (RecordCleanPortStallAndShouldEvict(targetIp, winSrcPort))
                                        {
                                            Interlocked.Exchange(ref flowStalledFlag, 1);
                                            EvictCleanSrcPort(targetIp, winSrcPort, notifyPersistence: true);
                                        }
                                        else
                                        {
                                            Interlocked.Exchange(ref flowSoftCooldownFlag, 1);
                                        }
                                    }
                                    else
                                    {
                                        Interlocked.Exchange(ref flowStalledFlag, 1);
                                    }
                                }
                                OnFlowStalled(targetIp, origDstPort, winTtl);
                            })
                            : null;
                        Action onPostStall = isLocalGgcIp
                            ? (Action)(() => RecordLocalPostStall(targetIp))
                            : ((isGgcFlow && realGgcSni)
                                ? (Action)(() =>
                                {
                                    bool wasProven = Volatile.Read(ref flowProvenFlag) != 0;
                                    if (!wasProven)
                                    {
                                        if (IpUtil.IsGoogleVideoIp(targetIp) && winSrcPort >= 1024)
                                        {
                                            if (RecordCleanPortStallAndShouldEvict(targetIp, winSrcPort))
                                            {
                                                Interlocked.Exchange(ref flowStalledFlag, 1);
                                                EvictCleanSrcPort(targetIp, winSrcPort, notifyPersistence: true);
                                            }
                                            else
                                            {
                                                Interlocked.Exchange(ref flowSoftCooldownFlag, 1);
                                            }
                                        }
                                        else
                                        {
                                            Interlocked.Exchange(ref flowStalledFlag, 1);
                                        }
                                        RecordExternalFastPostStall(targetIp);
                                    }
                                    OnPostStallCandidate(targetIp, origDstPort, winTtl, penalizeTtl: !wasProven);
                                })
                                : null);
                        Action onClientSilentAbortExternal = (!isLocalGgcIp && isGgcFlow && realGgcSni)
                            ? (Action)(() => OnPostStallCandidate(targetIp, origDstPort, winTtl))
                            : null;
                        Action onDataConfirmed = (isGgcFlow && realGgcSni)
                            ? (Action)(() =>
                            {
                                Interlocked.Exchange(ref flowProvenFlag, 1);
                                ClearFastStallTracking(targetIp);
                                if (winTtl == 118 || winTtl == 119 || winTtl == 120 || winTtl == 122)
                                    SaveWinningRecipe(targetIp, winTtl, winRtt, promoteSlash24: true);
                            })
                            : null;
                        Action onCleanPortConfirmed = (!isLocalGgcIp && raceAsGgc && realGgcSni && IpUtil.IsGoogleVideoIp(targetIp) && winSrcPort >= 1024)
                            ? (Action)(() =>
                            {
                                RecordCleanSrcPort(targetIp, winSrcPort, winTtl, notifyPersistence: true);
                                if (Volatile.Read(ref ownsCleanLeaseFlag) == 0)
                                {
                                    CleanPortLease claimedLease;
                                    if (TryClaimExistingPortLease(targetIp, winSrcPort, out claimedLease))
                                    {
                                        claimedLease.TryPreemptIfIdle = Volatile.Read(ref splicePreemptFn);
                                        Volatile.Write(ref activeCleanLease, claimedLease);
                                        Interlocked.Exchange(ref ownsCleanLeaseFlag, 1);
                                    }
                                }
                            })
                            : null;
                        Action onServerAbortedRelease = (!isLocalGgcIp && raceAsGgc && realGgcSni && IpUtil.IsGoogleVideoIp(targetIp) && winSrcPort >= 1024)
                            ? (Action)(() =>
                            {
                                if (Volatile.Read(ref flowStalledFlag) != 0 || Volatile.Read(ref flowSoftCooldownFlag) != 0)
                                    return;
                                if (Volatile.Read(ref ownsCleanLeaseFlag) != 0 && Interlocked.Exchange(ref cleanLeaseReleased, 1) == 0)
                                {
                                    CleanPortLease curL = Volatile.Read(ref activeCleanLease);
                                    if (curL != null) curL.TryPreemptIfIdle = null;
                                    ReleaseCleanSrcPort(targetIp, winSrcPort, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: curL);
                                }
                            })
                            : null;
                        Action<Func<bool>> onBindIdlePreempt = fn =>
                        {
                            Volatile.Write(ref splicePreemptFn, fn);
                            CleanPortLease curL = Volatile.Read(ref activeCleanLease);
                            if (curL != null) curL.TryPreemptIfIdle = fn;
                        };
                        int localOverride = (isLocalGgcIp && isTlsFlow && realGgcSni) ? ComputeEffectiveLocalPostMs(targetIp) : 0;
                        int extOverride = (!isLocalGgcIp && isTlsFlow && realGgcSni)
                            ? (win.UsedLeasedCleanPort
                                ? (int)ComputeAdaptiveExternalPostStallMs(winRtt)
                                : ComputeEffectiveExternalFirstPostMs(targetIp, winRtt))
                            : 0;
                        await SpliceBidirectionalAsync(
                            cliSock, winner, win.FirstLen, isTlsFlow && realGgcSni, isTlsFlow && realGgcSni, win.TcpConnectRttMs, ct,
                            localOverride, extOverride, 0, win.FirstBuf, 0, 0, onStall, onPostStall, onDataConfirmed, isLocalGgcIp,
                            winTtl: winTtl, activeCleanLease: Volatile.Read(ref activeCleanLease), onBindIdlePreempt: onBindIdlePreempt,
                            onClientSilentAbortOverride: onClientSilentAbortExternal,
                            onCleanPortConfirmed: onCleanPortConfirmed,
                            onServerAbortedRelease: onServerAbortedRelease).ConfigureAwait(false);
                    }
                }
            }
            catch { }
            finally
            {
                if (natPipeTracked)
                {
                    while (true)
                    {
                        int cur;
                        if (!_activePipesByNatKey.TryGetValue(natKey, out cur) || cur <= 0) break;
                        if (cur == 1)
                        {
                            if (((ICollection<KeyValuePair<ulong, int>>)_activePipesByNatKey).Remove(new KeyValuePair<ulong, int>(natKey, 1)))
                                break;
                        }
                        else if (_activePipesByNatKey.TryUpdate(natKey, cur - 1, cur))
                        {
                            break;
                        }
                    }
                }
                bool isProven = Volatile.Read(ref flowProvenFlag) != 0;
                bool isStalled = Volatile.Read(ref flowStalledFlag) != 0;
                bool hasLease = Volatile.Read(ref ownsCleanLeaseFlag) != 0;
                if (winner != null)
                {
                    if (!isLocalGgcIp && (isProven || hasLease || isStalled))
                        AbortWithRst(winner);
                    else
                    {
                        try { winner.Close(); } catch { }
                    }
                    winner = null;
                }
                CleanPortLease curActiveLease = Volatile.Read(ref activeCleanLease);
                if (curActiveLease != null) curActiveLease.TryPreemptIfIdle = null;
                if (hasLease && Interlocked.Exchange(ref cleanLeaseReleased, 1) == 0)
                {
                    bool isSoftCooldown = Volatile.Read(ref flowSoftCooldownFlag) != 0;
                    ReleaseCleanSrcPort(targetIp, winSrcPort, stalled: isStalled, addressInUse: isSoftCooldown, applyRecycleDelay: true, expectedLease: curActiveLease);
                }
                if (pipeCounted)
                    Interlocked.Decrement(ref _activePipes);
            }
        }

        private static void ConfigureSocket(Socket s, bool isLoopbackClient = false)
        {
            // Keep Windows TCP receive/send auto-tuning (do NOT pin 2 MB static socket buffers per flow!).
            try { s.NoDelay = true; } catch { }
            // Disable Windows 40ms Delayed ACK on both upstream and local loopback client sockets.
            try { s.IOControl((IOControlCode)unchecked((int)0x98000017), BitConverter.GetBytes(1), null); } catch { }
            try
            {
                s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                byte[] ka = new byte[12];
                BitConverter.GetBytes((uint)1).CopyTo(ka, 0);                                    // on/off
                BitConverter.GetBytes(isLoopbackClient ? 45000u : 60000u).CopyTo(ka, 4);         // idle 45s/60s
                BitConverter.GetBytes(5000u).CopyTo(ka, 8);                                      // interval 5s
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

        private async Task<WinResult> RaceUpstreamAsync(IPAddress dstAddr, uint targetIpBe, ushort dstPort, bool isGgcFlow, Task<byte[]> chTask, CancellationToken ct, string parsedSni = null)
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
            int raceEnded = 0;
            PooledTcpSocket unusedWarm = null;

            Action<short, bool, bool, int, PooledTcpSocket, ushort, Action, ushort, CleanPortLease> launchDial =
                (ttl, isWave1, useWarmPool, staggerMs, explicitWarm, leasedCleanPort, onAttemptExit, speculativeBindPort, leasedCleanObj) =>
            {
                if (tcs.Task.IsCompleted || loseCts.IsCancellationRequested || Volatile.Read(ref raceEnded) != 0)
                {
                    if (explicitWarm != null) ClosePooledSocket(targetIpBe, explicitWarm);
                    if (leasedCleanPort != 0) ReleaseCleanSrcPort(targetIpBe, leasedCleanPort, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: leasedCleanObj);
                    if (onAttemptExit != null) { try { onAttemptExit(); } catch { } }
                    return;
                }
                PooledTcpSocket prePooled = explicitWarm;
                if (prePooled == null && useWarmPool && staggerMs <= 0)
                {
                    prePooled = TryCheckoutWarmSocket(targetIpBe, dstPort, ttl);
                    if (prePooled != null)
                    {
                        if (isWave1) Interlocked.Increment(ref wave1PoolHits);
                        Interlocked.Increment(ref _warmPoolHits);
                    }
                }
                allTasks.Add(Task.Run(async () =>
                {
                    if (staggerMs > 0)
                    {
                        try { await Task.Delay(staggerMs, loseCts.Token).ConfigureAwait(false); }
                        catch
                        {
                            if (prePooled != null) ClosePooledSocket(targetIpBe, prePooled);
                            if (leasedCleanPort != 0) ReleaseCleanSrcPort(targetIpBe, leasedCleanPort, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: leasedCleanObj);
                            if (onAttemptExit != null) { try { onAttemptExit(); } catch { } }
                            return;
                        }
                        if (tcs.Task.IsCompleted || loseCts.IsCancellationRequested || Volatile.Read(ref raceEnded) != 0)
                        {
                            if (prePooled != null) ClosePooledSocket(targetIpBe, prePooled);
                            if (leasedCleanPort != 0) ReleaseCleanSrcPort(targetIpBe, leasedCleanPort, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: leasedCleanObj);
                            if (onAttemptExit != null) { try { onAttemptExit(); } catch { } }
                            return;
                        }
                        if (prePooled == null && useWarmPool)
                        {
                            prePooled = TryCheckoutWarmSocket(targetIpBe, dstPort, ttl);
                            if (prePooled != null)
                            {
                                if (isWave1) Interlocked.Increment(ref wave1PoolHits);
                                Interlocked.Increment(ref _warmPoolHits);
                            }
                        }
                    }
                    await TryDialOneAsync(
                        dstAddr, targetIpBe, dstPort, chInfoTask, ttl, prePooled, loseCts,
                        () => Volatile.Read(ref winnerSock),
                        (s, resp, n, tcpRttMs, localPort, usedClean, leaseObj) =>
                        {
                            if (loseCts.IsCancellationRequested || ct.IsCancellationRequested || Volatile.Read(ref raceEnded) != 0)
                                return false;
                            if (Interlocked.CompareExchange(ref winnerClaimed, 1, 0) != 0)
                                return false;
                            Volatile.Write(ref winnerSock, s);
                            if (!tcs.TrySetResult(new WinResult
                            {
                                Sock = s,
                                FirstBuf = resp,
                                FirstLen = n,
                                TcpConnectRttMs = tcpRttMs,
                                WinTtl = ttl,
                                LocalSrcPort = localPort,
                                UsedLeasedCleanPort = usedClean,
                                Lease = leaseObj
                            }))
                            {
                                Volatile.Write(ref winnerSock, null);
                                return false;
                            }
                            if (usedClean)
                                Interlocked.Increment(ref _cleanPortHits);
                            if (isGgcFlow && (ttl == 118 || ttl == 119 || ttl == 120 || ttl == 122))
                                SaveWinningRecipe(targetIpBe, ttl, tcpRttMs, promoteSlash24: false);
                            try { loseCts.Cancel(); } catch { }
                            return true;
                        },
                        leasedCleanPort,
                        onAttemptExit,
                        speculativeBindPort,
                        leasedCleanObj).ConfigureAwait(false);
                }));
            };
            Action<short, bool, bool> launchOne = (ttl, isWave1, useWarmPool) => launchDial(ttl, isWave1, useWarmPool, 0, null, 0, null, 0, null);

            try
            {
                if (!isGgcFlow)
                {
                    // Non-GGC EdgeRedirect (e.g. Instagram): fire 2 proven diverse Wave 1 dials (121 max.ru NullGate pooled + 118 www.google.com NullGate).
                    launchOne(121, true, true);
                    launchOne(118, true, false);
                    int edgeDelayMs = Volatile.Read(ref wave1PoolHits) > 0 ? 90 : 140;
                    await WaitWaveAsync(tcs.Task, edgeDelayMs, loseCts.Token).ConfigureAwait(false);
                    if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                    {
                        launchOne(121, false, false);
                        launchOne(120, false, false);
                        await WaitWaveAsync(tcs.Task, 140, loseCts.Token).ConfigureAwait(false);
                    }
                    if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                    {
                        launchOne(119, false, false);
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
                    // Colexit v19.0 NullGate GGC wave schedule: avoids 10-14 socket storms while keeping high ECMP Path-A hit rate.
                    long nowRaceTicks = DateTime.UtcNow.Ticks;
                    short prefTtl = cachedRecipe != null ? cachedRecipe.Ttl : (short)118;
                    short[] ord = SelectOrderedGgcTtls(targetIpBe, prefTtl, nowRaceTicks);
                    bool isLocalGgcTarget = !IpUtil.IsGoogleVideoIp(targetIpBe);

                    if (isLocalGgcTarget)
                    {
                        // Local GGC: Wave 1 (t=0ms) = 2 sockets; Wave 2 (t=120ms) = 2 sockets only if needed (no Wave 3).
                        launchOne(ord[0], true, true);
                        launchOne(ord[1], true, true);
                        await WaitWaveAsync(tcs.Task, 120, loseCts.Token).ConfigureAwait(false);

                        if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                        {
                            launchOne(ord[2], false, false);
                            launchOne(ord[3], false, false);
                            Task allDoneLocal = allTasks.Count > 0 ? Task.WhenAll(allTasks.ToArray()) : Task.FromResult(0);
                            using (var delayCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                            {
                                Task timeout = Task.Delay(1800, delayCts.Token);
                                await Task.WhenAny(tcs.Task, allDoneLocal, timeout).ConfigureAwait(false);
                                try { delayCts.Cancel(); } catch { }
                            }
                        }
                    }
                    else
                    {
                        // External GGC (v19.3 QuadGate): isolate penalized TTLs from Wave 1 (t=0ms, 4 sockets); let pen[0] join Wave 2 (t=180ms, 3 sockets).
                        var unpen = new List<short>(4);
                        var pen = new List<short>(4);
                        for (int i = 0; i < ord.Length; i++)
                        {
                            if (IsTtlPenalized(targetIpBe, ord[i], nowRaceTicks))
                                pen.Add(ord[i]);
                            else
                                unpen.Add(ord[i]);
                        }
                        if (unpen.Count > 0)
                        {
                            short firstTtl = unpen[0];
                            PooledTcpSocket firstWarm = TryCheckoutWarmSocket(targetIpBe, dstPort, firstTtl);
                            if (firstWarm != null)
                            {
                                Interlocked.Increment(ref wave1PoolHits);
                                Interlocked.Increment(ref _warmPoolHits);
                            }
                            unusedWarm = firstWarm;

                            short t0 = unpen[0 % unpen.Count];
                            short t1 = unpen[1 % unpen.Count];
                            short t2 = unpen[2 % unpen.Count];
                            short t3 = unpen[3 % unpen.Count];
                            if (firstWarm != null && firstWarm.BoundCleanPort != 0)
                            {
                                var cleanSlotDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                                unusedWarm = null;
                                launchDial(firstWarm.Ttl, true, false, 0, firstWarm, 0, () => cleanSlotDone.TrySetResult(true), 0, firstWarm.Lease);
                                using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                {
                                    await Task.WhenAny(tcs.Task, cleanSlotDone.Task, Task.Delay(CleanPortWarmHeadStartMs, hsCts.Token)).ConfigureAwait(false);
                                    try { hsCts.Cancel(); } catch { }
                                }
                                if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                {
                                    CleanPortAcquisition acq2 = await TryAcquireCleanPortForRaceAsync(targetIpBe, loseCts.Token).ConfigureAwait(false);
                                    if (acq2.Port != 0)
                                    {
                                        bool ready2 = !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested;
                                        if (ready2 && acq2.WaitMs > 0)
                                        {
                                            try { await Task.Delay(acq2.WaitMs, loseCts.Token).ConfigureAwait(false); }
                                            catch { ready2 = false; }
                                            ready2 = ready2 && !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested;
                                        }
                                        if (ready2)
                                        {
                                            var cleanSlotDone2 = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                                            launchDial(acq2.Ttl, true, false, 0, null, acq2.Port, () => cleanSlotDone2.TrySetResult(true), 0, acq2.Lease);
                                            using (var hsCts2 = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                            {
                                                await Task.WhenAny(tcs.Task, cleanSlotDone2.Task, Task.Delay(CleanPortColdHeadStartMs, hsCts2.Token)).ConfigureAwait(false);
                                                try { hsCts2.Cancel(); } catch { }
                                            }
                                        }
                                        else
                                        {
                                            ReleaseCleanSrcPort(targetIpBe, acq2.Port, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: acq2.Lease);
                                        }
                                    }
                                }
                                if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                {
                                    launchOne(t1, true, true);
                                    launchOne(t2, true, true);
                                    launchOne(t3, true, true);
                                    await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                                }
                            }
                            else
                            {
                                CleanPortAcquisition acq = await TryAcquireCleanPortForRaceAsync(targetIpBe, loseCts.Token).ConfigureAwait(false);
                                if (acq.Port == 0 && _radar != null && !string.IsNullOrEmpty(parsedSni) &&
                                    !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                {
                                    bool radarFound = await _radar.TriggerOnDemandAndAwaitAdditionalAsync(parsedSni, targetIpBe, 800, loseCts.Token).ConfigureAwait(false);
                                    if (radarFound && !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                        acq = await TryAcquireCleanPortForRaceAsync(targetIpBe, loseCts.Token).ConfigureAwait(false);
                                }
                                if (acq.Port != 0)
                                {
                                    bool readyForClean = !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested;
                                    if (readyForClean && acq.WaitMs > 0)
                                    {
                                        try { await Task.Delay(acq.WaitMs, loseCts.Token).ConfigureAwait(false); }
                                        catch { readyForClean = false; }
                                        readyForClean = readyForClean && !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested;
                                    }
                                    if (readyForClean)
                                    {
                                        var cleanSlotDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                                        launchDial(acq.Ttl, true, false, 0, null, acq.Port, () => cleanSlotDone.TrySetResult(true), 0, acq.Lease);
                                        using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                        {
                                            await Task.WhenAny(tcs.Task, cleanSlotDone.Task, Task.Delay(CleanPortColdHeadStartMs, hsCts.Token)).ConfigureAwait(false);
                                            try { hsCts.Cancel(); } catch { }
                                        }
                                        if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                        {
                                            PooledTcpSocket b0 = unusedWarm;
                                            unusedWarm = null;
                                            launchDial(t1, true, b0 == null, 0, b0, 0, null, 0, null);
                                            launchOne(t2, true, true);
                                            launchOne(t3, true, true);
                                            await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                                        }
                                    }
                                    else
                                    {
                                        ReleaseCleanSrcPort(targetIpBe, acq.Port, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: acq.Lease);
                                    }
                                }
                                else if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                {
                                    ushort[] sibCands = GetEnhancedSiblingCandidates(targetIpBe);
                                    if (sibCands.Length > 0)
                                    {
                                        int sibTotal = Math.Min(2, sibCands.Length);
                                        int sibDone = 0;
                                        var sibAllDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                                        Action onSibExit = () => { if (Interlocked.Increment(ref sibDone) >= sibTotal) sibAllDone.TrySetResult(true); };
                                        launchDial(t0, true, false, 0, null, 0, onSibExit, sibCands[0], null);
                                        if (sibTotal >= 2)
                                            launchDial(t1, true, false, 0, null, 0, onSibExit, sibCands[1], null);
                                        using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                        {
                                            await Task.WhenAny(tcs.Task, sibAllDone.Task, Task.Delay(SiblingSpeculativeHeadStartMs, hsCts.Token)).ConfigureAwait(false);
                                            try { hsCts.Cancel(); } catch { }
                                        }
                                        if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                        {
                                            PooledTcpSocket b0 = unusedWarm;
                                            unusedWarm = null;
                                            if (sibTotal == 1)
                                            {
                                                launchDial(t1, true, b0 == null, 0, b0, 0, null, 0, null);
                                                launchOne(t2, true, true);
                                                launchOne(t3, true, true);
                                            }
                                            else
                                            {
                                                launchDial(t2, true, b0 == null, 0, b0, 0, null, 0, null);
                                                launchOne(t3, true, true);
                                            }
                                            await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                                        }
                                    }
                                    else
                                    {
                                        PooledTcpSocket b0 = unusedWarm;
                                        unusedWarm = null;
                                        launchDial(t0, true, b0 == null, 0, b0, 0, null, 0, null);
                                        launchOne(t1, true, true);
                                        launchOne(t2, true, true);
                                        launchOne(t3, true, true);
                                        await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                                    }
                                }
                            }

                            if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                            {
                                launchOne(unpen[0 % unpen.Count], false, false);
                                launchOne(unpen[1 % unpen.Count], false, false);
                                launchOne(pen.Count > 0 ? pen[0] : unpen[2 % unpen.Count], false, false);
                                await WaitWaveAsync(tcs.Task, 220, loseCts.Token).ConfigureAwait(false);
                            }

                            if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                            {
                                launchOne(ord[0], false, false);
                                launchOne(unpen[unpen.Count - 1], false, false);
                                Task allDone = allTasks.Count > 0 ? Task.WhenAll(allTasks.ToArray()) : Task.FromResult(0);
                                using (var delayCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                {
                                    Task timeout = Task.Delay(1800, delayCts.Token);
                                    await Task.WhenAny(tcs.Task, allDone, timeout).ConfigureAwait(false);
                                    try { delayCts.Cancel(); } catch { }
                                }
                            }
                        }
                        else
                        {
                            short firstTtl = ord[0];
                            PooledTcpSocket firstWarm = TryCheckoutWarmSocket(targetIpBe, dstPort, firstTtl);
                            if (firstWarm != null)
                            {
                                Interlocked.Increment(ref wave1PoolHits);
                                Interlocked.Increment(ref _warmPoolHits);
                            }
                            unusedWarm = firstWarm;

                            short t0 = ord[0];
                            short t1 = ord[1];
                            short t2 = ord[2];
                            short t3 = ord[3];
                            if (firstWarm != null && firstWarm.BoundCleanPort != 0)
                            {
                                var cleanSlotDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                                unusedWarm = null;
                                launchDial(firstWarm.Ttl, true, false, 0, firstWarm, 0, () => cleanSlotDone.TrySetResult(true), 0, firstWarm.Lease);
                                using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                {
                                    await Task.WhenAny(tcs.Task, cleanSlotDone.Task, Task.Delay(CleanPortWarmHeadStartMs, hsCts.Token)).ConfigureAwait(false);
                                    try { hsCts.Cancel(); } catch { }
                                }
                                if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                {
                                    CleanPortAcquisition acq2 = await TryAcquireCleanPortForRaceAsync(targetIpBe, loseCts.Token).ConfigureAwait(false);
                                    if (acq2.Port != 0)
                                    {
                                        bool ready2 = !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested;
                                        if (ready2 && acq2.WaitMs > 0)
                                        {
                                            try { await Task.Delay(acq2.WaitMs, loseCts.Token).ConfigureAwait(false); }
                                            catch { ready2 = false; }
                                            ready2 = ready2 && !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested;
                                        }
                                        if (ready2)
                                        {
                                            var cleanSlotDone2 = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                                            launchDial(acq2.Ttl, true, false, 0, null, acq2.Port, () => cleanSlotDone2.TrySetResult(true), 0, acq2.Lease);
                                            using (var hsCts2 = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                            {
                                                await Task.WhenAny(tcs.Task, cleanSlotDone2.Task, Task.Delay(CleanPortColdHeadStartMs, hsCts2.Token)).ConfigureAwait(false);
                                                try { hsCts2.Cancel(); } catch { }
                                            }
                                        }
                                        else
                                        {
                                            ReleaseCleanSrcPort(targetIpBe, acq2.Port, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: acq2.Lease);
                                        }
                                    }
                                }
                                if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                {
                                    launchOne(t1, true, true);
                                    launchOne(t2, true, true);
                                    launchOne(t3, true, true);
                                    await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                                }
                            }
                            else
                            {
                                CleanPortAcquisition acq = await TryAcquireCleanPortForRaceAsync(targetIpBe, loseCts.Token).ConfigureAwait(false);
                                if (acq.Port == 0 && _radar != null && !string.IsNullOrEmpty(parsedSni) &&
                                    !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                {
                                    bool radarFound = await _radar.TriggerOnDemandAndAwaitAdditionalAsync(parsedSni, targetIpBe, 800, loseCts.Token).ConfigureAwait(false);
                                    if (radarFound && !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                        acq = await TryAcquireCleanPortForRaceAsync(targetIpBe, loseCts.Token).ConfigureAwait(false);
                                }
                                if (acq.Port != 0)
                                {
                                    bool readyForClean = !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested;
                                    if (readyForClean && acq.WaitMs > 0)
                                    {
                                        try { await Task.Delay(acq.WaitMs, loseCts.Token).ConfigureAwait(false); }
                                        catch { readyForClean = false; }
                                        readyForClean = readyForClean && !tcs.Task.IsCompleted && !loseCts.IsCancellationRequested;
                                    }
                                    if (readyForClean)
                                    {
                                        var cleanSlotDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                                        launchDial(acq.Ttl, true, false, 0, null, acq.Port, () => cleanSlotDone.TrySetResult(true), 0, acq.Lease);
                                        using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                        {
                                            await Task.WhenAny(tcs.Task, cleanSlotDone.Task, Task.Delay(CleanPortColdHeadStartMs, hsCts.Token)).ConfigureAwait(false);
                                            try { hsCts.Cancel(); } catch { }
                                        }
                                        if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                        {
                                            PooledTcpSocket b0 = unusedWarm;
                                            unusedWarm = null;
                                            launchDial(t1, true, b0 == null, 0, b0, 0, null, 0, null);
                                            launchOne(t2, true, true);
                                            launchOne(t3, true, true);
                                            await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                                        }
                                    }
                                    else
                                    {
                                        ReleaseCleanSrcPort(targetIpBe, acq.Port, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: acq.Lease);
                                    }
                                }
                                else if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                {
                                    ushort[] sibCands = GetEnhancedSiblingCandidates(targetIpBe);
                                    if (sibCands.Length > 0)
                                    {
                                        int sibTotal = Math.Min(2, sibCands.Length);
                                        int sibDone = 0;
                                        var sibAllDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                                        Action onSibExit = () => { if (Interlocked.Increment(ref sibDone) >= sibTotal) sibAllDone.TrySetResult(true); };
                                        launchDial(t0, true, false, 0, null, 0, onSibExit, sibCands[0], null);
                                        if (sibTotal >= 2)
                                            launchDial(t1, true, false, 0, null, 0, onSibExit, sibCands[1], null);
                                        using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                        {
                                            await Task.WhenAny(tcs.Task, sibAllDone.Task, Task.Delay(SiblingSpeculativeHeadStartMs, hsCts.Token)).ConfigureAwait(false);
                                            try { hsCts.Cancel(); } catch { }
                                        }
                                        if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                                        {
                                            PooledTcpSocket b0 = unusedWarm;
                                            unusedWarm = null;
                                            if (sibTotal == 1)
                                            {
                                                launchDial(t1, true, b0 == null, 0, b0, 0, null, 0, null);
                                                launchOne(t2, true, true);
                                                launchOne(t3, true, true);
                                            }
                                            else
                                            {
                                                launchDial(t2, true, b0 == null, 0, b0, 0, null, 0, null);
                                                launchOne(t3, true, true);
                                            }
                                            await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                                        }
                                    }
                                    else
                                    {
                                        PooledTcpSocket b0 = unusedWarm;
                                        unusedWarm = null;
                                        launchDial(t0, true, b0 == null, 0, b0, 0, null, 0, null);
                                        launchOne(t1, true, true);
                                        launchOne(t2, true, true);
                                        launchOne(t3, true, true);
                                        await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                                    }
                                }
                            }

                            if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                            {
                                launchOne(ord[0], false, false);
                                launchOne(ord[1], false, false);
                                launchOne(ord[2], false, false);
                                await WaitWaveAsync(tcs.Task, 220, loseCts.Token).ConfigureAwait(false);
                            }

                            if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                            {
                                launchOne(ord[0], false, false);
                                launchOne(ord[3], false, false);
                                Task allDone = allTasks.Count > 0 ? Task.WhenAll(allTasks.ToArray()) : Task.FromResult(0);
                                using (var delayCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                                {
                                    Task timeout = Task.Delay(1800, delayCts.Token);
                                    await Task.WhenAny(tcs.Task, allDone, timeout).ConfigureAwait(false);
                                    try { delayCts.Cancel(); } catch { }
                                }
                            }
                        }
                    }
                }

                Interlocked.Exchange(ref raceEnded, 1);
                try { loseCts.Cancel(); } catch { }
                if (tcs.Task.Status == TaskStatus.RanToCompletion)
                {
                    WinResult wr = tcs.Task.Result;
                    if (ct.IsCancellationRequested && wr != null)
                    {
                        if (wr.UsedLeasedCleanPort)
                        {
                            AbortWithRst(wr.Sock);
                            ReleaseCleanSrcPort(targetIpBe, wr.LocalSrcPort, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: wr.Lease);
                        }
                        else if (wr.Sock != null)
                        {
                            try { wr.Sock.Close(); } catch { }
                        }
                        return null;
                    }
                    return wr;
                }
                return null;
            }
            catch
            {
                Interlocked.Exchange(ref raceEnded, 1);
                try { loseCts.Cancel(); } catch { }
                if (tcs.Task.Status == TaskStatus.RanToCompletion && tcs.Task.Result != null && tcs.Task.Result.Sock != null)
                {
                    WinResult wr = tcs.Task.Result;
                    if (!ct.IsCancellationRequested) return wr;
                    if (wr.UsedLeasedCleanPort)
                    {
                        AbortWithRst(wr.Sock);
                        ReleaseCleanSrcPort(targetIpBe, wr.LocalSrcPort, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: wr.Lease);
                    }
                    else
                    {
                        try { wr.Sock.Close(); } catch { }
                    }
                }
                return null;
            }
            finally
            {
                Interlocked.Exchange(ref raceEnded, 1);
                if (unusedWarm != null)
                {
                    ClosePooledSocket(targetIpBe, unusedWarm);
                    unusedWarm = null;
                }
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
                if (cur < 0)
                {
                    // Being pruned concurrently; spin once to observe removal.
                    Thread.SpinWait(4);
                    continue;
                }
                if (cur >= MaxConcurrentDialsPerIp) return false;
                if (_inFlightByIp.TryUpdate(targetIpBe, cur + 1, cur)) return true;
            }
        }

        private void ReleaseIpPermit(uint targetIpBe)
        {
            while (true)
            {
                int cur;
                if (!_inFlightByIp.TryGetValue(targetIpBe, out cur) || cur <= 0) return;
                if (_inFlightByIp.TryUpdate(targetIpBe, cur - 1, cur))
                    return;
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
            Func<Socket, byte[], int, long, ushort, bool, CleanPortLease, bool> tryClaimWin,
            ushort leasedCleanPort = 0,
            Action onAttemptExit = null,
            ushort speculativeBindPort = 0,
            CleanPortLease leasedCleanObj = null)
        {
            bool acquired = false;
            bool ipAcquired = false;
            Socket s = null;
            bool won = false;
            ushort activeCleanPort = (pooled != null && pooled.BoundCleanPort != 0) ? pooled.BoundCleanPort : leasedCleanPort;
            CleanPortLease activeCleanLease = (pooled != null && pooled.BoundCleanPort != 0) ? pooled.Lease : leasedCleanObj;
            bool cleanBindConflict = false;
            bool tcpConnected = false;
            bool cleanWasPooled = false;
            bool releasedClean = false;
            long dialStartSw = Stopwatch.GetTimestamp();
            try
            {
                await _dialGate.WaitAsync(loseCts.Token).ConfigureAwait(false);
                acquired = true;
                if (!TryAcquireIpPermit(targetIpBe))
                    return;
                ipAcquired = true;
                if (loseCts.IsCancellationRequested)
                    return;

                for (int attempt = 0; attempt < 2; attempt++)
                {
                    bool usedPool = (attempt == 0 && pooled != null && pooled.Sock != null);
                    long tcpRttMs;
                    if (usedPool)
                    {
                        s = pooled.Sock;
                        activeCleanPort = pooled.BoundCleanPort;
                        activeCleanLease = pooled.Lease;
                        tcpRttMs = pooled.ConnectRttMs;
                        tcpConnected = true;
                        cleanWasPooled = (activeCleanPort != 0);
                        pooled = null;
                    }
                    else
                    {
                        tcpConnected = false;
                        cleanWasPooled = false;
                        if (pooled != null && pooled.Sock != null)
                        {
                            ClosePooledSocket(targetIpBe, pooled);
                            pooled = null;
                        }
                        s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                        ConfigureSocket(s);
                        if (attempt == 0 && activeCleanPort != 0)
                        {
                            try { s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true); } catch { }
                            try
                            {
                                BindSpecificLocalPort(s, dstAddr, activeCleanPort);
                            }
                            catch (SocketException sex)
                            {
                                if (!IsBindConflict(sex)) throw;
                                Interlocked.Increment(ref _cleanPortBindFails);
                                AbortWithRst(s);
                                s = null;
                                ReleaseCleanSrcPort(targetIpBe, activeCleanPort, stalled: false, addressInUse: true, applyRecycleDelay: false, expectedLease: activeCleanLease);
                                activeCleanPort = 0;
                                activeCleanLease = null;
                                cleanBindConflict = true;
                                continue;
                            }
                        }
                        else if (attempt == 0 && activeCleanPort == 0 && speculativeBindPort >= 1024)
                        {
                            try { s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true); } catch { }
                            try
                            {
                                BindSpecificLocalPort(s, dstAddr, speculativeBindPort);
                            }
                            catch (SocketException sex)
                            {
                                if (!IsBindConflict(sex)) throw;
                                try { s.Close(); } catch { }
                                s = null;
                                speculativeBindPort = 0;
                                continue;
                            }
                        }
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
                            dialStartSw = tConn0;
                            try
                            {
                                await ConnectAsync(s, dstAddr, dstPort).ConfigureAwait(false);
                                tcpConnected = true;
                                if (activeCleanPort != 0)
                                    RecordCleanPortSynSuccess(targetIpBe, activeCleanPort);
                            }
                            catch (SocketException sex)
                            {
                                if (attempt == 0 && activeCleanPort != 0 && IsBindConflict(sex) && !loseCts.IsCancellationRequested)
                                {
                                    Interlocked.Increment(ref _cleanPortBindFails);
                                    AbortWithRst(s);
                                    s = null;
                                    ReleaseCleanSrcPort(targetIpBe, activeCleanPort, stalled: false, addressInUse: true, applyRecycleDelay: false, expectedLease: activeCleanLease);
                                    activeCleanPort = 0;
                                    activeCleanLease = null;
                                    cleanBindConflict = true;
                                    retryCold = true;
                                }
                                else if (attempt == 0 && activeCleanPort == 0 && speculativeBindPort >= 1024 && IsBindConflict(sex) && !loseCts.IsCancellationRequested)
                                {
                                    try { s.Close(); } catch { }
                                    s = null;
                                    speculativeBindPort = 0;
                                    retryCold = true;
                                }
                                else throw;
                            }
                            if (!retryCold)
                            {
                                tcpRttMs = Math.Max(1L, (Stopwatch.GetTimestamp() - tConn0) * 1000L / Stopwatch.Frequency);
                                if (loseCts.IsCancellationRequested) return;
                            }
                        }

                        if (!retryCold)
                        {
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
                                    if (activeCleanPort != 0)
                                    {
                                        AbortWithRst(s);
                                        ReleaseCleanSrcPort(targetIpBe, activeCleanPort, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: activeCleanLease);
                                        activeCleanPort = 0;
                                        activeCleanLease = null;
                                        s = null;
                                        return;
                                    }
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
                                                if (activeCleanPort != 0)
                                                {
                                                    AbortWithRst(s);
                                                    ReleaseCleanSrcPort(targetIpBe, activeCleanPort, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: activeCleanLease);
                                                    activeCleanPort = 0;
                                                    activeCleanLease = null;
                                                    s = null;
                                                    return;
                                                }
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
                                            ushort winLocalPort = activeCleanPort != 0 ? activeCleanPort : TryGetLocalPort(s);
                                            won = tryClaimWin(s, winBytes, total, tcpRttMs, winLocalPort, activeCleanPort != 0, activeCleanLease);
                                            break;
                                        }

                                        if (total >= 2 && resp[0] == 0x15 && resp[1] == 0x03)
                                        {
                                            if (usedPool && !loseCts.IsCancellationRequested)
                                            {
                                                if (activeCleanPort != 0)
                                                {
                                                    AbortWithRst(s);
                                                    ReleaseCleanSrcPort(targetIpBe, activeCleanPort, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: activeCleanLease);
                                                    activeCleanPort = 0;
                                                    activeCleanLease = null;
                                                    s = null;
                                                    return;
                                                }
                                                try { s.Close(); } catch { }
                                                s = null;
                                                retryCold = true;
                                            }
                                            break;
                                        }

                                        if (IsWinningServerResponse(resp, total, clientHello, clientHello.Length))
                                        {
                                            byte[] winBytes = new byte[total];
                                            Buffer.BlockCopy(resp, 0, winBytes, 0, total);
                                            ushort winLocalPort = activeCleanPort != 0 ? activeCleanPort : TryGetLocalPort(s);
                                            won = tryClaimWin(s, winBytes, total, tcpRttMs, winLocalPort, activeCleanPort != 0, activeCleanLease);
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
                    }

                    if (!retryCold) break;
                }
            }
            catch { }
            finally
            {
                if (pooled != null)
                {
                    if (pooled.BoundCleanPort != 0 && pooled.BoundCleanPort == activeCleanPort)
                    {
                        activeCleanPort = 0;
                        activeCleanLease = null;
                    }
                    ClosePooledSocket(targetIpBe, pooled);
                    pooled = null;
                }
                if (!won && s != null && !ReferenceEquals(s, getWinner()))
                {
                    if (activeCleanPort != 0) AbortWithRst(s);
                    else { try { s.Close(); } catch { } }
                }
                if (!won && activeCleanPort != 0)
                {
                    if (!cleanWasPooled && !tcpConnected && !cleanBindConflict)
                    {
                        long elapsedMs = (Stopwatch.GetTimestamp() - dialStartSw) * 1000L / Stopwatch.Frequency;
                        if (elapsedMs >= 350)
                        {
                            bool synEvict = RecordCleanPortSynFailAndShouldEvict(targetIpBe, activeCleanPort, hardTimeout: elapsedMs >= 900);
                            ReleaseCleanSrcPort(
                                targetIpBe,
                                activeCleanPort,
                                stalled: synEvict,
                                addressInUse: false,
                                applyRecycleDelay: false,
                                expectedLease: activeCleanLease,
                                customCooldownMs: synEvict ? 0 : CleanPortSynFailCooldownMs);
                            GgcCleanPortRadar radar = _radar;
                            if (radar != null) { try { radar.NotifyIpNeedsReplenish(targetIpBe); } catch { } }
                            releasedClean = true;
                        }
                    }
                    if (!releasedClean)
                        ReleaseCleanSrcPort(targetIpBe, activeCleanPort, stalled: false, addressInUse: cleanBindConflict, applyRecycleDelay: true, expectedLease: activeCleanLease);
                }
                if (onAttemptExit != null)
                {
                    try { onAttemptExit(); } catch { }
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

        internal static int AdjustChunkBoundaryAvoid0x17(byte[] buf, int off, int take, int len)
        {
            if (buf == null || len <= 0 || off < 0 || off >= len || take <= 0)
                return 0;
            int maxLen = Math.Min(len, buf.Length);
            if (off >= maxLen)
                return 0;
            if (off + take >= maxLen)
                return maxLen - off;
            if (buf[off + take] != 0x17)
                return take;

            int back = take;
            while (back > 64 && buf[off + back] == 0x17)
            {
                back--;
            }
            if (buf[off + back] != 0x17)
                return back;

            int fwd = take;
            while (off + fwd + 1 < maxLen && buf[off + fwd] == 0x17 && fwd < MaxClientHelloChunkBytes + 64)
            {
                fwd++;
            }
            if (off + fwd < maxLen && buf[off + fwd] != 0x17)
                return fwd;
            if (off + fwd + 1 == maxLen && fwd + 1 <= MaxClientHelloChunkBytes + 64)
                return fwd + 1;
            return take;
        }

        internal static int ComputeSafeFirstChunkLen(byte[] buf, int len)
        {
            if (buf == null || len <= 0) return 0;
            if (len > buf.Length) len = buf.Length;
            if (len <= MaxClientHelloChunkBytes) return len;
            string sni;
            int sniOff, sniLen, sidOff, sidLen, totalRecLen;
            bool isMultiPq;
            int firstTake = MaxClientHelloChunkBytes;
            if (TlsAndQuicParser.TryParseTlsClientHello(buf, 0, len, out sni, out sniOff, out sniLen, out sidOff, out sidLen, out totalRecLen, out isMultiPq) &&
                sniOff >= 0 && sniLen > 0 && sniOff - 9 < MaxClientHelloChunkBytes && sniOff + sniLen > MaxClientHelloChunkBytes)
            {
                firstTake = Math.Max(900, Math.Min(MaxClientHelloChunkBytes, sniOff - 16));
            }
            return AdjustChunkBoundaryAvoid0x17(buf, 0, firstTake, len);
        }

        internal static async Task SendClientHelloNoLsoAsync(Socket s, byte[] buf, int len, CancellationToken ct)
        {
            if (buf == null || len <= 0) return;
            if (len > buf.Length) len = buf.Length;
            int firstTake = ComputeSafeFirstChunkLen(buf, len);
            firstTake = AdjustChunkBoundaryAvoid0x17(buf, 0, firstTake, len);
            if (firstTake <= 0) firstTake = Math.Min(MaxClientHelloChunkBytes, len);
            await SendAllRangeAsync(s, buf, 0, firstTake, ct).ConfigureAwait(false);
            int off = firstTake;
            while (off < len)
            {
                // Send PQ ClientHello chunks back-to-back (<0.1ms) so KernelEngine reassembles instantly,
                // nudging every non-final boundary away from 0x17 so MainFilter (tcp.Payload[0] != 0x17) never misses a continuation chunk.
                int take = Math.Min(MaxClientHelloChunkBytes, len - off);
                if (off + take < len)
                {
                    take = AdjustChunkBoundaryAvoid0x17(buf, off, take, len);
                    if (take <= 0) take = Math.Min(MaxClientHelloChunkBytes, len - off);
                }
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
            Action onPostStall = null,
            Action onDataConfirmed = null,
            bool isLocalGgcIp = false,
            short winTtl = 0,
            CleanPortLease activeCleanLease = null,
            Action<Func<bool>> onBindIdlePreempt = null,
            Action onClientSilentAbortOverride = null,
            Action onCleanPortConfirmed = null,
            Action onServerAbortedRelease = null)
        {
            bool isLocalRtt = isLocalGgcIp;
            bool effectiveStallWatchdog = enableStallWatchdog && !isLocalRtt && initialServerBytes <= StallWatchMaxBytes;
            long stallLimitMs = stallWatchTimeoutMsOverride > 0 ? stallWatchTimeoutMsOverride : StallWatchTimeoutMs;
            long localLimit = localPostTimeoutMsOverride > 0 ? localPostTimeoutMsOverride : LocalPostStallTimeoutMs;
            long extLimit = extPostTimeoutMsOverride > 0 ? extPostTimeoutMsOverride : ComputeAdaptiveExternalPostStallMs(winTcpRttMs);
            long postLimitMs = isLocalRtt ? localLimit : extLimit;
            long partialTlsLimitMs = partialTlsTimeoutMsOverride > 0 ? partialTlsTimeoutMsOverride : PartialTlsRecordStallTimeoutMs;
            bool activePostFailover = enableGgcPostFailover && postLimitMs > 0;
            bool activePartialTlsWatch = enableGgcPostFailover && partialTlsLimitMs > 0;
            bool trackSilentExternalAbort = enableGgcPostFailover && !isLocalRtt;

            var watch = new SpliceWatchState
            {
                EnableGgcPostFailover = activePostFailover,
                TrackSilentExternalAbort = trackSilentExternalAbort,
                AbortServerOnClose = !isLocalRtt && enableGgcPostFailover,
                IsLocalRtt = isLocalRtt,
                AllowReusedH2PostWatch = isLocalRtt,
                ReusedLocalPostLimitMs = isLocalRtt ? Math.Max(LocalReusedH2PostStallTimeoutMs, postLimitMs) : 0,
                ExtPostLimitMs = extLimit,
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
            int idleGraceClosed = 0;
            int timerSlowed = 0;
            Timer stallTimer = null;
            watch.WakeTimer = () =>
            {
                if (Interlocked.Exchange(ref timerSlowed, 1) != 1)
                {
                    try { stallTimer?.Change(100, 100); } catch { }
                }
            };

            using (var pairCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            using (pairCts.Token.Register(() =>
            {
                if (Volatile.Read(ref stalled) != 0)
                {
                    AbortWithRst(server);
                    AbortWithRst(client);
                }
                else if (Volatile.Read(ref idleGraceClosed) != 0)
                {
                    AbortWithRst(server);
                    try { client.Shutdown(SocketShutdown.Send); } catch { }
                    try { client.Close(); } catch { }
                }
                else
                {
                    if (watch.AbortServerOnClose) AbortWithRst(server);
                    else { try { server.Close(); } catch { } }
                    try { client.Close(); } catch { }
                }
            }))
            {
                Func<long, bool> tryGracefulIdleClose = minIdleMs =>
                {
                    if (minIdleMs <= 0) return false;
                    if (Volatile.Read(ref watch.FlowProven) == 0 ||
                        Volatile.Read(ref watch.ClientClosed) != 0 ||
                        Volatile.Read(ref watch.PostWaiting) != 0 ||
                        Volatile.Read(ref watch.ServerWriteBlocked) != 0 ||
                        Volatile.Read(ref watch.TlsMidRecord) != 0 ||
                        Interlocked.Read(ref watch.IdleBlackholeArmedSw) != 0 ||
                        Interlocked.Read(ref watch.ProvenFlightBytes) != 0 ||
                        Volatile.Read(ref stalled) != 0 ||
                        Volatile.Read(ref idleGraceClosed) != 0)
                        return false;
                    try { if (client.Available > 0) return false; } catch { return false; }
                    long lastTx = Interlocked.Read(ref watch.LastClientTxSw);
                    long lastRx = Interlocked.Read(ref watch.LastServerRxSw);
                    long lastAct = lastTx > lastRx ? lastTx : lastRx;
                    if (lastAct <= 0) return false;
                    long idleMs = (Stopwatch.GetTimestamp() - lastAct) * 1000L / Stopwatch.Frequency;
                    if (idleMs < minIdleMs) return false;
                    if (Interlocked.CompareExchange(ref idleGraceClosed, 1, 0) != 0) return false;
                    if (Volatile.Read(ref stalled) != 0) return false;
                    AbortWithRst(server);
                    try { client.Shutdown(SocketShutdown.Send); } catch { }
                    try { pairCts.CancelAfter(150); } catch { }
                    return true;
                };
                Func<bool> preemptFn = !isLocalRtt && enableGgcPostFailover
                    ? (Func<bool>)(() => tryGracefulIdleClose(CleanPortIdlePreemptMsForTest))
                    : null;
                if (activeCleanLease != null && preemptFn != null)
                    activeCleanLease.TryPreemptIfIdle = preemptFn;
                if (onBindIdlePreempt != null && preemptFn != null)
                    onBindIdlePreempt(preemptFn);

                if (effectiveStallWatchdog || activePostFailover || activePartialTlsWatch)
                {
                    int provenPeriodMs = (ExternalKeepAliveIdleCloseMsForTest > 0 && ExternalKeepAliveIdleCloseMsForTest < 2000)
                        ? Math.Max(50, ExternalKeepAliveIdleCloseMsForTest / 2)
                        : 1000;
                    stallTimer = new Timer(_ =>
                    {
                        try
                        {
                            if (Volatile.Read(ref stalled) != 0 || Volatile.Read(ref idleGraceClosed) != 0) return;
                            long nowSw = Stopwatch.GetTimestamp();
                            if (Volatile.Read(ref watch.ServerWriteBlocked) != 0)
                            {
                                Interlocked.Exchange(ref watch.LastServerRxSw, nowSw);
                                if (Interlocked.Read(ref watch.PostArmedSw) > 0)
                                    Interlocked.Exchange(ref watch.PostArmedSw, nowSw);
                                if (Interlocked.Read(ref watch.PostFirstArmedSw) > 0)
                                    Interlocked.Exchange(ref watch.PostFirstArmedSw, nowSw);
                                if (Interlocked.Read(ref watch.IdleBlackholeArmedSw) > 0)
                                    Interlocked.Exchange(ref watch.IdleBlackholeArmedSw, nowSw);
                                return;
                            }
                            long lastRxSw = Interlocked.Read(ref watch.LastServerRxSw);
                            long silenceMs = (nowSw - lastRxSw) * 1000L / Stopwatch.Frequency;
                            long curSrvBytes = Interlocked.Read(ref watch.ServerBytes);

                            if (!isLocalRtt)
                            {
                                if (Volatile.Read(ref watch.FlowProven) != 0 && curSrvBytes > StallWatchMaxBytes &&
                                    Interlocked.Read(ref watch.IdleBlackholeArmedSw) == 0)
                                {
                                    if (Volatile.Read(ref timerSlowed) < 2 && Interlocked.Exchange(ref timerSlowed, 2) < 2)
                                    {
                                        try { stallTimer?.Change(provenPeriodMs, provenPeriodMs); } catch { }
                                    }
                                }
                                else if (curSrvBytes > StallWatchMaxBytes && curSrvBytes > watch.InitialServerBytes + 2048 &&
                                         Interlocked.Read(ref watch.IdleBlackholeArmedSw) == 0 &&
                                         Interlocked.CompareExchange(ref timerSlowed, 1, 0) == 0)
                                {
                                    try { stallTimer?.Change(500, 500); } catch { }
                                }
                            }
                            else if (curSrvBytes > watch.InitialServerBytes + PostFailoverEstablishedCutoffBytes &&
                                     Volatile.Read(ref watch.PostWaiting) == 0 &&
                                     Interlocked.CompareExchange(ref timerSlowed, 2, 0) == 0)
                            {
                                try { stallTimer?.Change(250, 250); } catch { }
                            }

                            if (watch.EnableGgcPostFailover && Volatile.Read(ref watch.ClientClosed) == 0 &&
                                Volatile.Read(ref watch.PostWaiting) != 0)
                            {
                                long armedSw = Interlocked.Read(ref watch.PostArmedSw);
                                long minAfterFirstPost = Volatile.Read(ref watch.TlsDesynced) == 0 ? 2048L : 512L;
                                bool isEstablishedLocalReused = watch.AllowReusedH2PostWatch &&
                                    ((Volatile.Read(ref watch.FirstClientPostSeen) != 0 &&
                                      curSrvBytes > Interlocked.Read(ref watch.ServerBytesAtFirstPost) + minAfterFirstPost) ||
                                     curSrvBytes > watch.InitialServerBytes + PostFailoverEstablishedCutoffBytes);
                                bool isProven = watch.IsFlowProven(curSrvBytes);
                                if (isProven)
                                {
                                    Interlocked.Exchange(ref watch.FlowProven, 1);
                                    Interlocked.Exchange(ref watch.PostWaiting, 0);
                                    Interlocked.Exchange(ref watch.PostFirstArmedSw, 0);
                                    goto skipPostWatch;
                                }
                                long effPostLimitMs = isEstablishedLocalReused ? watch.ReusedLocalPostLimitMs : postLimitMs;
                                if (armedSw > 0)
                                {
                                    long firstArmedSw = Interlocked.Read(ref watch.PostFirstArmedSw);
                                    long capMs = isLocalRtt ? (effPostLimitMs + 60L) : (effPostLimitMs + 500L);
                                    bool capHit = firstArmedSw > 0 &&
                                        ((nowSw - firstArmedSw) * 1000L / Stopwatch.Frequency) >= capMs;
                                    if ((((nowSw - armedSw) * 1000L / Stopwatch.Frequency) >= effPostLimitMs || capHit) &&
                                        Interlocked.CompareExchange(ref stalled, 1, 0) == 0)
                                    {
                                        Interlocked.Increment(ref _stalledPostResets);
                                        Interlocked.Increment(ref _stalledResets);
                                        Action postCb = onPostStall ?? onStall;
                                        if (postCb != null) { try { postCb(); } catch { } }
                                        AbortWithRst(server);
                                        AbortWithRst(client);
                                        try { pairCts.Cancel(); } catch { }
                                        return;
                                    }
                                }
                            }
                            skipPostWatch:

                            if (watch.EnableGgcPostFailover && !watch.IsLocalRtt && Volatile.Read(ref watch.ClientClosed) == 0)
                            {
                                long idleArmedSw = Interlocked.Read(ref watch.IdleBlackholeArmedSw);
                                if (idleArmedSw > 0)
                                {
                                    if (lastRxSw > idleArmedSw)
                                    {
                                        Interlocked.CompareExchange(ref watch.IdleBlackholeArmedSw, 0, idleArmedSw);
                                    }
                                    else if (((nowSw - idleArmedSw) * 1000L / Stopwatch.Frequency) >= IdleExternalBlackholeAbortMsForTest &&
                                             Interlocked.CompareExchange(ref stalled, 1, 0) == 0)
                                    {
                                        Interlocked.Increment(ref _stalledPostResets);
                                        Interlocked.Increment(ref _stalledResets);
                                        Action postCb = onPostStall ?? onStall;
                                        if (postCb != null) { try { postCb(); } catch { } }
                                        AbortWithRst(server);
                                        AbortWithRst(client);
                                        try { pairCts.Cancel(); } catch { }
                                        return;
                                    }
                                }
                                else if (ExternalKeepAliveIdleCloseMsForTest > 0)
                                {
                                    if (tryGracefulIdleClose(ExternalKeepAliveIdleCloseMsForTest))
                                        return;
                                }
                            }

                            if (activePartialTlsWatch &&
                                Volatile.Read(ref watch.FlowProven) == 0 &&
                                curSrvBytes <= watch.InitialServerBytes + PostFailoverEstablishedCutoffBytes &&
                                Volatile.Read(ref watch.TlsDesynced) == 0 &&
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
                                long got = curSrvBytes;
                                if (got >= StallWatchMinBytes && got <= StallWatchMaxBytes)
                                {
                                    bool tlsDesynced = Volatile.Read(ref watch.TlsDesynced) != 0;
                                    long lastClientTxSw = Interlocked.Read(ref watch.LastClientTxSw);
                                    long clientWaitMs = lastClientTxSw > 0 ? (nowSw - lastClientTxSw) * 1000L / Stopwatch.Frequency : 0L;
                                    bool midRecordStalled =
                                        ((!tlsDesynced && Volatile.Read(ref watch.TlsMidRecord) != 0) ||
                                         (tlsDesynced && Interlocked.Read(ref watch.LastServerChunkBytes) >= 1300)) &&
                                        silenceMs >= stallLimitMs;
                                    bool clientReqStalled =
                                        lastClientTxSw > lastRxSw &&
                                        Volatile.Read(ref watch.LastClientChunkBytes) >= 128 &&
                                        clientWaitMs >= stallLimitMs;
                                    if ((midRecordStalled || clientReqStalled) &&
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
                    }, null, 50, 50);
                }

                try
                {
                    Action onClientSilentAbort = trackSilentExternalAbort ? (onClientSilentAbortOverride ?? onPostStall) : null;
                    Action onSrvConfirmed = onDataConfirmed;
                    Action onCleanConfirmed = onCleanPortConfirmed;
                    int normalServerAbortFired = 0;
                    Action onNormalServerAbort = onServerAbortedRelease != null
                        ? (Action)(() =>
                        {
                            if (Volatile.Read(ref stalled) == 0 && Interlocked.Exchange(ref normalServerAbortFired, 1) == 0)
                                onServerAbortedRelease();
                        })
                        : null;
                    Task t1 = Task.Run(() => PumpAsync(client, server, true, watch, pairCts, onClientSilentAbort, null, null, onNormalServerAbort));
                    Task t2 = Task.Run(() => PumpAsync(server, client, false, watch, pairCts, null, onSrvConfirmed, onCleanConfirmed, onNormalServerAbort));
                    await Task.WhenAll(t1, t2).ConfigureAwait(false);
                }
                finally
                {
                    if (activeCleanLease != null)
                        activeCleanLease.TryPreemptIfIdle = null;
                    if (stallTimer != null)
                    {
                        try { stallTimer.Dispose(); } catch { }
                    }
                }
            }
        }

        private static async Task PumpAsync(Socket src, Socket dst, bool isClientToServer, SpliceWatchState watch, CancellationTokenSource pairCts, Action onClientSilentAbort, Action onDataConfirmed, Action onCleanPortConfirmed = null, Action onServerAbortedRelease = null)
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
                                long curSrvNow = Interlocked.Read(ref watch.ServerBytes);
                                bool flowProven = watch.IsFlowProven(curSrvNow);
                                if (flowProven)
                                {
                                    Interlocked.Exchange(ref watch.FlowProven, 1);
                                    Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                    if (prevTx > 0 && ((nowSw - prevTx) * 1000L / Stopwatch.Frequency) >= 400)
                                        Interlocked.Exchange(ref watch.ProvenFlightBytes, 0);
                                    long curProvFlight = Interlocked.Add(ref watch.ProvenFlightBytes, n);
                                    if (watch.EnableGgcPostFailover && !watch.IsLocalRtt && curProvFlight >= 700 &&
                                        Interlocked.Read(ref watch.IdleBlackholeArmedSw) == 0)
                                    {
                                        long lastSrvRxSw = Interlocked.Read(ref watch.LastServerRxSw);
                                        long idleMs = lastSrvRxSw > 0 ? (nowSw - lastSrvRxSw) * 1000L / Stopwatch.Frequency : 0L;
                                        if (idleMs >= IdleExternalBlackholeIdleMsForTest)
                                        {
                                            if (Interlocked.CompareExchange(ref watch.IdleBlackholeArmedSw, nowSw, 0) == 0)
                                            {
                                                if (Interlocked.Read(ref watch.LastServerRxSw) > lastSrvRxSw)
                                                    Interlocked.Exchange(ref watch.IdleBlackholeArmedSw, 0);
                                                else if (watch.WakeTimer != null)
                                                    watch.WakeTimer();
                                            }
                                        }
                                    }
                                }
                                else
                                {
                                    if (Volatile.Read(ref watch.PostWaiting) == 0 && prevTx > 0 &&
                                        ((nowSw - prevTx) * 1000L / Stopwatch.Frequency) >= 400)
                                    {
                                        Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                    }
                                    int minFlight = Volatile.Read(ref watch.FirstClientPostSeen) == 0 ? MinClientPostFlightBytes : 700;
                                    long curFlight = Interlocked.Add(ref watch.ClientFlightBytes, n);
                                    if (curFlight >= minFlight && Volatile.Read(ref watch.PostWaiting) == 0)
                                    {
                                        if (Interlocked.CompareExchange(ref watch.FirstClientPostSeen, 1, 0) == 0)
                                            Interlocked.Exchange(ref watch.ServerBytesAtFirstPost, Interlocked.Read(ref watch.ServerBytes));
                                        Interlocked.Exchange(ref watch.PostReplyBytes, 0);
                                        watch.ResetPostAppData();
                                        Interlocked.Exchange(ref watch.PostArmedSw, nowSw);
                                        Interlocked.Exchange(ref watch.PostFirstArmedSw, nowSw);
                                        Interlocked.Exchange(ref watch.PostWaiting, 1);
                                    }
                                    else if (Volatile.Read(ref watch.PostWaiting) != 0 && n >= 512)
                                    {
                                        long firstArmed = Interlocked.Read(ref watch.PostFirstArmedSw);
                                        long stretchCapMs = watch.AllowReusedH2PostWatch
                                            ? (watch.ReusedLocalPostLimitMs + 80L)
                                            : (watch.ExtPostLimitMs + 500L);
                                        long maxStretchSw = firstArmed > 0
                                            ? firstArmed + (stretchCapMs * Stopwatch.Frequency / 1000L)
                                            : nowSw;
                                        Interlocked.Exchange(ref watch.PostArmedSw, nowSw < maxStretchSw ? nowSw : maxStretchSw);
                                    }
                                }
                            }
                        }
                        else
                        {
                            long totalSrv = Interlocked.Add(ref watch.ServerBytes, n);
                            Interlocked.Exchange(ref watch.LastServerChunkBytes, n);
                            Interlocked.Exchange(ref watch.LastServerRxSw, Stopwatch.GetTimestamp());
                            if (Interlocked.Read(ref watch.IdleBlackholeArmedSw) != 0)
                                Interlocked.Exchange(ref watch.IdleBlackholeArmedSw, 0);
                            if (Interlocked.Read(ref watch.ProvenFlightBytes) != 0)
                                Interlocked.Exchange(ref watch.ProvenFlightBytes, 0);
                            bool wasPostWaiting = Volatile.Read(ref watch.PostWaiting) != 0;
                            watch.FeedServerTls(buf, 0, n, wasPostWaiting);
                            bool postConfirmed = (Volatile.Read(ref watch.FirstClientPostSeen) != 0 && totalSrv > Interlocked.Read(ref watch.ServerBytesAtFirstPost) + 2048) ||
                                                 totalSrv > watch.InitialServerBytes + 8192;
                            if (onDataConfirmed != null && postConfirmed &&
                                Interlocked.CompareExchange(ref watch.RecipeConfirmed, 1, 0) == 0)
                            {
                                try { onDataConfirmed(); } catch { }
                            }
                            long cleanBase = Volatile.Read(ref watch.FirstClientPostSeen) != 0
                                ? Interlocked.Read(ref watch.ServerBytesAtFirstPost)
                                : watch.InitialServerBytes;
                            if (onCleanPortConfirmed != null && totalSrv > cleanBase + CleanPortConfirmBytes &&
                                Interlocked.CompareExchange(ref watch.CleanPortConfirmed, 1, 0) == 0)
                            {
                                try { onCleanPortConfirmed(); } catch { }
                            }
                            if (trackPost)
                            {
                                bool flowProven = watch.IsFlowProven(totalSrv);
                                if (flowProven)
                                {
                                    Interlocked.Exchange(ref watch.FlowProven, 1);
                                    Interlocked.Exchange(ref watch.PostWaiting, 0);
                                    Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                    Interlocked.Exchange(ref watch.PostReplyBytes, 0);
                                    Interlocked.Exchange(ref watch.PostFirstArmedSw, 0);
                                }
                                else if (wasPostWaiting || Volatile.Read(ref watch.PostWaiting) != 0)
                                {
                                    long rep = Interlocked.Add(ref watch.PostReplyBytes, n);
                                    long prevSrv = totalSrv - n;
                                    bool tlsDesynced = watch.ServerTls == null || Volatile.Read(ref watch.TlsDesynced) != 0;
                                    bool established;
                                    if (watch.IsLocalRtt || watch.AllowReusedH2PostWatch)
                                    {
                                        if (!tlsDesynced)
                                        {
                                            established = Volatile.Read(ref watch.FirstClientPostSeen) != 0 &&
                                                          prevSrv > Interlocked.Read(ref watch.ServerBytesAtFirstPost) + 1024;
                                        }
                                        else
                                        {
                                            established = (prevSrv > watch.InitialServerBytes + 1024) ||
                                                          (Volatile.Read(ref watch.TlsRecordsCompleted) >= watch.InitialTlsRecordsCompleted + 2);
                                        }
                                    }
                                    else
                                    {
                                        // External GGC: never let TLS 1.3 Certificate+Finished (~3.8KB, 3 records) drop ackThreshold before the first video reply!
                                        established = Volatile.Read(ref watch.FirstClientPostSeen) != 0 &&
                                                      prevSrv > Interlocked.Read(ref watch.ServerBytesAtFirstPost) + 1024;
                                    }
                                    bool shouldDisarm;
                                    if (!tlsDesynced)
                                    {
                                        int postRealBytes = Volatile.Read(ref watch.PostRealAppBytes);
                                        int postRealMaxLen = Volatile.Read(ref watch.PostRealMaxRecLen);
                                        shouldDisarm = established
                                            ? (postRealBytes >= 160)
                                            : (postRealBytes >= 1400 || postRealMaxLen >= 1350);
                                    }
                                    else
                                    {
                                        int ackThreshold = established ? 32 : PostReplyAckMinBytes;
                                        shouldDisarm = rep >= ackThreshold;
                                    }
                                    if (shouldDisarm)
                                    {
                                        Interlocked.Exchange(ref watch.PostWaiting, 0);
                                        Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                        Interlocked.Exchange(ref watch.PostReplyBytes, 0);
                                        Interlocked.Exchange(ref watch.PostFirstArmedSw, 0);
                                        watch.ResetPostAppData();
                                    }
                                }
                                else if (n >= 128)
                                {
                                    // Reset flight counter only on substantive replies (>=128B) so a 35B WINDOW_UPDATE/PING cannot wipe between H2 HEADERS and DATA.
                                    Interlocked.Exchange(ref watch.ClientFlightBytes, 0);
                                }
                            }
                        }
                    }
                    if (!isClientToServer && watch != null) Volatile.Write(ref watch.ServerWriteBlocked, 1);
                    try
                    {
                        await SendAllAsync(dst, buf, n, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        if (!isClientToServer && watch != null)
                        {
                            Interlocked.Exchange(ref watch.LastServerRxSw, Stopwatch.GetTimestamp());
                            Volatile.Write(ref watch.ServerWriteBlocked, 0);
                        }
                    }
                }
            }
            catch
            {
                failed = true;
            }
            finally
            {
                ByteBufferPool.Return(buf);
                if (isClientToServer && watch != null)
                    Interlocked.Exchange(ref watch.ClientClosed, 1);
                if (isClientToServer && watch != null && watch.TrackSilentExternalAbort &&
                    onClientSilentAbort != null &&
                    Volatile.Read(ref watch.PostWaiting) != 0 &&
                    Interlocked.Read(ref watch.ServerBytes) <= (Volatile.Read(ref watch.FirstClientPostSeen) != 0 ? Interlocked.Read(ref watch.ServerBytesAtFirstPost) : watch.InitialServerBytes) + 2048)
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
                    if (watch != null && watch.AbortServerOnClose)
                    {
                        AbortWithRst(isClientToServer ? dst : src);
                        if (onServerAbortedRelease != null) { try { onServerAbortedRelease(); } catch { } }
                    }
                    try { pairCts.Cancel(); } catch { }
                }
                else if (isClientToServer && watch != null && watch.AbortServerOnClose)
                {
                    // Zero-TIME_WAIT external close: never send FIN to upstream GGC (avoids 120s Windows TIME_WAIT).
                    AbortWithRst(dst);
                    if (onServerAbortedRelease != null) { try { onServerAbortedRelease(); } catch { } }
                    try { pairCts.Cancel(); } catch { }
                }
                else
                {
                    if (!isClientToServer && watch != null && watch.AbortServerOnClose)
                    {
                        AbortWithRst(src);
                        if (onServerAbortedRelease != null) { try { onServerAbortedRelease(); } catch { } }
                    }
                    try { dst.Shutdown(SocketShutdown.Send); } catch { }
                    try { pairCts.CancelAfter(HalfCloseGraceMs); } catch { }
                }
            }
        }
    }
}
