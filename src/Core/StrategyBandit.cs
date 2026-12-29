using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.V6
{
    /// <summary>
    /// Per-/24 adaptive strategy selector for NetPulse Colexit v19.0 ("NullGate"):
    /// - 4096-subnet capacity with lock-synchronized subnet state reads/writes and off-hot-path reaper pruning.
    /// - New non-GGC and GGC flows start with ColexitNullGate.
    /// - Retransmissions of an unanswered ClientHello rotate immediately via attemptIndex.
    /// - Consecutive verified SH drops on a subnet advance its default strategy (4-drop anti-thrash once learned).
    /// - fakeTtl is derived from observed per-/24 SYN-ACK TTL without cloning global IspTopology on hot packets.
    /// - Persists to colexit-v19-state.json (importing only localGgcIps from legacy colexit-v18-state.json).
    /// </summary>
    public sealed class StrategyBandit
    {
        private sealed class TcpSubnetState
        {
            public TcpStrategyId Active = TcpStrategyId.ColexitNullGate;
            public int ConsecDrops;
            public int VerifiedWins;
            public long LastUsedTicks;
            public long LastRotatedTicks;
            public long PinnedCleanUntilTicks;
            public long LastDropTicks;
            public long LastRecoveryProbeTicks;
        }

        private sealed class QuicSubnetState
        {
            public QuicStrategyId Active = QuicStrategyId.MatchingDcidDecoy;
            public bool Alive;
            public int OkCount;
            public int FailStreak;
            public long LastUsedTicks;
            public long AliveUntilTicks;
        }

        public static readonly TcpStrategyId[] TcpRotationOrder =
        {
            TcpStrategyId.ColexitNullGate,
            TcpStrategyId.ColexitNullGateInOrder,
            TcpStrategyId.ColexitNullGateBadAck,
            TcpStrategyId.ColexitDualWave,
            TcpStrategyId.HostFakeSplitBadAck,
            TcpStrategyId.ColexitChronoWave,
            TcpStrategyId.SeqOvlMicroDisorder,
            TcpStrategyId.MultiDisorder6,
            TcpStrategyId.SeqOvlSplit,
            TcpStrategyId.BadAckMicroDisorder,
            TcpStrategyId.FakeBadTsDisorder,
            TcpStrategyId.FakeAutoTtlDisorder,
            TcpStrategyId.WhitelistSniPhantom
        };

        // Empirically proven winners on local & external GGC nodes (Colexit NullGate leads).
        public static readonly TcpStrategyId[] TcpGgcRotationOrder =
        {
            TcpStrategyId.ColexitNullGate,
            TcpStrategyId.ColexitNullGateInOrder,
            TcpStrategyId.ColexitNullGateBadAck,
            TcpStrategyId.ColexitChronoWave,
            TcpStrategyId.ColexitCleanDisorder,
            TcpStrategyId.ColexitBadSumDisorder,
            TcpStrategyId.SeqOvlMicroDisorder,
            TcpStrategyId.MultiDisorder6,
            TcpStrategyId.ColexitFakeBadSeqDisorder
        };

        private const int MaxEntries = 4096;
        private const int MaxLocalGgcIps = 16;
        private const int MaxCleanGgcPorts = 384;
        private const int RotateAfterConsecDrops = 2;
        private const int RotateAfterConsecDropsLearned = 4;
        private const int QuicAliveMinutes = 60;
        private const int QuicUpgradeAfterFails = 2;

        internal static string StatePathOverrideForTest { get; set; }

        private readonly object _persistLock = new object();
        private sealed class HopEntry
        {
            public int Hops;
            public long LastUsedTicks;
        }

        private readonly ConcurrentDictionary<uint, TcpSubnetState> _tcpBySlash24 = new ConcurrentDictionary<uint, TcpSubnetState>();
        private readonly ConcurrentDictionary<uint, QuicSubnetState> _quicBySlash24 = new ConcurrentDictionary<uint, QuicSubnetState>();
        private readonly ConcurrentDictionary<uint, HopEntry> _serverHopsBySlash24 = new ConcurrentDictionary<uint, HopEntry>();
        private int _serverHopsCount;
        private long _rotationsCount;
        private long _cutoffTtlRot;

        private IspTopology _topology = new IspTopology();
        public IspTopology Topology => Volatile.Read(ref _topology);
        public long RotationsCount => Interlocked.Read(ref _rotationsCount);

        public int QuicAliveCount
        {
            get
            {
                long now = DateTime.UtcNow.Ticks;
                int c = 0;
                foreach (var kv in _quicBySlash24)
                {
                    var st = kv.Value;
                    if (st == null) continue;
                    lock (st)
                    {
                        if (st.Alive && st.AliveUntilTicks > now) c++;
                    }
                }
                return c;
            }
        }

        public int ActiveQuicCutoffTtl => ResolveQuicCutoffTtlByKey(0);

        private static string DefaultStateDir =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetPulse");

        private static string StatePath =>
            !string.IsNullOrEmpty(StatePathOverrideForTest)
                ? StatePathOverrideForTest
                : Path.Combine(DefaultStateDir, "colexit-v19-state.json");

        private static string LegacyV18StatePath
        {
            get
            {
                if (!string.IsNullOrEmpty(StatePathOverrideForTest))
                {
                    string dir = Path.GetDirectoryName(StatePathOverrideForTest);
                    if (string.IsNullOrEmpty(dir)) return null;
                    string sibling = Path.Combine(dir, "colexit-v18-state.json");
                    return File.Exists(sibling) ? sibling : null;
                }
                return Path.Combine(DefaultStateDir, "colexit-v18-state.json");
            }
        }

        private static string LegacyV61StatePath =>
            Path.Combine(DefaultStateDir, "v61-state.json");

        public void UpdateServerHopEstimate(uint dstIp, byte synAckTtl)
        {
            if (dstIp == 0 || synAckTtl == 0 || IpUtil.IsPrivateOrLoopback(dstIp)) return;
            UpdateServerHopEstimateByKey(IpUtil.Slash24(dstIp), synAckTtl);
        }

        private static readonly int[] TcpFakeTtlDeltas = { 3, 2, 4, 3, 5, 2 };
        private static readonly int[] QuicCutoffTtlDeltas = { 3, 4, 2 };

        private static bool IsFakeAtSeqStrategy(TcpStrategyId s)
        {
            return s == TcpStrategyId.ColexitNullGate ||
                   s == TcpStrategyId.ColexitNullGateInOrder ||
                   s == TcpStrategyId.ColexitNullGateBadAck ||
                   s == TcpStrategyId.ColexitDualWave ||
                   s == TcpStrategyId.HostFakeSplitBadAck ||
                   s == TcpStrategyId.BadAckMicroDisorder ||
                   s == TcpStrategyId.FakeAutoTtlDisorder ||
                   s == TcpStrategyId.FakeBadTsDisorder ||
                   s == TcpStrategyId.WhitelistSniPhantom;
        }

        private static TcpStrategyId PickNextClean(TcpStrategyId[] order, TcpStrategyId start)
        {
            int pos = Array.IndexOf(order, start);
            if (pos < 0) pos = 0;
            for (int i = 1; i <= order.Length; i++)
            {
                TcpStrategyId cand = order[(pos + i) % order.Length];
                if (!IsFakeAtSeqStrategy(cand)) return cand;
            }
            return TcpStrategyId.SeqOvlMicroDisorder;
        }

        internal void UpdateServerHopEstimateByKey(uint s24Key, byte synAckTtl, long nowTicks = 0)
        {
            if (s24Key == 0 || synAckTtl == 0) return;
            int initTtl = synAckTtl <= 64 ? 64 : (synAckTtl <= 128 ? 128 : 255);
            int hops = initTtl - synAckTtl;
            if (hops < 1 || hops > 40) return;
            long now = nowTicks != 0 ? nowTicks : DateTime.UtcNow.Ticks;

            HopEntry existing;
            if (_serverHopsBySlash24.TryGetValue(s24Key, out existing) && existing != null)
            {
                if (Volatile.Read(ref existing.Hops) == hops &&
                    (now - Volatile.Read(ref existing.LastUsedTicks)) < TimeSpan.FromSeconds(60).Ticks)
                    return;
                Volatile.Write(ref existing.Hops, hops);
                Volatile.Write(ref existing.LastUsedTicks, now);
                return;
            }
            if (Volatile.Read(ref _serverHopsCount) >= MaxEntries + 512) return;
            if (_serverHopsBySlash24.TryAdd(s24Key, new HopEntry { Hops = hops, LastUsedTicks = now }))
                Interlocked.Increment(ref _serverHopsCount);
        }

        internal void ForceCleanStrategyByKey(uint s24Key, TcpStrategyId cleanStrat)
        {
            if (s24Key == 0) return;
            long now = DateTime.UtcNow.Ticks;
            TcpSubnetState st = _tcpBySlash24.GetOrAdd(s24Key, _ => new TcpSubnetState { Active = cleanStrat, LastUsedTicks = now });
            lock (st)
            {
                TcpStrategyId prev = st.Active;
                bool wasFakeAtSeq = IsFakeAtSeqStrategy(prev);
                st.Active = cleanStrat;
                Volatile.Write(ref st.ConsecDrops, 0);
                Volatile.Write(ref st.LastUsedTicks, now);
                Volatile.Write(ref st.LastRotatedTicks, now);
                Volatile.Write(ref st.PinnedCleanUntilTicks, now + TimeSpan.FromMinutes(15).Ticks);
                if (wasFakeAtSeq && prev != cleanStrat)
                    Interlocked.Increment(ref _rotationsCount);
            }
        }

        public int EstimateServerHops(uint dstIp)
        {
            if (dstIp == 0) return Math.Max(8, Topology.EstimatedTspuHop + 4);
            return EstimateServerHopsByKey(IpUtil.Slash24(dstIp));
        }

        internal int EstimateServerHopsByKey(uint s24Key, long nowTicks = 0)
        {
            HopEntry e;
            if (s24Key != 0 && _serverHopsBySlash24.TryGetValue(s24Key, out e) && e != null)
            {
                int h = Volatile.Read(ref e.Hops);
                if (h >= 1)
                {
                    Volatile.Write(ref e.LastUsedTicks, nowTicks != 0 ? nowTicks : DateTime.UtcNow.Ticks);
                    return h;
                }
            }
            return Math.Max(8, Topology.EstimatedTspuHop + 4);
        }

        internal bool TryGetLearnedServerHopsByKey(uint s24Key, out int hops, long nowTicks = 0)
        {
            hops = 0;
            HopEntry e;
            if (s24Key == 0 || !_serverHopsBySlash24.TryGetValue(s24Key, out e) || e == null)
                return false;
            int h = Volatile.Read(ref e.Hops);
            if (h < 1) return false;
            Volatile.Write(ref e.LastUsedTicks, nowTicks != 0 ? nowTicks : DateTime.UtcNow.Ticks);
            hops = h;
            return true;
        }

        internal void SeedHopForTest(uint s24Key, int hops, long lastUsedTicks)
        {
            var e = new HopEntry { Hops = hops, LastUsedTicks = lastUsedTicks };
            if (_serverHopsBySlash24.TryAdd(s24Key, e))
                Interlocked.Increment(ref _serverHopsCount);
            else
                _serverHopsBySlash24[s24Key] = e;
        }

        internal bool TryGetHopForTest(uint s24Key, out int hops)
        {
            hops = 0;
            HopEntry e;
            if (!_serverHopsBySlash24.TryGetValue(s24Key, out e) || e == null) return false;
            hops = Volatile.Read(ref e.Hops);
            return true;
        }

        internal void SetTopologyUpdatedUtcForTest(DateTime utc)
        {
            IspTopology t = Topology;
            if (t != null) t.UpdatedUtc = utc;
        }

        internal void SetLastRotatedTicksForTest(uint dstIp, long ticksUtc)
        {
            uint key = IpUtil.Slash24(dstIp);
            TcpSubnetState st;
            if (key != 0 && _tcpBySlash24.TryGetValue(key, out st) && st != null)
            {
                lock (st)
                {
                    st.LastRotatedTicks = ticksUtc;
                }
            }
        }

        internal int GetMaxLocalGgcIpsForTest => MaxLocalGgcIps;

        private int ResolveFakeTtlByKey(uint s24Key, int attemptIndex, long nowTicks = 0)
        {
            int serverHops = EstimateServerHopsByKey(s24Key, nowTicks);
            int delta = TcpFakeTtlDeltas[Math.Abs(attemptIndex % TcpFakeTtlDeltas.Length)];
            int t = serverHops - delta;
            if (serverHops <= 5)
            {
                int safe = Math.Max(1, serverHops - 2);
                if (t > safe) t = safe;
                if (t < 1) t = 1;
                return t;
            }
            int upper = Math.Min(32, serverHops - 1);
            if (t < 4) t = 4;
            if (t > upper) t = upper;
            return t;
        }

        public TcpStrategyId SelectTcpStrategy(uint dstIp, BypassMode mode, int attemptIndex, out int fakeTtl)
        {
            if (dstIp == 0 || IpUtil.IsPrivateOrLoopback(dstIp))
            {
                fakeTtl = 10;
                return TcpStrategyId.PlainPassthrough;
            }
            return SelectTcpStrategyByKey(IpUtil.Slash24(dstIp), mode, attemptIndex, out fakeTtl, IpUtil.IsGoogleVideoIp(dstIp));
        }

        internal TcpStrategyId SelectTcpStrategyByKey(uint s24Key, BypassMode mode, int attemptIndex, out int fakeTtl, bool isGgc = false, long nowTicks = 0)
        {
            fakeTtl = 10;
            if (s24Key == 0) return TcpStrategyId.PlainPassthrough;
            if (mode == BypassMode.Relay || mode == BypassMode.Gaming) return TcpStrategyId.PlainPassthrough;
            if (mode == BypassMode.WhitelistSni)
            {
                fakeTtl = ResolveFakeTtlByKey(s24Key, attemptIndex, nowTicks);
                return TcpStrategyId.WhitelistSniPhantom;
            }

            TcpStrategyId[] order = isGgc ? TcpGgcRotationOrder : TcpRotationOrder;
            TcpStrategyId chosen;
            TcpSubnetState st;
            long now = nowTicks != 0 ? nowTicks : DateTime.UtcNow.Ticks;
            if (_tcpBySlash24.TryGetValue(s24Key, out st) && st != null)
            {
                TcpStrategyId effActive;
                bool pinnedClean;
                if (attemptIndex <= 0)
                {
                    Volatile.Write(ref st.LastUsedTicks, now);
                    effActive = st.Active;
                    pinnedClean = Volatile.Read(ref st.PinnedCleanUntilTicks) > now;
                    long rotTicks = Volatile.Read(ref st.LastRotatedTicks);
                    if (rotTicks == 0) rotTicks = Volatile.Read(ref st.LastUsedTicks);
                    long probeTicks = Volatile.Read(ref st.LastRecoveryProbeTicks);
                    long recoveryTicks = TimeSpan.FromMinutes(20).Ticks;
                    if (effActive != order[0] &&
                        !pinnedClean &&
                        rotTicks > 0 &&
                        (now - rotTicks) >= recoveryTicks &&
                        (now - probeTicks) >= recoveryTicks)
                    {
                        lock (st)
                        {
                            long lockedRot = st.LastRotatedTicks > 0 ? st.LastRotatedTicks : st.LastUsedTicks;
                            if (st.Active != order[0] &&
                                st.PinnedCleanUntilTicks <= now &&
                                lockedRot > 0 &&
                                (now - lockedRot) >= recoveryTicks &&
                                (now - st.LastRecoveryProbeTicks) >= recoveryTicks)
                            {
                                st.PinnedCleanUntilTicks = 0;
                                st.LastRecoveryProbeTicks = now;
                                return order[0];
                            }
                            effActive = st.Active;
                            pinnedClean = st.PinnedCleanUntilTicks > now;
                        }
                    }
                }
                else
                {
                    lock (st)
                    {
                        st.LastUsedTicks = now;
                        effActive = st.Active;
                        pinnedClean = st.PinnedCleanUntilTicks > now;
                    }
                }
                if (isGgc && Array.IndexOf(TcpGgcRotationOrder, effActive) < 0)
                    effActive = TcpGgcRotationOrder[0];
                if (attemptIndex <= 0)
                {
                    chosen = effActive;
                }
                else
                {
                    int pos = Array.IndexOf(order, effActive);
                    if (pos < 0) pos = 0;
                    chosen = order[(pos + attemptIndex) % order.Length];
                }
                if (pinnedClean && IsFakeAtSeqStrategy(chosen))
                    chosen = PickNextClean(order, chosen);
            }
            else
            {
                chosen = attemptIndex <= 0 ? order[0] : order[attemptIndex % order.Length];
            }

            if (chosen != TcpStrategyId.ColexitNullGate &&
                chosen != TcpStrategyId.ColexitNullGateInOrder &&
                chosen != TcpStrategyId.ColexitNullGateBadAck &&
                chosen != TcpStrategyId.ColexitDualWave &&
                chosen != TcpStrategyId.HostFakeSplitBadAck &&
                chosen != TcpStrategyId.SeqOvlMicroDisorder &&
                chosen != TcpStrategyId.SeqOvlSplit &&
                chosen != TcpStrategyId.MultiDisorder6 &&
                chosen != TcpStrategyId.ColexitBadSumDisorder &&
                chosen != TcpStrategyId.ColexitCleanDisorder &&
                chosen != TcpStrategyId.ColexitChronoWave)
            {
                fakeTtl = ResolveFakeTtlByKey(s24Key, attemptIndex, now);
            }
            return chosen;
        }

        public QuicStrategyId SelectQuicStrategy(uint dstIp, out int cutoffTtl)
        {
            if (dstIp == 0 || IpUtil.IsPrivateOrLoopback(dstIp))
            {
                cutoffTtl = ResolveQuicCutoffTtlByKey(0);
                return QuicStrategyId.PlainPassthrough;
            }
            return SelectQuicStrategyByKey(IpUtil.Slash24(dstIp), out cutoffTtl);
        }

        internal QuicStrategyId SelectQuicStrategyByKey(uint s24Key, out int cutoffTtl)
        {
            cutoffTtl = ResolveQuicCutoffTtlByKey(s24Key);
            if (s24Key == 0) return QuicStrategyId.PlainPassthrough;

            long now = DateTime.UtcNow.Ticks;
            QuicSubnetState st;
            if (_quicBySlash24.TryGetValue(s24Key, out st) && st != null)
            {
                lock (st)
                {
                    st.LastUsedTicks = now;
                    if (st.Alive && st.AliveUntilTicks > now)
                        return st.Active;
                    if (st.FailStreak >= QuicUpgradeAfterFails)
                        return QuicStrategyId.MatchingDcidCutoff;
                    return st.Active;
                }
            }
            return QuicStrategyId.MatchingDcidDecoy;
        }

        private int ResolveQuicCutoffTtlByKey(uint s24Key)
        {
            int serverHops = s24Key != 0 ? EstimateServerHopsByKey(s24Key) : 13;
            int idx = Math.Abs((int)(Interlocked.Read(ref _cutoffTtlRot) % QuicCutoffTtlDeltas.Length));
            int t = serverHops - QuicCutoffTtlDeltas[idx];
            if (t < 5) t = 5;
            if (t > 16) t = 16;
            return t;
        }

        public void RecordTcpOutcome(uint dstIp, TcpStrategyId strat, bool verifiedBidirectional, bool isShDrop)
        {
            if (dstIp == 0 || IpUtil.IsPrivateOrLoopback(dstIp)) return;
            RecordTcpOutcomeByKey(IpUtil.Slash24(dstIp), strat, verifiedBidirectional, isShDrop, IpUtil.IsGoogleVideoIp(dstIp));
        }

        internal void RecordTcpOutcomeByKey(uint s24Key, TcpStrategyId strat, bool verifiedBidirectional, bool isShDrop, bool isGgc = false, long nowTicks = 0)
        {
            if (s24Key == 0) return;
            TcpStrategyId[] order = isGgc ? TcpGgcRotationOrder : TcpRotationOrder;
            long now = nowTicks != 0 ? nowTicks : DateTime.UtcNow.Ticks;
            TcpSubnetState st;
            if (!_tcpBySlash24.TryGetValue(s24Key, out st) || st == null)
            {
                TcpStrategyId initStrat = (isShDrop && !verifiedBidirectional)
                    ? order[0]
                    : ((isGgc && Array.IndexOf(TcpGgcRotationOrder, strat) < 0) ? TcpGgcRotationOrder[0] : strat);
                var created = new TcpSubnetState { Active = initStrat, LastUsedTicks = now };
                st = _tcpBySlash24.GetOrAdd(s24Key, created);
            }
            else if (verifiedBidirectional)
            {
                int wins = Volatile.Read(ref st.VerifiedWins);
                if (wins >= 16 &&
                    st.Active == strat &&
                    Volatile.Read(ref st.ConsecDrops) == 0 &&
                    Volatile.Read(ref st.PinnedCleanUntilTicks) <= now)
                {
                    if (wins < 1000000) Interlocked.Increment(ref st.VerifiedWins);
                    if (now - Volatile.Read(ref st.LastUsedTicks) > TimeSpan.FromSeconds(60).Ticks)
                        Volatile.Write(ref st.LastUsedTicks, now);
                    return;
                }
            }
            lock (st)
            {
                Volatile.Write(ref st.LastUsedTicks, now);
                if (verifiedBidirectional)
                {
                    if (Volatile.Read(ref st.PinnedCleanUntilTicks) > now && IsFakeAtSeqStrategy(strat))
                        return;
                    if (st.Active == order[0] && strat != order[0] &&
                        Volatile.Read(ref st.VerifiedWins) >= 2 && Volatile.Read(ref st.ConsecDrops) < RotateAfterConsecDrops)
                    {
                        st.Active = order[0];
                    }
                    else
                    {
                        st.Active = (isGgc && Array.IndexOf(TcpGgcRotationOrder, strat) < 0) ? TcpGgcRotationOrder[0] : strat;
                    }
                    if (Volatile.Read(ref st.VerifiedWins) < 1000000) Interlocked.Increment(ref st.VerifiedWins);
                    Volatile.Write(ref st.ConsecDrops, 0);
                }
                else if (isShDrop && strat != TcpStrategyId.PlainPassthrough)
                {
                    // Ignore late drops from stale strategies so parallel flows never cascade a healthy /24.
                    if (strat != st.Active) return;
                    if (Volatile.Read(ref st.VerifiedWins) >= 3 && st.LastDropTicks > 0 &&
                        (now - st.LastDropTicks) < TimeSpan.FromMilliseconds(1500).Ticks)
                        return;
                    st.LastDropTicks = now;
                    int drops = Interlocked.Increment(ref st.ConsecDrops);
                    int threshold = Volatile.Read(ref st.VerifiedWins) > 0 ? RotateAfterConsecDropsLearned : RotateAfterConsecDrops;
                    if (drops >= threshold)
                    {
                        Volatile.Write(ref st.ConsecDrops, 0);
                        Volatile.Write(ref st.VerifiedWins, 0);
                        int pos = Array.IndexOf(order, st.Active);
                        TcpStrategyId next = order[(pos < 0 ? 0 : pos + 1) % order.Length];
                        if (Volatile.Read(ref st.PinnedCleanUntilTicks) > now && IsFakeAtSeqStrategy(next))
                            next = PickNextClean(order, next);
                        st.Active = next;
                        Volatile.Write(ref st.LastRotatedTicks, now);
                        Interlocked.Increment(ref _rotationsCount);
                    }
                }
            }
        }

        public void RecordQuicOutcome(uint dstIp, QuicStrategyId strat, int usedTtl, bool inboundLongHeaderOk)
        {
            if (dstIp == 0 || IpUtil.IsPrivateOrLoopback(dstIp)) return;
            RecordQuicOutcomeByKey(IpUtil.Slash24(dstIp), strat, usedTtl, inboundLongHeaderOk);
        }

        internal void RecordQuicOutcomeByKey(uint s24Key, QuicStrategyId strat, int usedTtl, bool inboundLongHeaderOk)
        {
            if (s24Key == 0) return;
            long now = DateTime.UtcNow.Ticks;
            QuicSubnetState st = _quicBySlash24.GetOrAdd(s24Key, _ => new QuicSubnetState { Active = strat, LastUsedTicks = now });

            lock (st)
            {
                st.LastUsedTicks = now;
                if (inboundLongHeaderOk)
                {
                    st.OkCount++;
                    st.FailStreak = 0;
                    st.Active = strat == QuicStrategyId.PlainPassthrough ? QuicStrategyId.MatchingDcidDecoy : strat;
                    st.Alive = true;
                    st.AliveUntilTicks = now + TimeSpan.FromMinutes(QuicAliveMinutes).Ticks;
                }
                else
                {
                    st.FailStreak++;
                    if (st.FailStreak >= QuicUpgradeAfterFails)
                    {
                        st.Active = QuicStrategyId.MatchingDcidCutoff;
                        st.Alive = false;
                        st.AliveUntilTicks = 0;
                    }
                    else if (!st.Alive)
                        st.Alive = false;
                }
            }
        }

        public void NoteQuicTcpFallback(uint dstIp)
        {
            if (dstIp == 0 || IpUtil.IsPrivateOrLoopback(dstIp)) return;
            Interlocked.Increment(ref _cutoffTtlRot);
        }

        internal void NoteQuicTcpFallbackByKey(uint s24Key)
        {
            if (s24Key == 0) return;
            Interlocked.Increment(ref _cutoffTtlRot);
        }

        public bool HasLearnedTcpStrategy(uint dstIp)
        {
            if (dstIp == 0 || IpUtil.IsPrivateOrLoopback(dstIp)) return false;
            return HasLearnedTcpStrategyByKey(IpUtil.Slash24(dstIp));
        }

        internal bool HasLearnedTcpStrategyByKey(uint s24Key)
        {
            TcpSubnetState st;
            if (s24Key == 0 || !_tcpBySlash24.TryGetValue(s24Key, out st) || st == null)
                return false;
            lock (st)
            {
                return st.VerifiedWins > 0;
            }
        }

        public bool IsQuicAliveSlash24(uint dstIp)
        {
            if (dstIp == 0 || IpUtil.IsPrivateOrLoopback(dstIp)) return false;
            return IsQuicAliveByKey(IpUtil.Slash24(dstIp));
        }

        internal bool IsQuicAliveByKey(uint s24Key)
        {
            QuicSubnetState st;
            if (s24Key == 0 || !_quicBySlash24.TryGetValue(s24Key, out st) || st == null)
                return false;
            long now = DateTime.UtcNow.Ticks;
            lock (st)
            {
                return st.Alive && st.AliveUntilTicks > now;
            }
        }

        public string GetSummary()
        {
            IspTopology t = Topology;
            return string.Format(CultureInfo.InvariantCulture,
                "CoreHop={0} TspuHop~{1} MTU={2} H3Alive={3} Rot={4}",
                t.CoreMaxHop, t.EstimatedTspuHop, t.ActiveMtu, QuicAliveCount, RotationsCount);
        }

        public void ResetCache()
        {
            _tcpBySlash24.Clear();
            _quicBySlash24.Clear();
            _serverHopsBySlash24.Clear();
            Interlocked.Exchange(ref _serverHopsCount, 0);
            Interlocked.Exchange(ref _rotationsCount, 0);
            try { if (File.Exists(StatePath)) File.Delete(StatePath); } catch { }
        }

        public bool RecordLocalGgcIp(string ipStr)
        {
            if (string.IsNullOrWhiteSpace(ipStr)) return false;
            string trimmed = ipStr.Trim();
            uint ipBe = IpUtil.ParseIpv4Be(trimmed);
            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IpUtil.IsGoogleVideoIp(ipBe) ||
                IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                return false;
            string norm = IpUtil.FormatIpv4Be(ipBe);
            lock (_persistLock)
            {
                IspTopology t = Topology;
                if (t == null) return false;
                if (t.LocalGgcIps == null) t.LocalGgcIps = new List<string>();
                for (int i = 0; i < t.LocalGgcIps.Count; i++)
                {
                    if (string.Equals(t.LocalGgcIps[i], norm, StringComparison.Ordinal))
                        return false;
                }
                if (t.LocalGgcIps.Count >= MaxLocalGgcIps) return false;
                t.LocalGgcIps.Add(norm);
                return true;
            }
        }

        internal static bool TryParseCleanGgcPortEntry(string raw, out uint ipBe, out ushort port, out short ttl)
        {
            ipBe = 0;
            port = 0;
            ttl = 118;
            if (string.IsNullOrWhiteSpace(raw)) return false;
            string[] parts = raw.Trim().Split(':');
            if (parts.Length != 3) return false;
            uint parsedIp = IpUtil.ParseIpv4Be(parts[0].Trim());
            if (parsedIp == 0 || !IpUtil.IsGoogleVideoIp(parsedIp)) return false;
            int parsedPort;
            if (!int.TryParse(parts[1].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out parsedPort) ||
                parsedPort < 1024 || parsedPort > 65535)
                return false;
            int parsedTtl;
            if (!int.TryParse(parts[2].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out parsedTtl))
                parsedTtl = 118;
            short normTtl = (parsedTtl == 118 || parsedTtl == 119 || parsedTtl == 120 || parsedTtl == 122)
                ? (short)parsedTtl
                : (short)118;
            ipBe = parsedIp;
            port = (ushort)parsedPort;
            ttl = normTtl;
            return true;
        }

        public bool RecordCleanGgcPort(uint ipBe, ushort port, short ttl)
        {
            if (ipBe == 0 || port < 1024 || !IpUtil.IsGoogleVideoIp(ipBe)) return false;
            short normTtl = (ttl == 118 || ttl == 119 || ttl == 120 || ttl == 122) ? ttl : (short)118;
            string prefix = IpUtil.FormatIpv4Be(ipBe) + ":" + port.ToString(CultureInfo.InvariantCulture) + ":";
            string full = prefix + normTtl.ToString(CultureInfo.InvariantCulture);
            lock (_persistLock)
            {
                IspTopology t = Topology;
                if (t == null) return false;
                if (t.CleanGgcPorts == null) t.CleanGgcPorts = new List<string>();
                for (int i = 0; i < t.CleanGgcPorts.Count; i++)
                {
                    string cur = t.CleanGgcPorts[i];
                    if (string.Equals(cur, full, StringComparison.Ordinal))
                        return false;
                    if (cur != null && cur.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        t.CleanGgcPorts[i] = full;
                        return true;
                    }
                }
                if (t.CleanGgcPorts.Count >= MaxCleanGgcPorts)
                    t.CleanGgcPorts.RemoveAt(0);
                t.CleanGgcPorts.Add(full);
                return true;
            }
        }

        public bool RemoveCleanGgcPort(uint ipBe, ushort port)
        {
            if (ipBe == 0 || port < 1024) return false;
            string prefix = IpUtil.FormatIpv4Be(ipBe) + ":" + port.ToString(CultureInfo.InvariantCulture) + ":";
            lock (_persistLock)
            {
                IspTopology t = Topology;
                if (t == null || t.CleanGgcPorts == null) return false;
                bool removed = false;
                for (int i = t.CleanGgcPorts.Count - 1; i >= 0; i--)
                {
                    string cur = t.CleanGgcPorts[i];
                    if (cur != null && cur.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        t.CleanGgcPorts.RemoveAt(i);
                        removed = true;
                    }
                }
                return removed;
            }
        }

        public void Save()
        {
            lock (_persistLock)
            {
                try
                {
                    string path = StatePath;
                    string dir = Path.GetDirectoryName(path);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    var sb = new StringBuilder(1024);
                    IspTopology t = Topology;
                    var ggcList = new List<string>(MaxLocalGgcIps);
                    if (t.LocalGgcIps != null)
                    {
                        for (int i = 0; i < t.LocalGgcIps.Count && ggcList.Count < MaxLocalGgcIps; i++)
                        {
                            uint ipBe = IpUtil.ParseIpv4Be(t.LocalGgcIps[i]);
                            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IpUtil.IsGoogleVideoIp(ipBe) ||
                                IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                                continue;
                            string norm = IpUtil.FormatIpv4Be(ipBe);
                            if (!ggcList.Contains(norm)) ggcList.Add(norm);
                        }
                    }
                    string localGgcCsv = string.Join(",", ggcList.ToArray());
                    var cleanPortList = new List<string>(MaxCleanGgcPorts);
                    if (t.CleanGgcPorts != null)
                    {
                        for (int i = 0; i < t.CleanGgcPorts.Count && cleanPortList.Count < MaxCleanGgcPorts; i++)
                        {
                            uint cIp;
                            ushort cPort;
                            short cTtl;
                            if (!TryParseCleanGgcPortEntry(t.CleanGgcPorts[i], out cIp, out cPort, out cTtl))
                                continue;
                            string norm = IpUtil.FormatIpv4Be(cIp) + ":" +
                                cPort.ToString(CultureInfo.InvariantCulture) + ":" +
                                cTtl.ToString(CultureInfo.InvariantCulture);
                            if (!cleanPortList.Contains(norm)) cleanPortList.Add(norm);
                        }
                    }
                    string cleanGgcCsv = string.Join(",", cleanPortList.ToArray());
                    sb.Append("{\n");
                    sb.AppendFormat(CultureInfo.InvariantCulture,
                        "  \"networkKey\":\"{0}\",\"adapterId\":\"{1}\",\"adapterName\":\"{2}\",\"localIp\":\"{3}\",\"gatewayIp\":\"{4}\",\"coreHop\":{5},\"tspuHop\":{6},\"mtu\":{7},\"localGgcIps\":\"{8}\",\"cleanGgcPortsV2\":\"{9}\",\"updatedTicks\":{10},\"tcpSavedTicks\":{11},\n",
                        JsonLite.Escape(t.NetworkKey), JsonLite.Escape(t.AdapterId), JsonLite.Escape(t.AdapterName),
                        JsonLite.Escape(t.LocalIp), JsonLite.Escape(t.GatewayIp),
                        t.CoreMaxHop, t.EstimatedTspuHop, t.ActiveMtu, JsonLite.Escape(localGgcCsv), JsonLite.Escape(cleanGgcCsv), t.UpdatedUtc.Ticks, DateTime.UtcNow.Ticks);
                    sb.Append("  \"quic\":[\n");
                    long now = DateTime.UtcNow.Ticks;
                    bool first = true;
                    foreach (var kv in _quicBySlash24)
                    {
                        var st = kv.Value;
                        if (st == null) continue;
                        int qVal, okCount;
                        bool alive;
                        long aliveUntil;
                        lock (st)
                        {
                            qVal = (int)st.Active;
                            okCount = st.OkCount;
                            alive = st.Alive;
                            aliveUntil = st.AliveUntilTicks;
                        }
                        if (!alive || aliveUntil <= now || qVal < 1 || qVal > 2) continue;
                        if (!first) sb.Append(",\n");
                        first = false;
                        sb.AppendFormat(CultureInfo.InvariantCulture, "    {{\"s24\":{0},\"strat\":{1},\"ok\":{2}}}", kv.Key, qVal, okCount);
                    }
                    sb.Append("\n  ],\n  \"tcp\":[\n");
                    first = true;
                    long tcpIdleCutoff = now - TimeSpan.FromMinutes(60).Ticks;
                    foreach (var kv in _tcpBySlash24)
                    {
                        var st = kv.Value;
                        if (st == null) continue;
                        int tVal, wins;
                        long lastUsed;
                        lock (st)
                        {
                            tVal = (int)st.Active;
                            wins = st.VerifiedWins;
                            lastUsed = st.LastUsedTicks;
                        }
                        if (wins <= 0 || tVal < 1 || tVal > (int)TcpStrategyId.ColexitNullGateBadAck) continue;
                        if (tVal != (int)TcpRotationOrder[0] && lastUsed < tcpIdleCutoff) continue;
                        if (!first) sb.Append(",\n");
                        first = false;
                        sb.AppendFormat(CultureInfo.InvariantCulture, "    {{\"s24\":{0},\"strat\":{1},\"wins\":{2}}}", kv.Key, tVal, wins);
                    }
                    sb.Append("\n  ]\n}\n");
                    string tmp = path + ".tmp";
                    File.WriteAllText(tmp, sb.ToString(), Encoding.UTF8);
                    if (File.Exists(path))
                    {
                        try { File.Replace(tmp, path, null); return; }
                        catch { File.Delete(path); }
                    }
                    File.Move(tmp, path);
                }
                catch { }
            }
        }

        public void Load()
        {
            lock (_persistLock)
            {
                try
                {
                    string path = StatePath;
                    bool isLegacy = false;
                    bool isLegacyV18 = false;
                    if (!File.Exists(path))
                    {
                        string v18Path = LegacyV18StatePath;
                        if (!string.IsNullOrEmpty(v18Path) && File.Exists(v18Path))
                        {
                            path = v18Path;
                            isLegacyV18 = true;
                        }
                        else if (string.IsNullOrEmpty(StatePathOverrideForTest) && File.Exists(LegacyV61StatePath))
                        {
                            path = LegacyV61StatePath;
                            isLegacy = true;
                        }
                        else return;
                    }

                    string json = File.ReadAllText(path, Encoding.UTF8);
                    if (isLegacyV18)
                    {
                        // Import ONLY localGgcIps from legacy v18 state; do not carry over stale v18 strategy wins.
                        string legacyGgcCsv = ReadJsonString(json, "localGgcIps", "");
                        if (!string.IsNullOrEmpty(legacyGgcCsv))
                        {
                            IspTopology cur = Topology ?? new IspTopology();
                            if (cur.LocalGgcIps == null) cur.LocalGgcIps = new List<string>();
                            string[] parts = legacyGgcCsv.Split(',');
                            for (int i = 0; i < parts.Length && cur.LocalGgcIps.Count < MaxLocalGgcIps; i++)
                            {
                                uint ipBe = IpUtil.ParseIpv4Be(parts[i].Trim());
                                if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IpUtil.IsGoogleVideoIp(ipBe) ||
                                    IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                                    continue;
                                string norm = IpUtil.FormatIpv4Be(ipBe);
                                if (!cur.LocalGgcIps.Contains(norm)) cur.LocalGgcIps.Add(norm);
                            }
                            Volatile.Write(ref _topology, cur);
                        }
                        return;
                    }
                    var t = new IspTopology
                    {
                        NetworkKey = ReadJsonString(json, "networkKey", "default"),
                        AdapterId = ReadJsonString(json, "adapterId", ""),
                        AdapterName = ReadJsonString(json, "adapterName", ""),
                        LocalIp = ReadJsonString(json, "localIp", ""),
                        GatewayIp = ReadJsonString(json, "gatewayIp", ""),
                        CoreMaxHop = ReadJsonInt(json, "coreHop", 9),
                        EstimatedTspuHop = ReadJsonInt(json, "tspuHop", 11),
                        ActiveMtu = ReadJsonInt(json, "mtu", 1500),
                        FromCache = true
                    };
                    string localGgcCsv = ReadJsonString(json, "localGgcIps", "");
                    if (!string.IsNullOrEmpty(localGgcCsv))
                    {
                        string[] parts = localGgcCsv.Split(',');
                        for (int i = 0; i < parts.Length && t.LocalGgcIps.Count < MaxLocalGgcIps; i++)
                        {
                            uint ipBe = IpUtil.ParseIpv4Be(parts[i].Trim());
                            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IpUtil.IsGoogleVideoIp(ipBe) ||
                                IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                                continue;
                            string norm = IpUtil.FormatIpv4Be(ipBe);
                            if (!t.LocalGgcIps.Contains(norm)) t.LocalGgcIps.Add(norm);
                        }
                    }
                    long updTicks = ReadJsonLong(json, "updatedTicks", DateTime.UtcNow.Ticks);
                    if (updTicks > DateTime.MinValue.Ticks && updTicks <= DateTime.MaxValue.Ticks)
                        t.UpdatedUtc = new DateTime(updTicks, DateTimeKind.Utc);
                    Volatile.Write(ref _topology, t);

                    // Ignore old v61-state.json strategies because v7.0 TcpStrategyId enum IDs changed.
                    if (isLegacy) return;

                    long nowTicks = DateTime.UtcNow.Ticks;
                    long tcpSavedTicks = ReadJsonLong(json, "tcpSavedTicks", updTicks);
                    bool tcpStateStale = tcpSavedTicks > 0 && (nowTicks - tcpSavedTicks) > TimeSpan.FromHours(24).Ticks;
                    if (!tcpStateStale)
                    {
                        string cleanGgcCsv = ReadJsonString(json, "cleanGgcPortsV2", "");
                        if (!string.IsNullOrEmpty(cleanGgcCsv))
                        {
                            string[] parts = cleanGgcCsv.Split(',');
                            for (int i = 0; i < parts.Length && t.CleanGgcPorts.Count < MaxCleanGgcPorts; i++)
                            {
                                uint cIp;
                                ushort cPort;
                                short cTtl;
                                if (!TryParseCleanGgcPortEntry(parts[i], out cIp, out cPort, out cTtl))
                                    continue;
                                string norm = IpUtil.FormatIpv4Be(cIp) + ":" +
                                    cPort.ToString(CultureInfo.InvariantCulture) + ":" +
                                    cTtl.ToString(CultureInfo.InvariantCulture);
                                if (!t.CleanGgcPorts.Contains(norm)) t.CleanGgcPorts.Add(norm);
                            }
                        }
                    }
                    long aliveExp = nowTicks + TimeSpan.FromMinutes(QuicAliveMinutes).Ticks;
                    foreach (string obj in ExtractArrayObjects(json, "quic"))
                    {
                        uint s24 = (uint)ReadJsonLong(obj, "s24", 0);
                        int strat = ReadJsonInt(obj, "strat", 1);
                        int ok = ReadJsonInt(obj, "ok", 1);
                        if (s24 != 0 && strat >= 1 && strat <= 2)
                            _quicBySlash24[s24] = new QuicSubnetState { Active = (QuicStrategyId)strat, Alive = true, OkCount = ok, AliveUntilTicks = aliveExp, LastUsedTicks = nowTicks };
                    }
                    if (!tcpStateStale)
                    {
                        foreach (string obj in ExtractArrayObjects(json, "tcp"))
                        {
                            uint s24 = (uint)ReadJsonLong(obj, "s24", 0);
                            int strat = ReadJsonInt(obj, "strat", 1);
                            int wins = ReadJsonInt(obj, "wins", 1);
                            if (s24 != 0 && strat >= 1 && strat <= (int)TcpStrategyId.ColexitNullGateBadAck)
                            {
                                TcpStrategyId active = (TcpStrategyId)strat;
                                if (IpUtil.IsGoogleVideoIp(s24) &&
                                    (active == TcpStrategyId.ColexitDualWave || Array.IndexOf(TcpGgcRotationOrder, active) < 0))
                                    active = TcpStrategyId.ColexitNullGate;
                                _tcpBySlash24[s24] = new TcpSubnetState { Active = active, VerifiedWins = wins, LastUsedTicks = nowTicks, LastRotatedTicks = nowTicks };
                            }
                        }
                    }
                }
                catch { }
            }
        }

        public IspTopology DetectTopology(bool forceRefresh = false)
        {
            var sw = Stopwatch.StartNew();
            string adapterId = "", adapterName = "", localIp = "", gwIp = "", splitVpn = "";
            int mtu = 1500;
            try
            {
                int defIdx;
                bool isVpn;
                adapterName = NetTuner.GetActiveDefaultInterfaceName(out defIdx, out isVpn);
            }
            catch { }

            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    string desc = (ni.Name + " " + ni.Description).ToLowerInvariant();
                    if (desc.Contains("radmin")) { splitVpn = "Radmin VPN"; continue; }
                    if (desc.Contains("tap-") || desc.Contains("wintun") || desc.Contains("wireguard") || desc.Contains("netpulse")) continue;
                    IPInterfaceProperties props = ni.GetIPProperties();
                    if (props.GatewayAddresses.Count == 0) continue;
                    foreach (var g in props.GatewayAddresses)
                    {
                        if (g.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(g.Address))
                        {
                            gwIp = g.Address.ToString();
                            adapterId = ni.Id;
                            if (string.IsNullOrEmpty(adapterName)) adapterName = ni.Name ?? "";
                            var ip4 = props.GetIPv4Properties();
                            if (ip4 != null && ip4.Mtu >= 1200 && ip4.Mtu <= 1500) mtu = ip4.Mtu;
                            foreach (var u in props.UnicastAddresses)
                                if (u.Address.AddressFamily == AddressFamily.InterNetwork) { localIp = u.Address.ToString(); break; }
                            break;
                        }
                    }
                    if (!string.IsNullOrEmpty(gwIp)) break;
                }
            }
            catch { }

            string netKey = string.IsNullOrEmpty(gwIp) ? "default" : (adapterId + "|" + gwIp);
            IspTopology cur = Topology;
            if (!forceRefresh && cur != null && cur.NetworkKey == netKey &&
                cur.CoreMaxHop > 0 && (DateTime.UtcNow - cur.UpdatedUtc).TotalHours < 24)
            {
                sw.Stop();
                cur.FromCache = true;
                cur.ScanLatencyMs = (int)sw.ElapsedMilliseconds;
                cur.AdapterName = adapterName;
                cur.LocalIp = string.IsNullOrEmpty(cur.LocalIp) ? localIp : cur.LocalIp;
                cur.GatewayIp = string.IsNullOrEmpty(cur.GatewayIp) ? gwIp : cur.GatewayIp;
                cur.SplitVpnName = splitVpn;
                return cur;
            }

            if (!forceRefresh)
            {
                Load();
                cur = Topology;
                if (cur != null && cur.NetworkKey == netKey &&
                    cur.CoreMaxHop > 0 && (DateTime.UtcNow - cur.UpdatedUtc).TotalHours < 24)
                {
                    sw.Stop();
                    cur.FromCache = true;
                    cur.ScanLatencyMs = (int)sw.ElapsedMilliseconds;
                    cur.AdapterName = adapterName;
                    cur.SplitVpnName = splitVpn;
                    return cur;
                }
            }

            int coreHop = Math.Max(7, cur != null ? cur.EstimatedTspuHop - 2 : 9);
            try
            {
                var target = IPAddress.Parse("198.41.0.4");
                int minFound = int.MaxValue;
                using (var cts = new CancellationTokenSource(110))
                {
                    var tasks = new List<Task>(8);
                    for (int ttl = 6; ttl <= 13; ttl++)
                    {
                        int t = ttl;
                        tasks.Add(Task.Run(() =>
                        {
                            try
                            {
                                using (var ping = new Ping())
                                {
                                    var opt = new PingOptions(t, true);
                                    var rep = ping.Send(target, 80, new byte[16], opt);
                                    if (rep != null && rep.Status == IPStatus.Success)
                                    {
                                        int cur = Volatile.Read(ref minFound);
                                        while (t < cur)
                                        {
                                            int prev = Interlocked.CompareExchange(ref minFound, t, cur);
                                            if (prev == cur) break;
                                            cur = prev;
                                        }
                                    }
                                }
                            }
                            catch { }
                        }, cts.Token));
                    }
                    Task.WaitAll(tasks.ToArray(), 115);
                    cts.Cancel();
                }
                if (minFound < int.MaxValue) coreHop = Math.Max(6, Math.Min(14, minFound - 2));
            }
            catch { }

            sw.Stop();
            var prof = new IspTopology
            {
                NetworkKey = netKey,
                AdapterId = adapterId,
                AdapterName = adapterName,
                LocalIp = localIp,
                GatewayIp = gwIp,
                SplitVpnName = splitVpn,
                CoreMaxHop = coreHop,
                EstimatedTspuHop = Math.Max(6, Math.Min(16, coreHop + 2)),
                ActiveMtu = mtu,
                DirectQuicBlocked = true,
                ScanLatencyMs = (int)sw.ElapsedMilliseconds,
                FromCache = false,
                UpdatedUtc = DateTime.UtcNow
            };
            if (cur != null && cur.NetworkKey == netKey && cur.LocalGgcIps != null && cur.LocalGgcIps.Count > 0)
            {
                lock (_persistLock)
                {
                    for (int i = 0; i < cur.LocalGgcIps.Count && prof.LocalGgcIps.Count < MaxLocalGgcIps; i++)
                    {
                        string ip = cur.LocalGgcIps[i];
                        if (!string.IsNullOrEmpty(ip) && !prof.LocalGgcIps.Contains(ip))
                            prof.LocalGgcIps.Add(ip);
                    }
                }
            }
            if (cur != null && cur.NetworkKey == netKey &&
                string.Equals(cur.LocalIp, localIp, StringComparison.Ordinal) &&
                cur.CleanGgcPorts != null && cur.CleanGgcPorts.Count > 0)
            {
                lock (_persistLock)
                {
                    for (int i = 0; i < cur.CleanGgcPorts.Count && prof.CleanGgcPorts.Count < MaxCleanGgcPorts; i++)
                    {
                        string entry = cur.CleanGgcPorts[i];
                        if (!string.IsNullOrEmpty(entry) && !prof.CleanGgcPorts.Contains(entry))
                            prof.CleanGgcPorts.Add(entry);
                    }
                }
            }
            Volatile.Write(ref _topology, prof);
            Save();
            return prof;
        }

        public void PruneStaleEntries()
        {
            PruneIfNeeded(_tcpBySlash24, s =>
            {
                if (s == null) return 0L;
                lock (s) return s.LastUsedTicks;
            });
            PruneIfNeeded(_quicBySlash24, s =>
            {
                if (s == null) return 0L;
                lock (s) return s.LastUsedTicks;
            });

            PruneIfNeeded(_serverHopsBySlash24, e => e != null ? Volatile.Read(ref e.LastUsedTicks) : 0L);
            Interlocked.Exchange(ref _serverHopsCount, _serverHopsBySlash24.Count);
        }

        private static string ReadJsonString(string json, string key, string def)
        {
            string pat = "\"" + key + "\":\"";
            int i = json.IndexOf(pat, StringComparison.Ordinal);
            if (i < 0) return def;
            i += pat.Length;
            int e = json.IndexOf('"', i);
            while (e > i && json[e - 1] == '\\') e = json.IndexOf('"', e + 1);
            return e > i ? json.Substring(i, e - i).Replace("\\\"", "\"").Replace("\\\\", "\\") : def;
        }

        private static int ReadJsonInt(string json, string key, int def) => (int)ReadJsonLong(json, key, def);

        private static long ReadJsonLong(string json, string key, long def)
        {
            string pat = "\"" + key + "\":";
            int i = json.IndexOf(pat, StringComparison.Ordinal);
            if (i < 0) return def;
            i += pat.Length;
            while (i < json.Length && json[i] == ' ') i++;
            int e = i;
            if (e < json.Length && json[e] == '-') e++;
            while (e < json.Length && json[e] >= '0' && json[e] <= '9') e++;
            long val;
            return long.TryParse(json.Substring(i, e - i), NumberStyles.Integer, CultureInfo.InvariantCulture, out val) ? val : def;
        }

        private static List<string> ExtractArrayObjects(string json, string arrayKey)
        {
            var res = new List<string>();
            string pat = "\"" + arrayKey + "\":[";
            int i = json.IndexOf(pat, StringComparison.Ordinal);
            if (i < 0) return res;
            int end = json.IndexOf(']', i + pat.Length);
            if (end < 0) return res;
            int p = i + pat.Length;
            while (p < end)
            {
                int os = json.IndexOf('{', p);
                if (os < 0 || os >= end) break;
                int oe = json.IndexOf('}', os);
                if (oe < 0 || oe >= end) break;
                res.Add(json.Substring(os, oe - os + 1));
                p = oe + 1;
            }
            return res;
        }

        private static void PruneIfNeeded<T>(ConcurrentDictionary<uint, T> dict, Func<T, long> getTicks)
        {
            if (dict.Count <= MaxEntries) return;
            var list = new List<KeyValuePair<uint, long>>(dict.Count);
            foreach (var kv in dict) list.Add(new KeyValuePair<uint, long>(kv.Key, getTicks(kv.Value)));
            list.Sort((a, b) => a.Value.CompareTo(b.Value));
            int drop = Math.Min(list.Count, Math.Max(list.Count - (MaxEntries * 3) / 4, list.Count / 4));
            for (int i = 0; i < drop; i++) { T ig; dict.TryRemove(list[i].Key, out ig); }
        }

        public static bool IsLikelyCdnOrBlockedCandidate(uint ipBe)
        {
            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe)) return false;
            uint a = ipBe >> 24;
            uint b = (ipBe >> 16) & 0xFF;
            if (a == 142 && (b == 250 || b == 251)) return true;
            if (a == 172 && (b == 217 || b == 253 || (b >= 64 && b <= 71))) return true;
            if (a == 192 && b == 178) return true;
            if (a == 173 && b == 194) return true;
            if (a == 74 && b == 125) return true;
            if (a == 209 && b == 85 && ((ipBe >> 8) & 0xFF) >= 128) return true;
            if (a == 104 && b >= 16 && b <= 31) return true;
            if (a == 162 && (b == 158 || b == 159)) return true;
            if (a == 149 && b == 154) return true;
            if (a == 91 && b == 108) return true;
            if (a == 57 && b >= 144 && b <= 147) return true;
            if (a == 157 && b == 240) return true;
            if (a == 87 && b == 245 && ((ipBe >> 8) & 0xFF) >= 192) return true;
            return false;
        }
    }
}
