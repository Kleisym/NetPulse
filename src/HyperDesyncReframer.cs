using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    public enum HyperOutboundRecipe
    {
        None = 0,
        KernelBadSumDisorder = 1,
        KernelBadAckMd5Disorder = 2,
        UserspaceOobMicro = 3,
        UserspaceCompact4Tcp16 = 4,
        UserspaceOobRaw = 5,
        KernelNoAckFlagDisorder = 6,
        KernelBadAckSplit = 7
    }

    public struct HyperReframedHint
    {
        public int TotalLen;
        public int RelSniStart;
        public int RelSniEnd;
        public string SniHost;
    }

    /// <summary>
    /// NetPulse v2.5.4 Proprietary Dual-Layer HyperDesync Engine (Hyper-Turbo Multi-Browser):
    /// Selective Shadow-NAT TLS Record Re-Framer x Kernel L4 Desync + 3-Wave ECMP Multi-Recipe Hedge
    /// + Healthy GGC Sibling Failover + Zero-Parse 128KB Pooled IOCP Splice.
    /// Zero Wintun, zero NRPT, zero WARP, zero MITM/CA (100% TLS 1.3 / X25519MLKEM768 transcript-exact).
    /// </summary>
    public sealed class HyperDesyncReframer : IDisposable
    {
        public const int DefaultPort = 10812;
        public const int MaxFallbackPort = 10830;
        public const int PortReleaseGraceMs = 1200;
        public const int MaxConcurrentHedgeLegs = 160;
        public const int ClientHelloReadTimeoutMs = 3500;
        public const int MaxClientHelloBufferBytes = 20480;
        public const int MinHedgeDelayMs = 65;
        public const int MaxHedgeDelayMs = 140;
        public const int LegConnectTimeoutMs = 1200;
        public const int LegFirstByteTimeoutMs = 1800;
        public const int RaceOverallTimeoutMs = 2600;
        public const int LocalGgcRaceOverallTimeoutMs = 1200;
        public const int ServerHelloAlertGraceMs = 20;
        public const int HalfCloseWatchdogMs = 15000;
        public const int RecipeCacheTtlMinutes = 15;
        public const int ProvisionalRecipeCacheTtlMinutes = 3;
        public const int VerifiedMinRxBytes = 32768;
        public const int IspVerifiedMinRxBytes = 65536;
        public const int VerifiedMinElapsedMs = 2000;
        public const int EarlyFailureMaxRxBytes = 65536;
        public const int EarlyFailureMaxElapsedMs = 10000;
        public const int MaxConcurrentLegsPerHost = 64;
        public const int MaxConcurrentPrimaryLegsPerHost = 32;
        public const int ReservedHedgeLegsPerHost = 32;
        public const int WinnerIpSoftQuarantineSeconds = 30;
        public const int SuspectedClusterTtlSeconds = 30;
        public const int ProbeCoalesceWaitMs = 45;
        public const int MaxRecipeCacheEntries = 1024;
        public const int SocketBufferSize = 4194304;     // 4 MB kernel R/S buffers (matches BypassProxyEngine; fixes 512KB RWIN 58 Mbps cap on 70ms RTT!)
        public const int BulkSocketBufferSize = 8388608; // 8 MB bulk kernel recv/send buffers (upsized at >= 256KB RX)
        public const int BulkUpsizeThresholdBytes = 262144;
        public const int SpliceBufferSize = 131072;
        public const int MaxPooledSpliceBuffers = 32;
        public const int MaxPooledHelloBuffers = 32;
        public const int MaxChunkPayloadBytes = 512;
        private static readonly int[] CommonMssBoundaries = new int[] { 1360, 1440, 1448, 1452, 1460 };

        private struct HyperPortKey : IEquatable<HyperPortKey>
        {
            public readonly ushort LocalPort;
            public readonly uint DstIpHostOrder;

            public HyperPortKey(ushort localPort, uint dstIpHostOrder)
            {
                LocalPort = localPort;
                DstIpHostOrder = dstIpHostOrder;
            }

            public bool Equals(HyperPortKey other)
            {
                return LocalPort == other.LocalPort && DstIpHostOrder == other.DstIpHostOrder;
            }

            public override bool Equals(object obj)
            {
                if (obj is HyperPortKey)
                {
                    return Equals((HyperPortKey)obj);
                }
                return false;
            }

            public override int GetHashCode()
            {
                unchecked
                {
                    return ((int)LocalPort * 397) ^ (int)DstIpHostOrder;
                }
            }
        }

        private sealed class RecipeCacheEntry
        {
            public HyperOutboundRecipe Recipe;
            public long ExpiresAtTicks;
            public int ConsecutiveFailures;
            public bool IsVerified;
        }

        private sealed class ActiveProbeSlot
        {
            public readonly TaskCompletionSource<HyperOutboundRecipe> Tcs =
                new TaskCompletionSource<HyperOutboundRecipe>(TaskCreationOptions.RunContinuationsAsynchronously);
            public int Completed;
        }

        private sealed class HostGateEntry
        {
            public readonly SemaphoreSlim Gate = new SemaphoreSlim(MaxConcurrentLegsPerHost, MaxConcurrentLegsPerHost);
            public readonly SemaphoreSlim PrimaryGate = new SemaphoreSlim(MaxConcurrentPrimaryLegsPerHost, MaxConcurrentPrimaryLegsPerHost);
            public long LastTouchTicks;
        }

        private sealed class SuspectedClusterEntry
        {
            public HyperOutboundRecipe BadRecipe;
            public long ExpiresAtTicks;
        }

        private sealed class OutboundPortEntry
        {
            public HyperOutboundRecipe Recipe;
            public HyperReframedHint Hint;
        }

        // Static O(1) coordination registry shared with WinDivertEngine Handle 4 (Shadow-NAT) & Handle 1 (Kernel L4 Desync)
        private static readonly ConcurrentDictionary<HyperPortKey, OutboundPortEntry> _activeOutboundRecipes =
            new ConcurrentDictionary<HyperPortKey, OutboundPortEntry>();

        private static readonly ConcurrentDictionary<HyperPortKey, long> _releasedPortDeadlines =
            new ConcurrentDictionary<HyperPortKey, long>();

        private static readonly ConcurrentDictionary<ushort, int> _activePortRefCounts =
            new ConcurrentDictionary<ushort, int>();

        private static readonly ConcurrentStack<byte[]> _spliceBufferPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> _helloBufferPool = new ConcurrentStack<byte[]>();
        private static readonly SemaphoreSlim _hedgeLegGate =
            new SemaphoreSlim(MaxConcurrentHedgeLegs, MaxConcurrentHedgeLegs);
        private static readonly byte[] _keepAliveValues = BuildTcpKeepAliveValues(1u, 30000u, 5000u);

        private readonly Func<ushort, uint> _origDstLookup;
        private readonly ConcurrentDictionary<string, RecipeCacheEntry> _winningRecipes =
            new ConcurrentDictionary<string, RecipeCacheEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, SuspectedClusterEntry> _suspectedClusters =
            new ConcurrentDictionary<string, SuspectedClusterEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, ActiveProbeSlot> _activeProbes =
            new ConcurrentDictionary<string, ActiveProbeSlot>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, HostGateEntry> _hostLegGates =
            new ConcurrentDictionary<string, HostGateEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<uint, long> _softQuarantinedIps =
            new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<string, long> _foreignGgcRawFirstUntilTicks =
            new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<long, Action> _activeSessionTeardowns =
            new ConcurrentDictionary<long, Action>();

        private TcpListener _listener;
        private Thread _acceptThread;
        private volatile bool _running;
        private int _port = DefaultPort;
        private long _nextSessionId;
        private int _activeSessionsCount;
        private long _totalWinsCount;
        private long _totalHedgeWinsCount;
        private long _totalSiblingWinsCount;
        private long _totalFailuresCount;
        private long _totalSaturationCount;
        private long _totalPostTlsFailuresCount;
        private long _totalVerifiedPromotionsCount;

        // Test hooks (zero effect in production)
        internal int TargetPortOverrideForTest { get; set; }
        internal int HedgeDelayMsOverrideForTest { get; set; }
        internal int RaceTimeoutMsOverrideForTest { get; set; }
        internal bool AllowLoopbackTargetForTest { get; set; }

        public event Action<string> OnLogEvent;

        public HyperDesyncReframer(Func<ushort, uint> origDstLookup)
        {
            _origDstLookup = origDstLookup;
        }

        public HyperDesyncReframer()
            : this(null)
        {
        }

        public int Port
        {
            get { return Volatile.Read(ref _port); }
        }

        public bool IsRunning
        {
            get { return _running; }
        }

        public int ActiveSessionsCount
        {
            get { return Volatile.Read(ref _activeSessionsCount); }
        }

        public long TotalWinsCount
        {
            get { return Interlocked.Read(ref _totalWinsCount); }
        }

        public long TotalHedgeWinsCount
        {
            get { return Interlocked.Read(ref _totalHedgeWinsCount); }
        }

        public long TotalSiblingWinsCount
        {
            get { return Interlocked.Read(ref _totalSiblingWinsCount); }
        }

        public long TotalFailuresCount
        {
            get { return Interlocked.Read(ref _totalFailuresCount); }
        }

        public long TotalSaturationCount
        {
            get { return Interlocked.Read(ref _totalSaturationCount); }
        }

        public long TotalPostTlsFailuresCount
        {
            get { return Interlocked.Read(ref _totalPostTlsFailuresCount); }
        }

        public long TotalVerifiedPromotionsCount
        {
            get { return Interlocked.Read(ref _totalVerifiedPromotionsCount); }
        }

        private static byte[] BuildTcpKeepAliveValues(uint onOff, uint keepAliveTimeMs, uint keepAliveIntervalMs)
        {
            byte[] buf = new byte[12];
            BitConverter.GetBytes(onOff).CopyTo(buf, 0);
            BitConverter.GetBytes(keepAliveTimeMs).CopyTo(buf, 4);
            BitConverter.GetBytes(keepAliveIntervalMs).CopyTo(buf, 8);
            return buf;
        }

        // =========================================================================
        // 1. Static O(1) Outbound Port & Recipe Coordination Registry
        // =========================================================================

        public static bool IsOwnOutboundPort(ushort localPort, uint dstIpHostOrder)
        {
            if (localPort == 0) return false;
            if (dstIpHostOrder != 0u)
            {
                HyperPortKey key = new HyperPortKey(localPort, dstIpHostOrder);
                if (_activeOutboundRecipes.ContainsKey(key))
                {
                    return true;
                }
                long deadline;
                if (_releasedPortDeadlines.TryGetValue(key, out deadline))
                {
                    if (deadline > DateTime.UtcNow.Ticks)
                    {
                        return true;
                    }
                    long ignored;
                    _releasedPortDeadlines.TryRemove(key, out ignored);
                }
                return false;
            }

            int refs;
            if (_activePortRefCounts.TryGetValue(localPort, out refs) && refs > 0)
            {
                return true;
            }
            return false;
        }

        public static bool TryGetOutboundRecipe(ushort localPort, uint dstIpHostOrder, out HyperOutboundRecipe recipe)
        {
            int totalLen, relSniStart, relSniEnd;
            string sniHost;
            return TryGetOutboundRecipe(localPort, dstIpHostOrder, out recipe, out totalLen, out relSniStart, out relSniEnd, out sniHost);
        }

        public static bool TryGetOutboundRecipe(
            ushort localPort, uint dstIpHostOrder,
            out HyperOutboundRecipe recipe,
            out int reframedTotalLen,
            out int relSniStart,
            out int relSniEnd,
            out string sniHost)
        {
            recipe = HyperOutboundRecipe.None;
            reframedTotalLen = 0;
            relSniStart = -1;
            relSniEnd = -1;
            sniHost = null;
            if (localPort == 0 || dstIpHostOrder == 0u) return false;
            HyperPortKey key = new HyperPortKey(localPort, dstIpHostOrder);
            OutboundPortEntry found;
            if (_activeOutboundRecipes.TryGetValue(key, out found) && found != null && found.Recipe != HyperOutboundRecipe.None)
            {
                recipe = found.Recipe;
                reframedTotalLen = found.Hint.TotalLen;
                relSniStart = found.Hint.RelSniStart;
                relSniEnd = found.Hint.RelSniEnd;
                sniHost = found.Hint.SniHost;
                return true;
            }
            return false;
        }

        private static void RegisterOutboundPort(ushort localPort, uint dstIpHostOrder, HyperOutboundRecipe recipe)
        {
            RegisterOutboundPort(localPort, dstIpHostOrder, recipe, default(HyperReframedHint));
        }

        private static void RegisterOutboundPort(ushort localPort, uint dstIpHostOrder, HyperOutboundRecipe recipe, HyperReframedHint hint)
        {
            if (localPort == 0 || dstIpHostOrder == 0u) return;
            HyperPortKey key = new HyperPortKey(localPort, dstIpHostOrder);
            long ignoredDeadline;
            _releasedPortDeadlines.TryRemove(key, out ignoredDeadline);

            OutboundPortEntry entry = new OutboundPortEntry
            {
                Recipe = recipe,
                Hint = hint
            };

            bool newlyAdded = false;
            _activeOutboundRecipes.AddOrUpdate(
                key,
                delegate(HyperPortKey k)
                {
                    newlyAdded = true;
                    return entry;
                },
                delegate(HyperPortKey k, OutboundPortEntry prev)
                {
                    newlyAdded = false;
                    return entry;
                });

            if (newlyAdded)
            {
                _activePortRefCounts.AddOrUpdate(
                    localPort,
                    1,
                    delegate(ushort p, int cur) { return cur + 1; });
            }
        }

        private static void MarkOutboundHandshakeComplete(ushort localPort, uint dstIpHostOrder)
        {
            if (localPort == 0 || dstIpHostOrder == 0u) return;
            HyperPortKey key = new HyperPortKey(localPort, dstIpHostOrder);
            OutboundPortEntry cur;
            if (_activeOutboundRecipes.TryGetValue(key, out cur) && cur != null)
            {
                _activeOutboundRecipes.TryUpdate(
                    key,
                    new OutboundPortEntry { Recipe = HyperOutboundRecipe.None, Hint = default(HyperReframedHint) },
                    cur);
            }
        }

        private static void UnregisterOutboundPort(ushort localPort, uint dstIpHostOrder, int graceMs)
        {
            if (localPort == 0 || dstIpHostOrder == 0u) return;
            HyperPortKey key = new HyperPortKey(localPort, dstIpHostOrder);
            int clampedGrace = graceMs <= 0 ? 0 : Math.Min(graceMs, 2000);
            if (clampedGrace > 0)
            {
                _releasedPortDeadlines[key] = DateTime.UtcNow.AddMilliseconds(clampedGrace).Ticks;
            }
            else
            {
                long ignoredD;
                _releasedPortDeadlines.TryRemove(key, out ignoredD);
            }

            OutboundPortEntry removed;
            if (_activeOutboundRecipes.TryRemove(key, out removed))
            {
                int nextCount = _activePortRefCounts.AddOrUpdate(
                    localPort,
                    0,
                    delegate(ushort p, int cur) { return cur > 1 ? cur - 1 : 0; });
                if (nextCount <= 0)
                {
                    int ignoredCount;
                    _activePortRefCounts.TryRemove(localPort, out ignoredCount);
                }
            }

            if (_releasedPortDeadlines.Count > 512)
            {
                PruneReleasedPortDeadlines();
            }
        }

        private static void PruneReleasedPortDeadlines()
        {
            long now = DateTime.UtcNow.Ticks;
            foreach (KeyValuePair<HyperPortKey, long> kv in _releasedPortDeadlines)
            {
                if (kv.Value <= now)
                {
                    long ignored;
                    _releasedPortDeadlines.TryRemove(kv.Key, out ignored);
                }
            }
        }

        internal static void RegisterOutboundPortForTest(ushort localPort, uint dstIpHostOrder, HyperOutboundRecipe recipe)
        {
            RegisterOutboundPort(localPort, dstIpHostOrder, recipe);
        }

        internal static void MarkOutboundHandshakeCompleteForTest(ushort localPort, uint dstIpHostOrder)
        {
            MarkOutboundHandshakeComplete(localPort, dstIpHostOrder);
        }

        internal static void UnregisterOutboundPortForTest(ushort localPort, uint dstIpHostOrder, int graceMs)
        {
            UnregisterOutboundPort(localPort, dstIpHostOrder, graceMs);
        }

        internal static void ClearRegistryForTest()
        {
            _activeOutboundRecipes.Clear();
            _releasedPortDeadlines.Clear();
            _activePortRefCounts.Clear();
        }

        // =========================================================================
        // 2. RFC 8446 Micro-TLS Record Re-Framer (100% PQ & Transcript-Exact)
        // =========================================================================

        public static byte[] BuildMicroTlsClientHelloRecords(byte[] rawHello, int rawLen, out string sniHost)
        {
            int reframedSniStart, reframedSniEnd;
            return BuildMicroTlsClientHelloRecords(rawHello, rawLen, out sniHost, out reframedSniStart, out reframedSniEnd);
        }

        public static byte[] BuildMicroTlsClientHelloRecords(
            byte[] rawHello, int rawLen, out string sniHost, out int reframedSniStart, out int reframedSniEnd)
        {
            sniHost = null;
            reframedSniStart = -1;
            reframedSniEnd = -1;
            if (rawHello == null || rawLen <= 0)
            {
                return new byte[0];
            }
            if (rawLen > rawHello.Length)
            {
                rawLen = rawHello.Length;
            }

            if (rawLen < 43 || rawHello[0] != 0x16 || rawHello[1] != 0x03 || rawHello[5] != 0x01)
            {
                sniHost = TlsDpiSplitter.ExtractSniHostname(rawHello, rawLen);
                byte[] untouched = new byte[rawLen];
                Buffer.BlockCopy(rawHello, 0, untouched, 0, rawLen);
                return untouched;
            }

            int recLen = ((rawHello[3] & 0xFF) << 8) | (rawHello[4] & 0xFF);
            int recEnd = 5 + recLen;
            if (recLen < 38 || recLen > 16384 || recEnd > rawLen)
            {
                sniHost = TlsDpiSplitter.ExtractSniHostname(rawHello, rawLen);
                byte[] untouched = new byte[rawLen];
                Buffer.BlockCopy(rawHello, 0, untouched, 0, rawLen);
                return untouched;
            }

            sniHost = TlsDpiSplitter.ExtractSniHostname(rawHello, recEnd);
            int[] sniSpan = TlsDpiSplitter.FindTlsSniSpan(rawHello, 0, recEnd);
            int sniStart = -1;
            int sniEnd = -1;
            int sldMid = -1;
            if (sniSpan != null && sniSpan.Length >= 2 && sniSpan[0] >= 7 && sniSpan[1] > sniSpan[0] && sniSpan[1] <= recEnd)
            {
                sniStart = sniSpan[0];
                sniEnd = sniSpan[1];
                int computedSldMid = TlsDpiSplitter.FindSldMidpoint(rawHello, sniStart, sniEnd);
                if (computedSldMid > sniStart && computedSldMid < sniEnd)
                {
                    sldMid = computedSldMid;
                }
            }

            List<int> sliceStarts = new List<int>(32);
            List<int> sliceLens = new List<int>(32);
            int pos = 5;
            int outPos = 0;

            // Record 1: strictly 2 bytes (erases 0x16 0x03 0x01 <1940B> 0x01 TSPU signature while keeping 0x16 0x03 .. 0x01 for Handle 1!)
            int firstTake = Math.Min(2, recEnd - pos);
            sliceStarts.Add(pos);
            sliceLens.Add(firstTake);
            outPos += 5 + firstTake;
            pos += firstTake;

            int sniRecordCount = 0;
            if (sniStart > pos && sniEnd > sniStart)
            {
                // Pre-SNI span [pos .. sniStart) in <= 512B chunks
                while (pos < sniStart)
                {
                    int take = Math.Min(MaxChunkPayloadBytes, sniStart - pos);
                    AppendSliceAvoidingMss(sliceStarts, sliceLens, ref outPos, pos, take, sniStart);
                    pos += sliceLens[sliceLens.Count - 1];
                }

                // Micro-records across SNI [sniStart .. sniEnd): repeating 2B / 2B / 4B pattern
                // strictly honoring SLD midpoint so NO single TLS record holds "googlevideo.com" or "youtube.com"
                int[] sniPattern = new int[] { 2, 2, 4 };
                int patIdx = 0;
                while (pos < sniEnd)
                {
                    int targetStep = sniPattern[patIdx];
                    patIdx++;
                    if (patIdx >= sniPattern.Length) patIdx = 0;

                    int take = Math.Min(targetStep, sniEnd - pos);
                    if (sldMid > pos && pos + take > sldMid)
                    {
                        take = sldMid - pos;
                    }
                    AppendSliceAvoidingMss(sliceStarts, sliceLens, ref outPos, pos, take, sniEnd);
                    pos += sliceLens[sliceLens.Count - 1];
                    sniRecordCount++;
                }
            }
            else if (pos + 2 <= recEnd)
            {
                // No SNI present: break the 4B handshake header cleanly across Record 1 + Record 2
                AppendSliceAvoidingMss(sliceStarts, sliceLens, ref outPos, pos, 2, recEnd);
                pos += sliceLens[sliceLens.Count - 1];
            }

            // Remaining PQ X25519MLKEM768 key_share / extensions / padding in <= 512B chunks
            while (pos < recEnd)
            {
                int take = Math.Min(MaxChunkPayloadBytes, recEnd - pos);
                AppendSliceAvoidingMss(sliceStarts, sliceLens, ref outPos, pos, take, recEnd);
                pos += sliceLens[sliceLens.Count - 1];
            }

            int trailingLen = rawLen - recEnd;
            int totalOutLen = (sliceStarts.Count * 5) + recLen + trailingLen;
            byte[] output = new byte[totalOutLen];
            int writePos = 0;
            for (int i = 0; i < sliceStarts.Count; i++)
            {
                int st = sliceStarts[i];
                int ln = sliceLens[i];
                if (sniStart >= 0 && st == sniStart && reframedSniStart < 0)
                {
                    reframedSniStart = writePos + 5;
                }
                output[writePos] = 0x16;
                output[writePos + 1] = 0x03;
                output[writePos + 2] = 0x01;
                output[writePos + 3] = (byte)((ln >> 8) & 0xFF);
                output[writePos + 4] = (byte)(ln & 0xFF);
                Buffer.BlockCopy(rawHello, st, output, writePos + 5, ln);
                writePos += 5 + ln;
                if (sniEnd >= 0 && st + ln == sniEnd)
                {
                    reframedSniEnd = writePos;
                }
            }

            if (trailingLen > 0)
            {
                Buffer.BlockCopy(rawHello, recEnd, output, writePos, trailingLen);
            }

            if (sniRecordCount > 1 || reframedSniStart < 0 || reframedSniEnd <= reframedSniStart || reframedSniEnd > totalOutLen)
            {
                reframedSniStart = -1;
                reframedSniEnd = -1;
            }

            return output;
        }

        private static bool IsNearAnyMssBoundary(int pos)
        {
            if (pos <= 0) return false;
            // Guard Seg 1->2 across VPN (1360), PPPoE (1440), TCP TS (1448), 1452, IPv4 Eth (1460)
            for (int i = 0; i < CommonMssBoundaries.Length; i++)
            {
                int m = CommonMssBoundaries[i];
                if (pos >= m - 10 && pos <= m + 6)
                {
                    return true;
                }
                // Guard Seg 2->3 boundaries (2x effective MSS)
                int m2 = m * 2;
                if (pos >= m2 - 20 && pos <= m2 + 12)
                {
                    return true;
                }
            }
            int effMss = PacketDesyncCodec.EffectiveMaxTcpPayload;
            if (effMss >= 536 && effMss <= 1500)
            {
                for (int mult = 1; mult <= 3; mult++)
                {
                    int b = effMss * mult;
                    int loPad = mult == 1 ? 10 : 20;
                    int hiPad = mult == 1 ? 6 : 12;
                    if (pos >= b - loPad && pos <= b + hiPad)
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private static void AppendSliceAvoidingMss(
            List<int> sliceStarts, List<int> sliceLens, ref int outPos, int start, int take, int spanEnd)
        {
            // Keep ALL micro-TLS record headers off common TCP MSS boundaries (1360/1440/1448/1452/1460 & 2x/3x)
            // so continuation segments never start with 0x16 0x03 at WinDivert Handle 1 capture offset.
            if (take < 1) take = 1;
            int nextHeaderPos = outPos + 5 + take;
            int remainingAfter = spanEnd - (start + take);
            if (IsNearAnyMssBoundary(nextHeaderPos) && take >= 2)
            {
                int chosen = take;
                for (int delta = 1; delta <= Math.Min(take - 1, 48); delta++)
                {
                    int cand = take - delta;
                    int candHeaderPos = outPos + 5 + cand;
                    int rem = spanEnd - (start + cand);
                    if (!IsNearAnyMssBoundary(candHeaderPos) &&
                        (rem <= 0 || !IsNearAnyMssBoundary(candHeaderPos + 5 + rem)))
                    {
                        chosen = cand;
                        break;
                    }
                }
                if (chosen == take && remainingAfter > 0)
                {
                    int fallback = Math.Max(1, take / 2);
                    if (!IsNearAnyMssBoundary(outPos + 5 + fallback))
                    {
                        chosen = fallback;
                    }
                }
                take = chosen;
            }
            else if (remainingAfter > 0 && IsNearAnyMssBoundary(outPos + 5 + take + 5 + remainingAfter) && take >= 2)
            {
                // Avoid leaving a tiny residual slice that lands the very next header inside a guarded MSS band.
                int cand = Math.Max(1, take - 16);
                if (!IsNearAnyMssBoundary(outPos + 5 + cand))
                {
                    take = cand;
                }
            }
            sliceStarts.Add(start);
            sliceLens.Add(take);
            outPos += 5 + take;
        }

        // =========================================================================
        // 3. Listener Lifecycle (0.0.0.0:10812, fallback 10812..10830)
        // =========================================================================

        public bool Start(int preferredPort)
        {
            if (_running) return true;
            if (preferredPort <= 0 || preferredPort > 65535)
            {
                preferredPort = DefaultPort;
            }

            List<int> candidates = new List<int>(20);
            candidates.Add(preferredPort);
            if (preferredPort == DefaultPort)
            {
                for (int p = DefaultPort + 1; p <= MaxFallbackPort; p++)
                {
                    candidates.Add(p);
                }
            }

            for (int i = 0; i < candidates.Count; i++)
            {
                int cand = candidates[i];
                TcpListener listener = null;
                try
                {
                    listener = new TcpListener(IPAddress.Any, cand);
                    listener.ExclusiveAddressUse = true;
                    listener.Start(512);
                    int boundPort = ((IPEndPoint)listener.LocalEndpoint).Port;
                    _listener = listener;
                    Volatile.Write(ref _port, boundPort);
                    _running = true;

                    _acceptThread = new Thread(AcceptLoop);
                    _acceptThread.IsBackground = true;
                    _acceptThread.Priority = ThreadPriority.Highest;
                    _acceptThread.Name = "NetPulse-HyperDesync-Accept";
                    _acceptThread.Start();
                    return true;
                }
                catch (SocketException)
                {
                    if (listener != null)
                    {
                        try { listener.Stop(); } catch { }
                    }
                }
                catch
                {
                    if (listener != null)
                    {
                        try { listener.Stop(); } catch { }
                    }
                    break;
                }
            }

            _running = false;
            return false;
        }

        public bool Start()
        {
            return Start(DefaultPort);
        }

        public void Stop()
        {
            if (!_running) return;
            _running = false;

            TcpListener l = _listener;
            _listener = null;
            if (l != null)
            {
                try { l.Stop(); } catch { }
            }

            Thread acceptT = _acceptThread;
            _acceptThread = null;
            if (acceptT != null && acceptT.IsAlive)
            {
                try { acceptT.Join(1000); } catch { }
            }

            foreach (KeyValuePair<long, Action> kv in _activeSessionTeardowns)
            {
                Action teardown = kv.Value;
                if (teardown != null)
                {
                    try { teardown(); } catch { }
                }
            }
            _activeSessionTeardowns.Clear();
            StopInternalCleanupProbes();
        }

        public void ClearRecipeCache()
        {
            _winningRecipes.Clear();
            _suspectedClusters.Clear();
            _softQuarantinedIps.Clear();
        }

        public void ResetTelemetryForTest()
        {
            Interlocked.Exchange(ref _totalWinsCount, 0);
            Interlocked.Exchange(ref _totalHedgeWinsCount, 0);
            Interlocked.Exchange(ref _totalSiblingWinsCount, 0);
            Interlocked.Exchange(ref _totalFailuresCount, 0);
            Interlocked.Exchange(ref _totalSaturationCount, 0);
            Interlocked.Exchange(ref _totalPostTlsFailuresCount, 0);
            Interlocked.Exchange(ref _totalVerifiedPromotionsCount, 0);
            _winningRecipes.Clear();
            _suspectedClusters.Clear();
            _softQuarantinedIps.Clear();
        }

        private void AcceptLoop()
        {
            int antiThrottleEpoch = -1;
            try { NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch); } catch { }

            while (_running)
            {
                try
                {
                    TcpListener l = _listener;
                    if (l == null) break;
                    Socket client = l.AcceptSocket();
                    try { NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch); } catch { }
                    ThreadPool.QueueUserWorkItem(delegate { HandleAcceptedClient(client); });
                }
                catch
                {
                    if (!_running) break;
                    try { Thread.Sleep(25); } catch { }
                }
            }
        }

        private static void ConfigureDataSocket(Socket sock)
        {
            if (sock == null) return;
            try { sock.NoDelay = true; } catch { }
            try { sock.SendBufferSize = SocketBufferSize; } catch { }
            try { sock.ReceiveBufferSize = SocketBufferSize; } catch { }
            try { sock.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true); } catch { }
            try { sock.IOControl(IOControlCode.KeepAliveValues, _keepAliveValues, null); } catch { }
        }

        private static byte[] RentSpliceBuffer()
        {
            byte[] buf;
            if (_spliceBufferPool.TryPop(out buf)) return buf;
            return new byte[SpliceBufferSize];
        }

        private static void ReturnSpliceBuffer(byte[] buf)
        {
            if (buf != null && buf.Length == SpliceBufferSize && _spliceBufferPool.Count < MaxPooledSpliceBuffers)
            {
                _spliceBufferPool.Push(buf);
            }
        }

        private static byte[] RentHelloBuffer()
        {
            byte[] buf;
            if (_helloBufferPool.TryPop(out buf)) return buf;
            return new byte[MaxClientHelloBufferBytes];
        }

        private static void ReturnHelloBuffer(byte[] buf)
        {
            if (buf != null && buf.Length == MaxClientHelloBufferBytes && _helloBufferPool.Count < MaxPooledHelloBuffers)
            {
                _helloBufferPool.Push(buf);
            }
        }

        private static IPAddress UintHostOrderToIpv4(uint ipHostOrder)
        {
            byte[] b = new byte[4];
            b[0] = (byte)((ipHostOrder >> 24) & 0xFF);
            b[1] = (byte)((ipHostOrder >> 16) & 0xFF);
            b[2] = (byte)((ipHostOrder >> 8) & 0xFF);
            b[3] = (byte)(ipHostOrder & 0xFF);
            return new IPAddress(b);
        }

        private static bool IsPrivateOrLoopbackIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFF;
            uint b1 = (ipHostOrder >> 16) & 0xFF;
            if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224) return true;
            if (b0 == 169 && b1 == 254) return true;
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
            if (b0 == 192 && b1 == 168) return true;
            return false;
        }

        private uint ResolveOriginalDestinationIpv4(Socket clientSocket)
        {
            IPEndPoint remoteEp = clientSocket.RemoteEndPoint as IPEndPoint;
            if (remoteEp == null) return 0u;

            uint fromEp = 0u;
            if (remoteEp.AddressFamily == AddressFamily.InterNetwork)
            {
                fromEp = PolymorphicStealthCodec.Ipv4AddressToUint(remoteEp.Address);
            }

            ushort clientPort = (ushort)remoteEp.Port;
            Func<ushort, uint> lookup = _origDstLookup;
            if (lookup != null)
            {
                uint mapped = 0u;
                try { mapped = lookup(clientPort); } catch { }
                if (mapped == 0u || mapped != fromEp)
                {
                    // Fail closed: reject direct/unmapped/colliding connections to :10812 (no open relay or LAN NAT hijack).
                    return 0u;
                }
                if (AllowLoopbackTargetForTest || !IsPrivateOrLoopbackIpv4(mapped))
                {
                    return mapped;
                }
                return 0u;
            }

            if (fromEp != 0u && (AllowLoopbackTargetForTest || !IsPrivateOrLoopbackIpv4(fromEp)))
            {
                return fromEp;
            }

            return 0u;
        }

        private static int ReadInitialClientHello(Socket clientSocket, byte[] buf)
        {
            int totalRead = 0;
            Stopwatch sw = Stopwatch.StartNew();

            while (totalRead < buf.Length)
            {
                int remMs = ClientHelloReadTimeoutMs - (int)sw.ElapsedMilliseconds;
                if (remMs <= 0) break;

                try
                {
                    clientSocket.ReceiveTimeout = remMs < 50 ? 50 : remMs;
                    int n = clientSocket.Receive(buf, totalRead, buf.Length - totalRead, SocketFlags.None);
                    if (n <= 0) break;
                    totalRead += n;
                }
                catch (SocketException)
                {
                    break;
                }
                catch
                {
                    break;
                }

                if (totalRead >= 2 && (buf[0] != 0x16 || buf[1] != 0x03))
                {
                    // Non-TLS traffic -> do not wait for more bytes, pass through immediately
                    break;
                }
                if (totalRead >= 6 && buf[5] != 0x01)
                {
                    // TLS record other than ClientHello -> pass through immediately
                    break;
                }
                if (totalRead >= 5 && buf[0] == 0x16 && buf[1] == 0x03)
                {
                    int recLen = ((buf[3] & 0xFF) << 8) | (buf[4] & 0xFF);
                    if (recLen < 38 || recLen > 16384)
                    {
                        break;
                    }
                    int expectedTotal = 5 + recLen;
                    if (expectedTotal > buf.Length || totalRead >= expectedTotal)
                    {
                        break;
                    }
                }
            }

            try { clientSocket.ReceiveTimeout = 0; } catch { }
            try { clientSocket.SendTimeout = 0; } catch { }
            return totalRead;
        }

        private void HandleAcceptedClient(Socket clientSocket)
        {
            if (clientSocket == null) return;
            if (!_running)
            {
                try { clientSocket.Close(); } catch { }
                return;
            }

            long sessionId = Interlocked.Increment(ref _nextSessionId);
            Interlocked.Increment(ref _activeSessionsCount);
            int sessionReleased = 0;
            Action releaseSessionCount = delegate
            {
                if (Interlocked.Exchange(ref sessionReleased, 1) == 0)
                {
                    Action ignoredTd;
                    _activeSessionTeardowns.TryRemove(sessionId, out ignoredTd);
                    Interlocked.Decrement(ref _activeSessionsCount);
                }
            };

            bool handedOff = false;
            byte[] helloBuf = RentHelloBuffer();
            try
            {
                ConfigureDataSocket(clientSocket);
                uint origDstIp = ResolveOriginalDestinationIpv4(clientSocket);
                if (origDstIp == 0u)
                {
                    return;
                }

                int totalRead = ReadInitialClientHello(clientSocket, helloBuf);
                if (totalRead <= 0 || !_running)
                {
                    return;
                }

                int targetPort = TargetPortOverrideForTest > 0 ? TargetPortOverrideForTest : 443;
                bool isValidTlsHello = totalRead >= 43 &&
                    helloBuf[0] == 0x16 &&
                    helloBuf[1] == 0x03 &&
                    helloBuf[5] == 0x01;
                if (isValidTlsHello)
                {
                    int recLen = ((helloBuf[3] & 0xFF) << 8) | (helloBuf[4] & 0xFF);
                    if (recLen < 38 || recLen > 16384 || 5 + recLen > totalRead)
                    {
                        isValidTlsHello = false;
                    }
                }

                if (!isValidTlsHello)
                {
                    // Transparent passthrough for non-TLS protocols
                    byte[] rawCopy = new byte[totalRead];
                    Buffer.BlockCopy(helloBuf, 0, rawCopy, 0, totalRead);
                    StartDirectPassthrough(sessionId, clientSocket, origDstIp, targetPort, rawCopy, releaseSessionCount, out handedOff);
                    return;
                }

                string sniHost;
                int reframedSniStart;
                int reframedSniEnd;
                byte[] reframedHello = BuildMicroTlsClientHelloRecords(
                    helloBuf, totalRead, out sniHost, out reframedSniStart, out reframedSniEnd);
                HyperReframedHint reframedHint = new HyperReframedHint
                {
                    TotalLen = reframedHello.Length,
                    RelSniStart = reframedSniStart,
                    RelSniEnd = reframedSniEnd,
                    SniHost = sniHost
                };
                byte[] rawHelloCopy = new byte[totalRead];
                Buffer.BlockCopy(helloBuf, 0, rawHelloCopy, 0, totalRead);

                StartHedgedHandshakeRace(
                    sessionId, clientSocket, origDstIp, targetPort,
                    sniHost, rawHelloCopy, reframedHello, reframedHint, releaseSessionCount);
                handedOff = true;
            }
            catch
            {
            }
            finally
            {
                ReturnHelloBuffer(helloBuf);
                if (!handedOff)
                {
                    try { clientSocket.Close(); } catch { }
                    releaseSessionCount();
                }
            }
        }

        private void StartDirectPassthrough(
            long sessionId, Socket clientSocket, uint origDstIp, int targetPort,
            byte[] initialBytes, Action releaseSessionCount, out bool handedOff)
        {
            handedOff = false;
            Socket remoteSock = null;
            ushort localPort = 0;
            bool registered = false;
            try
            {
                remoteSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                ConfigureDataSocket(remoteSock);
                remoteSock.Bind(new IPEndPoint(IPAddress.Any, 0));
                localPort = (ushort)((IPEndPoint)remoteSock.LocalEndPoint).Port;
                RegisterOutboundPort(localPort, origDstIp, HyperOutboundRecipe.None);
                registered = true;

                Socket remoteToAbort = remoteSock;
                _activeSessionTeardowns[sessionId] = delegate
                {
                    try { remoteToAbort.Close(); } catch { }
                    try { clientSocket.Close(); } catch { }
                };
                if (!_running)
                {
                    return;
                }

                IPAddress dstAddr = UintHostOrderToIpv4(origDstIp);
                try { PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(remoteSock, dstAddr); } catch { }

                if (!ConnectSocketWithTimeout(remoteSock, dstAddr, targetPort, LegConnectTimeoutMs, CancellationToken.None))
                {
                    try { remoteSock.Close(); } catch { }
                    return;
                }
                SendAllSocket(remoteSock, initialBytes, 0, initialBytes.Length);

                StartAsyncBidirectionalSplice(
                    sessionId, clientSocket, remoteSock, localPort, origDstIp,
                    null, HyperOutboundRecipe.None, false, releaseSessionCount);
                handedOff = true;
            }
            catch
            {
            }
            finally
            {
                if (!handedOff)
                {
                    if (remoteSock != null)
                    {
                        try { remoteSock.Close(); } catch { }
                    }
                    if (registered && localPort != 0)
                    {
                        UnregisterOutboundPort(localPort, origDstIp, PortReleaseGraceMs);
                    }
                }
            }
        }

        // =========================================================================
        // 4. Recipe Winner Memory (Provisional 3m vs Verified 15m, Host + GGC Cluster)
        //    + IspStrategyCore Wave-1 Seeding + S4/S1 Support + Post-TLS Feedback
        // =========================================================================

        private static string ExtractClusterCacheKey(string host)
        {
            if (string.IsNullOrEmpty(host)) return null;
            string h = host.Trim().ToLowerInvariant();
            int idx = h.IndexOf("---sn-", StringComparison.Ordinal);
            if (idx > 0 && idx + 6 < h.Length)
            {
                return "c:" + h.Substring(idx);
            }
            return null;
        }

        private static string FormatIpv4Key(uint ipHostOrder)
        {
            if (ipHostOrder == 0u) return null;
            return ((ipHostOrder >> 24) & 0xFFu) + "." +
                   ((ipHostOrder >> 16) & 0xFFu) + "." +
                   ((ipHostOrder >> 8) & 0xFFu) + "." +
                   (ipHostOrder & 0xFFu);
        }

        private static HyperOutboundRecipe MapKernelStrategyToHyperRecipe(KernelTlsStrategy strat, bool oobHostile)
        {
            switch (strat)
            {
                case KernelTlsStrategy.ExactSeqNoAckFlagSplit:
                    return HyperOutboundRecipe.KernelNoAckFlagDisorder;
                case KernelTlsStrategy.ExactSeqBadAckSplit:
                    return HyperOutboundRecipe.KernelBadAckSplit;
                case KernelTlsStrategy.ExactSeqBadSumDisorder:
                    return HyperOutboundRecipe.KernelBadSumDisorder;
                case KernelTlsStrategy.SeqOverlapAndMultiFooling:
                    return HyperOutboundRecipe.KernelBadAckMd5Disorder;
                case KernelTlsStrategy.FakeLessCompactDisorder:
                case KernelTlsStrategy.FakeLessMicroInOrder:
                    return HyperOutboundRecipe.UserspaceCompact4Tcp16;
                default:
                    return oobHostile ? HyperOutboundRecipe.UserspaceCompact4Tcp16 : HyperOutboundRecipe.KernelNoAckFlagDisorder;
            }
        }

        private static KernelTlsStrategy MapHyperRecipeToKernelStrategy(HyperOutboundRecipe recipe)
        {
            switch (recipe)
            {
                case HyperOutboundRecipe.KernelNoAckFlagDisorder:
                    return KernelTlsStrategy.ExactSeqNoAckFlagSplit;
                case HyperOutboundRecipe.KernelBadAckSplit:
                    return KernelTlsStrategy.ExactSeqBadAckSplit;
                case HyperOutboundRecipe.KernelBadSumDisorder:
                    return KernelTlsStrategy.ExactSeqBadSumDisorder;
                case HyperOutboundRecipe.KernelBadAckMd5Disorder:
                    return KernelTlsStrategy.SeqOverlapAndMultiFooling;
                case HyperOutboundRecipe.UserspaceCompact4Tcp16:
                    return KernelTlsStrategy.FakeLessCompactDisorder;
                default:
                    return KernelTlsStrategy.ExactSeqBadSumDisorder;
            }
        }

        private static bool IsLocalGgcTarget(uint ipHostOrder, string sniHost)
        {
            if (ipHostOrder != 0u && WintunHybridEngine.IsLocalIspGgcIpv4(ipHostOrder))
            {
                return true;
            }
            if (ipHostOrder != 0u && !string.IsNullOrEmpty(sniHost) &&
                WintunHybridEngine.IsLocalIspOrNonGoogleGgc(ipHostOrder, sniHost))
            {
                return true;
            }
            return false;
        }

        private static bool IsOobHostileHost(string sniHost)
        {
            return !string.IsNullOrEmpty(sniHost) &&
                (PacketDesyncCodec.IsOobHostileOrCloudFrontHost(sniHost) ||
                 PacketDesyncCodec.IsPureDomesticDomain(sniHost) ||
                 PacketDesyncCodec.IsAntiCheatDomain(sniHost));
        }

        private static HyperOutboundRecipe PickOrthogonalRecipe(HyperOutboundRecipe badRecipe, bool oobHostile)
        {
            if (oobHostile)
            {
                if (badRecipe == HyperOutboundRecipe.UserspaceCompact4Tcp16)
                    return HyperOutboundRecipe.KernelNoAckFlagDisorder;
                if (badRecipe == HyperOutboundRecipe.KernelNoAckFlagDisorder)
                    return HyperOutboundRecipe.KernelBadSumDisorder;
                return HyperOutboundRecipe.UserspaceCompact4Tcp16;
            }
            switch (badRecipe)
            {
                case HyperOutboundRecipe.KernelNoAckFlagDisorder:
                    return HyperOutboundRecipe.UserspaceCompact4Tcp16;
                case HyperOutboundRecipe.KernelBadSumDisorder:
                    return HyperOutboundRecipe.KernelNoAckFlagDisorder;
                case HyperOutboundRecipe.KernelBadAckSplit:
                    return HyperOutboundRecipe.UserspaceCompact4Tcp16;
                case HyperOutboundRecipe.KernelBadAckMd5Disorder:
                    return HyperOutboundRecipe.UserspaceCompact4Tcp16;
                case HyperOutboundRecipe.UserspaceCompact4Tcp16:
                    return HyperOutboundRecipe.KernelNoAckFlagDisorder;
                case HyperOutboundRecipe.UserspaceOobRaw:
                case HyperOutboundRecipe.UserspaceOobMicro:
                    return HyperOutboundRecipe.KernelNoAckFlagDisorder;
                default:
                    return HyperOutboundRecipe.KernelNoAckFlagDisorder;
            }
        }

        internal static HyperOutboundRecipe[] BuildOrderedRecipesForTest(string sniHost, HyperOutboundRecipe remembered)
        {
            return BuildOrderedRecipesCore(sniHost, remembered, HyperOutboundRecipe.None, HyperOutboundRecipe.None);
        }

        internal static HyperOutboundRecipe[] BuildOrderedRecipesCoreForTest(
            string sniHost, HyperOutboundRecipe remembered, HyperOutboundRecipe ispSeed, HyperOutboundRecipe suspectedBad)
        {
            return BuildOrderedRecipesCore(sniHost, remembered, ispSeed, suspectedBad);
        }

        private HyperOutboundRecipe[] BuildOrderedRecipes(
            string sniHost, uint origDstIp, out bool hadRemembered, out bool hadVerified)
        {
            HyperOutboundRecipe remembered = LookupRememberedWinner(sniHost, origDstIp, out hadVerified);
            hadRemembered = (remembered != HyperOutboundRecipe.None);

            HyperOutboundRecipe suspectedBad = LookupSuspectedClusterBadRecipe(sniHost);
            HyperOutboundRecipe ispSeed = HyperOutboundRecipe.None;
            bool oobHostile = IsOobHostileHost(sniHost);
            if (!hadVerified)
            {
                try
                {
                    string ipStr = FormatIpv4Key(origDstIp);
                    bool isStrict = !string.IsNullOrEmpty(sniHost) && PacketDesyncCodec.IsStrictTspuTargetHost(sniHost);
                    KernelTlsStrategy kStrat = IspStrategyCore.GetStrategyForTarget(sniHost, ipStr, isStrict, true);
                    ispSeed = MapKernelStrategyToHyperRecipe(kStrat, oobHostile);
                }
                catch
                {
                    ispSeed = HyperOutboundRecipe.None;
                }
            }

            if (suspectedBad != HyperOutboundRecipe.None)
            {
                if (!hadVerified && remembered == suspectedBad)
                {
                    remembered = PickOrthogonalRecipe(suspectedBad, oobHostile);
                    hadRemembered = false;
                }
                if (ispSeed == suspectedBad)
                {
                    ispSeed = PickOrthogonalRecipe(suspectedBad, oobHostile);
                }
            }

            return BuildOrderedRecipesCore(sniHost, remembered, ispSeed, suspectedBad);
        }

        private static HyperOutboundRecipe[] BuildOrderedRecipesCore(
            string sniHost,
            HyperOutboundRecipe remembered,
            HyperOutboundRecipe ispSeed,
            HyperOutboundRecipe suspectedBad)
        {
            bool oobHostile = IsOobHostileHost(sniHost);

            // Userspace-first clean recipe ladder (matches BypassProxyEngine's live winners: 25ms vs 100ms on rr1-xapbiu,
            // 142ms vs 181ms on i1.sndcdn, ZERO BadSum/NoAck fakes on Leg 1/2!).
            HyperOutboundRecipe[] defaults = oobHostile
                ? new HyperOutboundRecipe[]
                {
                    HyperOutboundRecipe.UserspaceCompact4Tcp16,
                    HyperOutboundRecipe.KernelNoAckFlagDisorder,
                    HyperOutboundRecipe.KernelBadSumDisorder,
                    HyperOutboundRecipe.KernelBadAckSplit
                }
                : new HyperOutboundRecipe[]
                {
                    HyperOutboundRecipe.UserspaceOobRaw,
                    HyperOutboundRecipe.UserspaceCompact4Tcp16,
                    HyperOutboundRecipe.KernelNoAckFlagDisorder,
                    HyperOutboundRecipe.KernelBadSumDisorder
                };

            if (oobHostile)
            {
                if (remembered == HyperOutboundRecipe.UserspaceOobRaw || remembered == HyperOutboundRecipe.UserspaceOobMicro)
                {
                    remembered = HyperOutboundRecipe.UserspaceCompact4Tcp16;
                }
                if (ispSeed == HyperOutboundRecipe.UserspaceOobRaw || ispSeed == HyperOutboundRecipe.UserspaceOobMicro)
                {
                    ispSeed = HyperOutboundRecipe.UserspaceCompact4Tcp16;
                }
            }

            HyperOutboundRecipe[] ordered = new HyperOutboundRecipe[4];
            int idx = 0;

            Action<HyperOutboundRecipe> addUnique = delegate(HyperOutboundRecipe r)
            {
                if (r == HyperOutboundRecipe.None || idx >= 4) return;
                if (oobHostile && (r == HyperOutboundRecipe.UserspaceOobRaw || r == HyperOutboundRecipe.UserspaceOobMicro)) return;
                for (int i = 0; i < idx; i++)
                {
                    if (ordered[i] == r) return;
                }
                ordered[idx++] = r;
            };

            if (remembered != HyperOutboundRecipe.None)
            {
                addUnique(remembered);
            }
            if (suspectedBad != HyperOutboundRecipe.None)
            {
                addUnique(PickOrthogonalRecipe(suspectedBad, oobHostile));
            }
            // Keep clean userspace defaults[0] on Leg 1 when no Hyper winner is remembered yet;
            // place unverified IspStrategyCore seed (often vbw=0 BadSum/NoAck) in slot 2 as a fast hedge!
            if (defaults.Length > 0 && defaults[0] != suspectedBad)
            {
                addUnique(defaults[0]);
            }
            if (ispSeed != HyperOutboundRecipe.None && ispSeed != suspectedBad)
            {
                addUnique(ispSeed);
            }
            for (int i = 0; i < defaults.Length && idx < 4; i++)
            {
                if (defaults[i] != suspectedBad)
                {
                    addUnique(defaults[i]);
                }
            }
            for (int i = 0; i < defaults.Length && idx < 4; i++)
            {
                addUnique(defaults[i]);
            }
            while (idx < 4)
            {
                ordered[idx++] = HyperOutboundRecipe.UserspaceCompact4Tcp16;
            }
            return ordered;
        }

        private HyperOutboundRecipe LookupSuspectedClusterBadRecipe(string sniHost)
        {
            if (_suspectedClusters.IsEmpty || string.IsNullOrEmpty(sniHost)) return HyperOutboundRecipe.None;
            string clusterKey = ExtractClusterCacheKey(sniHost);
            if (string.IsNullOrEmpty(clusterKey)) return HyperOutboundRecipe.None;
            SuspectedClusterEntry entry;
            if (_suspectedClusters.TryGetValue(clusterKey, out entry) && entry != null)
            {
                if (entry.ExpiresAtTicks > DateTime.UtcNow.Ticks)
                {
                    return entry.BadRecipe;
                }
                SuspectedClusterEntry rem;
                _suspectedClusters.TryRemove(clusterKey, out rem);
            }
            return HyperOutboundRecipe.None;
        }

        private void MarkClusterSuspected(string sniHost, HyperOutboundRecipe badRecipe)
        {
            if (badRecipe == HyperOutboundRecipe.None || string.IsNullOrEmpty(sniHost)) return;
            string clusterKey = ExtractClusterCacheKey(sniHost);
            if (string.IsNullOrEmpty(clusterKey)) return;
            if (_suspectedClusters.Count > 512)
            {
                long now = DateTime.UtcNow.Ticks;
                foreach (KeyValuePair<string, SuspectedClusterEntry> kv in _suspectedClusters)
                {
                    if (kv.Value == null || kv.Value.ExpiresAtTicks <= now)
                    {
                        SuspectedClusterEntry rem;
                        _suspectedClusters.TryRemove(kv.Key, out rem);
                    }
                }
            }
            _suspectedClusters[clusterKey] = new SuspectedClusterEntry
            {
                BadRecipe = badRecipe,
                ExpiresAtTicks = DateTime.UtcNow.AddSeconds(SuspectedClusterTtlSeconds).Ticks
            };
        }

        private void ClearClusterSuspected(string sniHost, HyperOutboundRecipe verifiedRecipe)
        {
            if (string.IsNullOrEmpty(sniHost) || _suspectedClusters.IsEmpty) return;
            string clusterKey = ExtractClusterCacheKey(sniHost);
            if (string.IsNullOrEmpty(clusterKey)) return;
            SuspectedClusterEntry cur;
            if (_suspectedClusters.TryGetValue(clusterKey, out cur) && cur != null && cur.BadRecipe == verifiedRecipe)
            {
                ICollection<KeyValuePair<string, SuspectedClusterEntry>> coll = _suspectedClusters;
                coll.Remove(new KeyValuePair<string, SuspectedClusterEntry>(clusterKey, cur));
            }
        }

        private void SoftQuarantineIp(uint ipHostOrder)
        {
            if (ipHostOrder == 0u) return;
            long now = DateTime.UtcNow.Ticks;
            if (_softQuarantinedIps.Count > 512)
            {
                foreach (KeyValuePair<uint, long> kv in _softQuarantinedIps)
                {
                    if (kv.Value <= now)
                    {
                        long rem;
                        _softQuarantinedIps.TryRemove(kv.Key, out rem);
                    }
                }
            }
            _softQuarantinedIps[ipHostOrder] = now + TimeSpan.FromSeconds(WinnerIpSoftQuarantineSeconds).Ticks;
        }

        private bool IsIpSoftQuarantined(uint ipHostOrder)
        {
            if (ipHostOrder == 0u || _softQuarantinedIps.IsEmpty) return false;
            long exp;
            if (!_softQuarantinedIps.TryGetValue(ipHostOrder, out exp)) return false;
            if (exp > DateTime.UtcNow.Ticks) return true;
            long rem;
            _softQuarantinedIps.TryRemove(ipHostOrder, out rem);
            return false;
        }

        private HyperOutboundRecipe LookupRememberedWinner(string sniHost, uint origDstIp, out bool isVerified)
        {
            isVerified = false;
            if (_winningRecipes.IsEmpty) return HyperOutboundRecipe.None;
            long now = DateTime.UtcNow.Ticks;

            if (!string.IsNullOrEmpty(sniHost))
            {
                string hostKey = "h:" + sniHost.Trim().ToLowerInvariant();
                RecipeCacheEntry entry;
                if (_winningRecipes.TryGetValue(hostKey, out entry) && entry != null)
                {
                    if (entry.ExpiresAtTicks > now)
                    {
                        isVerified = entry.IsVerified;
                        return entry.Recipe;
                    }
                    RecipeCacheEntry removed;
                    _winningRecipes.TryRemove(hostKey, out removed);
                }

                string clusterKey = ExtractClusterCacheKey(sniHost);
                if (!string.IsNullOrEmpty(clusterKey) && _winningRecipes.TryGetValue(clusterKey, out entry) && entry != null)
                {
                    if (entry.ExpiresAtTicks > now)
                    {
                        isVerified = entry.IsVerified;
                        return entry.Recipe;
                    }
                    RecipeCacheEntry removed;
                    _winningRecipes.TryRemove(clusterKey, out removed);
                }
            }

            if (origDstIp != 0u)
            {
                string ipKey = "i:" + origDstIp.ToString("X8");
                RecipeCacheEntry entry;
                if (_winningRecipes.TryGetValue(ipKey, out entry) && entry != null)
                {
                    if (entry.ExpiresAtTicks > now)
                    {
                        isVerified = entry.IsVerified;
                        return entry.Recipe;
                    }
                    RecipeCacheEntry removed;
                    _winningRecipes.TryRemove(ipKey, out removed);
                }
            }

            return HyperOutboundRecipe.None;
        }

        private void PruneRecipeCacheIfFull(long now)
        {
            if (_winningRecipes.Count < MaxRecipeCacheEntries) return;
            List<KeyValuePair<string, long>> liveEntries = new List<KeyValuePair<string, long>>(_winningRecipes.Count);
            foreach (KeyValuePair<string, RecipeCacheEntry> kv in _winningRecipes)
            {
                if (kv.Value == null || kv.Value.ExpiresAtTicks <= now)
                {
                    RecipeCacheEntry rem;
                    _winningRecipes.TryRemove(kv.Key, out rem);
                }
                else
                {
                    liveEntries.Add(new KeyValuePair<string, long>(kv.Key, kv.Value.ExpiresAtTicks));
                }
            }
            if (_winningRecipes.Count >= MaxRecipeCacheEntries && liveEntries.Count > 0)
            {
                liveEntries.Sort(delegate(KeyValuePair<string, long> a, KeyValuePair<string, long> b)
                {
                    return a.Value.CompareTo(b.Value);
                });
                int toEvict = Math.Max(1, _winningRecipes.Count - (MaxRecipeCacheEntries / 2));
                for (int i = 0; i < liveEntries.Count && toEvict > 0; i++)
                {
                    RecipeCacheEntry rem;
                    if (_winningRecipes.TryRemove(liveEntries[i].Key, out rem))
                    {
                        toEvict--;
                    }
                }
            }
        }

        private void UpsertRecipeKey(string key, HyperOutboundRecipe recipe, long expiresAtTicks, bool isVerified)
        {
            if (string.IsNullOrEmpty(key) || recipe == HyperOutboundRecipe.None) return;
            long now = DateTime.UtcNow.Ticks;
            _winningRecipes.AddOrUpdate(
                key,
                delegate(string k)
                {
                    return new RecipeCacheEntry
                    {
                        Recipe = recipe,
                        ExpiresAtTicks = expiresAtTicks,
                        ConsecutiveFailures = 0,
                        IsVerified = isVerified
                    };
                },
                delegate(string k, RecipeCacheEntry existing)
                {
                    // CRITICAL: NEVER let a Provisional (ServerHello-only) win overwrite a live Verified entry!
                    if (!isVerified && existing != null && existing.IsVerified && existing.ExpiresAtTicks > now)
                    {
                        return existing;
                    }
                    return new RecipeCacheEntry
                    {
                        Recipe = recipe,
                        ExpiresAtTicks = expiresAtTicks,
                        ConsecutiveFailures = 0,
                        IsVerified = isVerified
                    };
                });
        }

        private void RememberWinningRecipe(string sniHost, uint wonIp, HyperOutboundRecipe recipe, bool isVerified)
        {
            if (recipe == HyperOutboundRecipe.None) return;
            long now = DateTime.UtcNow.Ticks;
            PruneRecipeCacheIfFull(now);

            int ttlMinutes = isVerified ? RecipeCacheTtlMinutes : ProvisionalRecipeCacheTtlMinutes;
            long exp = now + TimeSpan.FromMinutes(ttlMinutes).Ticks;
            if (!string.IsNullOrEmpty(sniHost))
            {
                string norm = sniHost.Trim().ToLowerInvariant();
                UpsertRecipeKey("h:" + norm, recipe, exp, isVerified);
                string clusterKey = ExtractClusterCacheKey(norm);
                if (!string.IsNullOrEmpty(clusterKey))
                {
                    UpsertRecipeKey(clusterKey, recipe, exp, isVerified);
                }
                if (isVerified)
                {
                    ClearClusterSuspected(norm, recipe);
                }
            }
            if (wonIp != 0u)
            {
                UpsertRecipeKey("i:" + wonIp.ToString("X8"), recipe, exp, isVerified);
            }
        }

        private void DemoteRecipeOnFailure(string sniHost, uint origDstIp, HyperOutboundRecipe failedRecipe)
        {
            if (failedRecipe == HyperOutboundRecipe.None || _winningRecipes.IsEmpty) return;

            if (!string.IsNullOrEmpty(sniHost))
            {
                string norm = sniHost.Trim().ToLowerInvariant();
                DemoteRecipeKeyOnFailure("h:" + norm, failedRecipe);
                string clusterKey = ExtractClusterCacheKey(norm);
                if (!string.IsNullOrEmpty(clusterKey))
                {
                    DemoteRecipeKeyOnFailure(clusterKey, failedRecipe);
                }
            }
            if (origDstIp != 0u)
            {
                DemoteRecipeKeyOnFailure("i:" + origDstIp.ToString("X8"), failedRecipe);
            }
        }

        private void DemoteRecipeKeyOnFailure(string key, HyperOutboundRecipe failedRecipe)
        {
            RecipeCacheEntry cur;
            if (!_winningRecipes.TryGetValue(key, out cur) || cur == null || cur.Recipe != failedRecipe)
            {
                return;
            }
            // 1 strike evicts Provisional entries; 2 strikes evict Verified entries.
            int threshold = cur.IsVerified ? 2 : 1;
            int nextFailures = cur.ConsecutiveFailures + 1;
            if (nextFailures >= threshold)
            {
                ICollection<KeyValuePair<string, RecipeCacheEntry>> coll = _winningRecipes;
                coll.Remove(new KeyValuePair<string, RecipeCacheEntry>(key, cur));
            }
            else
            {
                RecipeCacheEntry updated = new RecipeCacheEntry
                {
                    Recipe = cur.Recipe,
                    ExpiresAtTicks = cur.ExpiresAtTicks,
                    ConsecutiveFailures = nextFailures,
                    IsVerified = cur.IsVerified
                };
                _winningRecipes.TryUpdate(key, updated, cur);
            }
        }

        private void OnPostTlsVerifiedLocal(
            string sniHost, uint winnerIp, HyperOutboundRecipe recipe, bool isSibling)
        {
            if (recipe == HyperOutboundRecipe.None) return;
            Interlocked.Increment(ref _totalVerifiedPromotionsCount);
            RememberWinningRecipe(sniHost, winnerIp, recipe, true);
            long remQ;
            _softQuarantinedIps.TryRemove(winnerIp, out remQ);
            if (winnerIp != 0u && (isSibling || IsGgcHost(sniHost)))
            {
                try { DohResolver.MarkGgcSiblingAlive(winnerIp); } catch { }
            }
        }

        private static void ReportIspPostTlsOutcome(
            string sniHost, uint winnerIp, HyperOutboundRecipe recipe, bool cleanTransfer, long rxBytes, int elapsedMs)
        {
            if (recipe == HyperOutboundRecipe.None) return;
            try
            {
                KernelTlsStrategy ks = MapHyperRecipeToKernelStrategy(recipe);
                IspStrategyCore.RecordPostTlsOutcome(sniHost, FormatIpv4Key(winnerIp), (int)ks, cleanTransfer, rxBytes, elapsedMs);
            }
            catch { }
        }

        private void OnPostTlsEarlyFailure(
            string sniHost, uint winnerIp, HyperOutboundRecipe recipe, bool isSibling, bool hardError, long rxBytes, int elapsedMs)
        {
            if (winnerIp != 0u)
            {
                SoftQuarantineIp(winnerIp);
                if (hardError && (isSibling || IsGgcHost(sniHost)))
                {
                    try { DohResolver.MarkGgcSiblingDead(winnerIp, 30); } catch { }
                }
            }
            if (recipe == HyperOutboundRecipe.None)
            {
                if (IsGgcHost(sniHost))
                {
                    string rawKey = GetForeignGgcRawKey(sniHost);
                    if (!string.IsNullOrEmpty(rawKey))
                    {
                        long ignoredRaw;
                        _foreignGgcRawFirstUntilTicks.TryRemove(rawKey, out ignoredRaw);
                    }
                }
                return;
            }
            Interlocked.Increment(ref _totalPostTlsFailuresCount);
            DemoteRecipeOnFailure(sniHost, winnerIp, recipe);
            MarkClusterSuspected(sniHost, recipe);
            ReportIspPostTlsOutcome(sniHost, winnerIp, recipe, false, rxBytes, elapsedMs);
        }

        private HostGateEntry GetHostLegGate(string sniHost, uint origDstIp)
        {
            string key = !string.IsNullOrEmpty(sniHost)
                ? ("h:" + sniHost.Trim().ToLowerInvariant())
                : ("i:" + origDstIp.ToString("X8"));
            if (_hostLegGates.Count > 512)
            {
                long staleCutoff = DateTime.UtcNow.AddMinutes(-5).Ticks;
                foreach (KeyValuePair<string, HostGateEntry> kv in _hostLegGates)
                {
                    if (kv.Value != null &&
                        Volatile.Read(ref kv.Value.LastTouchTicks) < staleCutoff &&
                        kv.Value.Gate.CurrentCount >= MaxConcurrentLegsPerHost)
                    {
                        HostGateEntry rem;
                        _hostLegGates.TryRemove(kv.Key, out rem);
                    }
                }
            }
            HostGateEntry entry = _hostLegGates.GetOrAdd(key, delegate(string k)
            {
                return new HostGateEntry { LastTouchTicks = DateTime.UtcNow.Ticks };
            });
            Volatile.Write(ref entry.LastTouchTicks, DateTime.UtcNow.Ticks);
            return entry;
        }

        private static bool IsForeignGgc(bool isLocalGgc, string sniHost)
        {
            return !isLocalGgc && IsGgcHost(sniHost);
        }

        private static string GetForeignGgcRawKey(string sniHost)
        {
            if (string.IsNullOrEmpty(sniHost)) return null;
            int nodeIdx;
            string prefix, suffix;
            if (DohResolver.TryParseGgcSiblingCluster(sniHost, out nodeIdx, out prefix, out suffix) &&
                !string.IsNullOrEmpty(suffix))
            {
                return "c:" + suffix.ToLowerInvariant();
            }
            return "h:" + sniHost.Trim().ToLowerInvariant();
        }

        private bool ShouldUseForeignGgcRawFirst(string sniHost)
        {
            string key = GetForeignGgcRawKey(sniHost);
            if (string.IsNullOrEmpty(key)) return false;
            long until;
            if (_foreignGgcRawFirstUntilTicks.TryGetValue(key, out until))
            {
                if (until > DateTime.UtcNow.Ticks) return true;
                long ignored;
                _foreignGgcRawFirstUntilTicks.TryRemove(key, out ignored);
            }
            return false;
        }

        private static string BuildProbeCoalesceKey(string sniHost, uint origDstIp)
        {
            string h = string.IsNullOrEmpty(sniHost) ? "" : sniHost.Trim().ToLowerInvariant();
            return h + "|" + origDstIp.ToString("X8");
        }

        private static void TriggerOnDemandSiblingPreWarm(string sniHost)
        {
            if (string.IsNullOrEmpty(sniHost) || !IsGgcHost(sniHost)) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { DohResolver.Resolve(sniHost, 1200); } catch { }
            });
        }

        // =========================================================================
        // 5. Silent ECMP Multi-Recipe Hedge + Sibling Failover Race State Machine
        // =========================================================================

        private sealed class HedgeRaceState
        {
            public readonly object SyncLock = new object();
            public readonly long SessionId;
            public readonly Socket ClientSocket;
            public readonly uint OrigDstIp;
            public readonly int TargetPort;
            public readonly string SniHost;
            public readonly byte[] RawHello;
            public readonly byte[] ReframedHello;
            public readonly HyperReframedHint ReframedHint;
            public readonly HyperOutboundRecipe[] Recipes;
            public readonly bool HasRememberedRecipe;
            public readonly bool HasVerifiedRecipe;
            public readonly bool OobHostile;
            public readonly bool IsLocalGgc;
            public readonly bool LeanHedgeOnly;
            public readonly string ProbeCoalesceKey;
            public readonly ActiveProbeSlot OwnedProbeSlot;
            public readonly Action ReleaseSessionCount;
            public readonly Stopwatch RaceClock = Stopwatch.StartNew();
            public readonly CancellationTokenSource Cts = new CancellationTokenSource();

            public Timer Leg2Timer;
            public Timer Leg3Timer;
            public Timer Leg5Timer;
            public Timer Wave3Timer;
            public Timer DeadlineTimer;

            public bool Leg1UsedRawPlain;
            public int Leg2Started;
            public int Leg3Started;
            public int Leg5Started;
            public int Wave3Started;
            public int InFlightLegs;
            public int OrigDstConfirmedFailures;
            public int OrigDstConnectFailed;
            public int ProbeSlotReleased;
            public int ResourceRefs = 1;
            public int Finalized;
            public bool WinnerClaimed;

            public Socket WinnerSocket;
            public ushort WinnerLocalPort;
            public uint WinnerIp;
            public HyperOutboundRecipe WinnerRecipe;
            public byte[] WinnerFirstResp;
            public int WinnerFirstRespLen;
            public int WinnerLegIndex;
            public bool WinnerIsSibling;

            public HedgeRaceState(
                long sessionId,
                Socket clientSocket,
                uint origDstIp,
                int targetPort,
                string sniHost,
                byte[] rawHello,
                byte[] reframedHello,
                HyperReframedHint reframedHint,
                HyperOutboundRecipe[] recipes,
                bool hasRememberedRecipe,
                bool hasVerifiedRecipe,
                bool oobHostile,
                bool isLocalGgc,
                bool leanHedgeOnly,
                string probeCoalesceKey,
                ActiveProbeSlot ownedProbeSlot,
                Action releaseSessionCount)
            {
                SessionId = sessionId;
                ClientSocket = clientSocket;
                OrigDstIp = origDstIp;
                TargetPort = targetPort;
                SniHost = sniHost;
                RawHello = rawHello;
                ReframedHello = reframedHello;
                ReframedHint = reframedHint;
                Recipes = recipes;
                HasRememberedRecipe = hasRememberedRecipe;
                HasVerifiedRecipe = hasVerifiedRecipe;
                OobHostile = oobHostile;
                IsLocalGgc = isLocalGgc;
                LeanHedgeOnly = leanHedgeOnly;
                ProbeCoalesceKey = probeCoalesceKey;
                OwnedProbeSlot = ownedProbeSlot;
                ReleaseSessionCount = releaseSessionCount;
            }
        }

        private void ReleaseOwnedProbeSlot(HedgeRaceState race, HyperOutboundRecipe wonRecipe)
        {
            if (race == null || race.OwnedProbeSlot == null) return;
            if (Interlocked.Exchange(ref race.ProbeSlotReleased, 1) != 0) return;
            ActiveProbeSlot removed;
            if (!string.IsNullOrEmpty(race.ProbeCoalesceKey))
            {
                _activeProbes.TryRemove(race.ProbeCoalesceKey, out removed);
            }
            if (Interlocked.Exchange(ref race.OwnedProbeSlot.Completed, 1) == 0)
            {
                race.OwnedProbeSlot.Tcs.TrySetResult(wonRecipe);
            }
        }

        private void StartHedgedHandshakeRace(
            long sessionId,
            Socket clientSocket,
            uint origDstIp,
            int targetPort,
            string sniHost,
            byte[] rawHello,
            byte[] reframedHello,
            HyperReframedHint reframedHint,
            Action releaseSessionCount)
        {
            bool hadRemembered;
            bool hadVerified;
            HyperOutboundRecipe[] recipes = BuildOrderedRecipes(sniHost, origDstIp, out hadRemembered, out hadVerified);
            bool oobHostile = IsOobHostileHost(sniHost);
            bool isLocalGgc = IsLocalGgcTarget(origDstIp, sniHost);

            string coalesceKey = BuildProbeCoalesceKey(sniHost, origDstIp);
            ActiveProbeSlot ownedSlot = null;
            bool leanHedgeOnly = false;
            ActiveProbeSlot existingProbe = null;
            if (!hadRemembered && !hadVerified && _running)
            {
                ActiveProbeSlot newSlot = new ActiveProbeSlot();
                ActiveProbeSlot winnerSlot = _activeProbes.GetOrAdd(coalesceKey, newSlot);
                if (ReferenceEquals(winnerSlot, newSlot))
                {
                    ownedSlot = newSlot;
                }
                else
                {
                    existingProbe = winnerSlot;
                    leanHedgeOnly = true;
                }
            }

            if (existingProbe != null)
            {
                // Non-blocking brief coalesce wait: let the active probe finish (up to 180ms) before running a lean 2-leg hedge
                Task.Run(async delegate
                {
                    try
                    {
                        Task<HyperOutboundRecipe> waitTask = existingProbe.Tcs.Task;
                        Task done = await Task.WhenAny(waitTask, Task.Delay(ProbeCoalesceWaitMs)).ConfigureAwait(false);
                        if (done == waitTask && waitTask.Status == TaskStatus.RanToCompletion && waitTask.Result != HyperOutboundRecipe.None)
                        {
                            bool r2, v2;
                            recipes = BuildOrderedRecipes(sniHost, origDstIp, out r2, out v2);
                            hadRemembered = r2;
                            hadVerified = v2;
                        }
                    }
                    catch { }

                    if (!_running)
                    {
                        try { clientSocket.Close(); } catch { }
                        releaseSessionCount();
                        return;
                    }

                    StartHedgedHandshakeRaceCore(
                        sessionId, clientSocket, origDstIp, targetPort,
                        sniHost, rawHello, reframedHello, reframedHint,
                        recipes, hadRemembered, hadVerified, oobHostile, isLocalGgc,
                        leanHedgeOnly, coalesceKey, null, releaseSessionCount);
                });
                return;
            }

            StartHedgedHandshakeRaceCore(
                sessionId, clientSocket, origDstIp, targetPort,
                sniHost, rawHello, reframedHello, reframedHint,
                recipes, hadRemembered, hadVerified, oobHostile, isLocalGgc,
                leanHedgeOnly, coalesceKey, ownedSlot, releaseSessionCount);
        }

        private void StartHedgedHandshakeRaceCore(
            long sessionId,
            Socket clientSocket,
            uint origDstIp,
            int targetPort,
            string sniHost,
            byte[] rawHello,
            byte[] reframedHello,
            HyperReframedHint reframedHint,
            HyperOutboundRecipe[] recipes,
            bool hadRemembered,
            bool hadVerified,
            bool oobHostile,
            bool isLocalGgc,
            bool leanHedgeOnly,
            string coalesceKey,
            ActiveProbeSlot ownedSlot,
            Action releaseSessionCount)
        {
            HedgeRaceState race = new HedgeRaceState(
                sessionId, clientSocket, origDstIp, targetPort,
                sniHost, rawHello, reframedHello, reframedHint,
                recipes, hadRemembered, hadVerified, oobHostile, isLocalGgc,
                leanHedgeOnly, coalesceKey, ownedSlot, releaseSessionCount);

            _activeSessionTeardowns[sessionId] = delegate
            {
                AbortRaceExternal(race);
            };

            int baseDelayMs = HedgeDelayMsOverrideForTest > 0 ? HedgeDelayMsOverrideForTest : MinHedgeDelayMs;
            int overallTimeoutMs = RaceTimeoutMsOverrideForTest > 0
                ? RaceTimeoutMsOverrideForTest
                : (isLocalGgc ? LocalGgcRaceOverallTimeoutMs : RaceOverallTimeoutMs);

            // Construct all timers with Timeout.Infinite first, then arm cleanly (zero startup race!)
            race.Leg2Timer = new Timer(delegate { TryLaunchLeg2(race); }, null, Timeout.Infinite, Timeout.Infinite);
            race.Leg3Timer = new Timer(delegate { TryLaunchLeg3And4(race); }, null, Timeout.Infinite, Timeout.Infinite);
            race.Leg5Timer = new Timer(delegate { TryLaunchLeg5Sibling(race); }, null, Timeout.Infinite, Timeout.Infinite);
            race.Wave3Timer = new Timer(delegate { TryLaunchWave3EcmpRetry(race); }, null, Timeout.Infinite, Timeout.Infinite);
            race.DeadlineTimer = new Timer(delegate { FinishRaceWithoutWinner(race); }, null, Timeout.Infinite, Timeout.Infinite);

            int leg2InitialDelayMs = (HedgeDelayMsOverrideForTest > 0) ? baseDelayMs : (leanHedgeOnly ? baseDelayMs : 0);
            try { race.DeadlineTimer.Change(overallTimeoutMs, Timeout.Infinite); } catch { }

            // If origDstIp was already soft-quarantined (e.g. degraded 87.245.220.76), fast-start sibling Leg 5 at 15ms!
            if (!leanHedgeOnly && IsIpSoftQuarantined(origDstIp))
            {
                try { race.Leg5Timer.Change(15, Timeout.Infinite); } catch { }
            }

            // Revert v2.5.4 regression: keep exact v2.5.3 LeanHedgeOnly & foreign-GGC strategy
            // because live probes showed raw-plain ClientHello wins on EU GGCs hang under TSPU DPI
            // and 209.85.226.148 was NOT even armed when HyperNAT ran Handle 1 directly (tcp=94..169ms!).
            // Note: leave WaitMicroFlush/IOCP untouched here.
            bool leg1RawPlain = false;
            race.Leg1UsedRawPlain = false;
            HyperOutboundRecipe leg1Recipe = recipes[0];

            // Also ensure hostSemToRelease is released if race reservation failed!
            if (!LaunchHedgeLeg(race, 1, origDstIp, leg1Recipe, false, leg1RawPlain))
            {
                FinishRaceWithoutWinner(race);
                return;
            }

            // Arm Leg 2 AFTER Leg 1 holds InFlightLegs >= 1 (0ms simultaneous launch on armed hosts, zero startup race!)
            try { race.Leg2Timer.Change(leg2InitialDelayMs, Timeout.Infinite); } catch { }
        }

        private void OnLeg1SynConnected(HedgeRaceState race, int synRttMs)
        {
            if (race == null || Volatile.Read(ref race.Finalized) != 0 || Volatile.Read(ref race.Leg2Started) != 0)
            {
                return;
            }
            if (HedgeDelayMsOverrideForTest > 0)
            {
                return;
            }

            // Whenever recipe is NOT yet byte-verified (HasVerifiedRecipe==false), fire Leg 2 quickly (<= 15ms)
            // on ALL hosts (including local Russian GGCs where synRtt=4ms) instead of stalling 65ms on a failing leg!
            int remainingMs;
            if (!race.LeanHedgeOnly)
            {
                remainingMs = 0;
            }
            else if (!race.HasVerifiedRecipe)
            {
                remainingMs = 0;
            }
            else if (race.IsLocalGgc && synRttMs < 25)
            {
                int targetDelayMs = Math.Max(20, Math.Min(MinHedgeDelayMs, synRttMs * 4));
                int elapsedMs = (int)race.RaceClock.ElapsedMilliseconds;
                remainingMs = targetDelayMs - elapsedMs;
            }
            else
            {
                int targetDelayMs = Math.Max(MinHedgeDelayMs, Math.Min(MaxHedgeDelayMs, (synRttMs * 3) / 2));
                int elapsedMs = (int)race.RaceClock.ElapsedMilliseconds;
                remainingMs = targetDelayMs - elapsedMs;
            }
            if (remainingMs >= 10)
            {
                lock (race.SyncLock)
                {
                    if (Volatile.Read(ref race.Finalized) == 0 &&
                        Volatile.Read(ref race.Leg2Started) == 0 &&
                        race.Leg2Timer != null)
                    {
                        try { race.Leg2Timer.Change(remainingMs, Timeout.Infinite); } catch { }
                    }
                }
            }
        }

        private void TryLaunchLeg2(HedgeRaceState race)
        {
            if (race == null || Volatile.Read(ref race.Finalized) != 0 || !_running) return;

            // Sentinel guard BEFORE Leg2Started CAS so fast-fail cannot see Leg2Started != 0 && InFlightLegs == 0.
            Interlocked.Increment(ref race.InFlightLegs);
            bool started = false;
            try
            {
                if (Volatile.Read(ref race.Finalized) != 0 || !_running) return;
                if (Interlocked.CompareExchange(ref race.Leg2Started, 1, 0) != 0) return;
                started = true;

                int leg3DelayMs = HedgeDelayMsOverrideForTest > 0 ? HedgeDelayMsOverrideForTest : 15;
                int leg5DelayMs = HedgeDelayMsOverrideForTest > 0 ? (HedgeDelayMsOverrideForTest + 40) : 35;
                int wave3DelayMs = HedgeDelayMsOverrideForTest > 0 ? (HedgeDelayMsOverrideForTest + 120) : 120;
                if (!race.LeanHedgeOnly)
                {
                    lock (race.SyncLock)
                    {
                        if (Volatile.Read(ref race.Finalized) == 0)
                        {
                            if (race.Leg3Timer != null)
                            {
                                try { race.Leg3Timer.Change(leg3DelayMs, Timeout.Infinite); } catch { }
                            }
                            if (race.Leg5Timer != null)
                            {
                                try { race.Leg5Timer.Change(leg5DelayMs, Timeout.Infinite); } catch { }
                            }
                            if (race.Wave3Timer != null)
                            {
                                try { race.Wave3Timer.Change(wave3DelayMs, Timeout.Infinite); } catch { }
                            }
                        }
                    }
                }

                // Keep EU/foreign GGC Leg 2 on a real desync recipe (race.Recipes[1]), never raw-plain!
                // Raw untouched ClientHello already runs in Wave 3 Leg 6 (after Legs 1-5) so TSPU hangs cannot starve Leg 2.
                LaunchHedgeLeg(race, 2, race.OrigDstIp, race.Recipes[1], false);
            }
            finally
            {
                int remaining = Interlocked.Decrement(ref race.InFlightLegs);
                if (started)
                {
                    bool hasWinner;
                    lock (race.SyncLock)
                    {
                        hasWinner = race.WinnerClaimed;
                    }
                    if (remaining <= 0 && !hasWinner && Volatile.Read(ref race.Finalized) == 0)
                    {
                        if (race.LeanHedgeOnly)
                        {
                            if (IsForeignGgc(race.IsLocalGgc, race.SniHost) && Volatile.Read(ref race.Leg5Started) == 0)
                            {
                                TryLaunchLeg5Sibling(race);
                            }
                            else
                            {
                                FinishRaceWithoutWinner(race);
                            }
                        }
                        else
                        {
                            TryLaunchLeg3And4(race);
                        }
                    }
                }
            }
        }

        private void TryLaunchLeg3And4(HedgeRaceState race)
        {
            if (race == null || Volatile.Read(ref race.Finalized) != 0 || !_running) return;
            if (race.LeanHedgeOnly)
            {
                FinishRaceWithoutWinner(race);
                return;
            }

            // Sentinel guard BEFORE Leg3Started CAS prevents fast-failing Legs 3/4 from ending race before Leg 5/Wave 3 launch.
            Interlocked.Increment(ref race.InFlightLegs);
            bool started = false;
            try
            {
                if (Volatile.Read(ref race.Finalized) != 0 || !_running) return;
                if (Interlocked.CompareExchange(ref race.Leg3Started, 1, 0) != 0) return;
                started = true;

                // On foreign GGCs (e.g. rr4---sn-u15hn5-50 where single-send went 10/10 vs 500B-split 7/10),
                // send raw un-split ClientHello on Leg 3 so WinDivert shapes it without 500B TLS record fragmentation.
                bool leg3RawSingleSend = !race.IsLocalGgc && IsGgcHost(race.SniHost) &&
                    race.Recipes[2] != HyperOutboundRecipe.UserspaceOobMicro &&
                    race.Recipes[2] != HyperOutboundRecipe.UserspaceCompact4Tcp16 &&
                    race.Recipes[2] != HyperOutboundRecipe.UserspaceOobRaw;
                LaunchHedgeLeg(race, 3, race.OrigDstIp, race.Recipes[2], false, leg3RawSingleSend);
                HyperOutboundRecipe leg4Recipe = race.OobHostile
                    ? HyperOutboundRecipe.KernelBadAckMd5Disorder
                    : HyperOutboundRecipe.UserspaceOobMicro;
                LaunchHedgeLeg(race, 4, race.OrigDstIp, leg4Recipe, false, false);
            }
            finally
            {
                int remaining = Interlocked.Decrement(ref race.InFlightLegs);
                if (started)
                {
                    bool hasWinner;
                    lock (race.SyncLock)
                    {
                        hasWinner = race.WinnerClaimed;
                    }
                    if (remaining <= 0 && !hasWinner && Volatile.Read(ref race.Finalized) == 0)
                    {
                        AdvanceHedgeOrFinish(race);
                    }
                }
            }
        }

        private void TryLaunchLeg5Sibling(HedgeRaceState race)
        {
            if (race == null || Volatile.Read(ref race.Finalized) != 0 || !_running) return;

            // Sentinel guard BEFORE Leg5Started CAS so DohResolver lookup cannot race with fast-fail completion.
            Interlocked.Increment(ref race.InFlightLegs);
            bool started = false;
            try
            {
                if (Volatile.Read(ref race.Finalized) != 0 || !_running) return;
                if (Interlocked.CompareExchange(ref race.Leg5Started, 1, 0) != 0) return;
                started = true;

                uint siblingIp = 0u;
                bool hasSibling = !string.IsNullOrEmpty(race.SniHost) &&
                    DohResolver.TryPickHealthyGgcSiblingIp(race.SniHost, race.OrigDstIp, out siblingIp) &&
                    siblingIp != 0u &&
                    siblingIp != race.OrigDstIp &&
                    (AllowLoopbackTargetForTest || !IsPrivateOrLoopbackIpv4(siblingIp));

                if (hasSibling && !IsIpSoftQuarantined(siblingIp))
                {
                    LaunchHedgeLeg(race, 5, siblingIp, race.Recipes[0], true);
                }
                else
                {
                    if (!hasSibling)
                    {
                        // On-demand async sibling pre-warm (non-blocking) for future retries
                        TriggerOnDemandSiblingPreWarm(race.SniHost);
                    }
                    if (Volatile.Read(ref race.OrigDstConnectFailed) == 0)
                    {
                        // No healthy sibling available -> fire recipes[3] (e.g. S1 KernelBadAckSplit) on a fresh ECMP ephemeral port
                        LaunchHedgeLeg(race, 5, race.OrigDstIp, race.Recipes[3], false);
                    }
                }
            }
            finally
            {
                int remaining = Interlocked.Decrement(ref race.InFlightLegs);
                if (started)
                {
                    bool hasWinner;
                    lock (race.SyncLock)
                    {
                        hasWinner = race.WinnerClaimed;
                    }
                    if (remaining <= 0 && !hasWinner && Volatile.Read(ref race.Finalized) == 0)
                    {
                        AdvanceHedgeOrFinish(race);
                    }
                }
            }
        }

        private void TryLaunchWave3EcmpRetry(HedgeRaceState race)
        {
            if (race == null || Volatile.Read(ref race.Finalized) != 0 || !_running) return;

            // Sentinel guard BEFORE Wave3Started CAS so fast-fail cannot finish prematurely.
            Interlocked.Increment(ref race.InFlightLegs);
            bool started = false;
            try
            {
                if (Volatile.Read(ref race.Finalized) != 0 || !_running) return;
                if (Interlocked.CompareExchange(ref race.Wave3Started, 1, 0) != 0) return;
                started = true;

                // Fresh-ephemeral-port ECMP retry wave (fixes ~50-70% per-wave drops on EU/87.245.220.x paths)
                uint siblingIp = 0u;
                bool hasSibling = !string.IsNullOrEmpty(race.SniHost) &&
                    DohResolver.TryPickHealthyGgcSiblingIp(race.SniHost, race.OrigDstIp, out siblingIp) &&
                    siblingIp != 0u &&
                    siblingIp != race.OrigDstIp &&
                    (AllowLoopbackTargetForTest || !IsPrivateOrLoopbackIpv4(siblingIp));

                bool isForeignGgc = !race.IsLocalGgc && IsGgcHost(race.SniHost);
                if (Volatile.Read(ref race.OrigDstConnectFailed) == 0)
                {
                    if (isForeignGgc)
                    {
                        // True untouched single-send ClientHello (zero 500B splitting, zero kernel desync) ONLY on foreign GGCs
                        // where live probes proved direct_1950B single-send 10/10 vs 500B-split 7/10 at 2.4s!
                        LaunchHedgeLeg(race, 6, race.OrigDstIp, HyperOutboundRecipe.None, false, true);
                    }
                    else
                    {
                        HyperOutboundRecipe leg6Recipe = race.OobHostile
                            ? HyperOutboundRecipe.KernelBadAckSplit
                            : HyperOutboundRecipe.UserspaceOobRaw;
                        LaunchHedgeLeg(race, 6, race.OrigDstIp, leg6Recipe, false, false);
                    }
                }
                if (hasSibling && !IsIpSoftQuarantined(siblingIp))
                {
                    LaunchHedgeLeg(race, 7, siblingIp, HyperOutboundRecipe.UserspaceCompact4Tcp16, true, false);
                }
                else if (Volatile.Read(ref race.OrigDstConnectFailed) == 0)
                {
                    HyperOutboundRecipe leg7Recipe = race.OobHostile
                        ? HyperOutboundRecipe.KernelBadSumDisorder
                        : HyperOutboundRecipe.KernelBadAckMd5Disorder;
                    LaunchHedgeLeg(race, 7, race.OrigDstIp, leg7Recipe, false, isForeignGgc);
                }
            }
            finally
            {
                int remaining = Interlocked.Decrement(ref race.InFlightLegs);
                if (started)
                {
                    bool hasWinner;
                    lock (race.SyncLock)
                    {
                        hasWinner = race.WinnerClaimed;
                    }
                    if (remaining <= 0 && !hasWinner && Volatile.Read(ref race.Finalized) == 0)
                    {
                        AdvanceHedgeOrFinish(race);
                    }
                }
            }
        }

        private void AdvanceHedgeOrFinish(HedgeRaceState race)
        {
            if (race.LeanHedgeOnly)
            {
                FinishRaceWithoutWinner(race);
                return;
            }
            if (Volatile.Read(ref race.Leg3Started) == 0)
            {
                TryLaunchLeg3And4(race);
            }
            else if (Volatile.Read(ref race.Leg5Started) == 0)
            {
                TryLaunchLeg5Sibling(race);
            }
            else if (Volatile.Read(ref race.Wave3Started) == 0)
            {
                TryLaunchWave3EcmpRetry(race);
            }
            else
            {
                FinishRaceWithoutWinner(race);
            }
        }

        private void StopInternalCleanupProbes()
        {
            foreach (KeyValuePair<string, ActiveProbeSlot> kv in _activeProbes)
            {
                ActiveProbeSlot slot = kv.Value;
                if (slot != null && Interlocked.Exchange(ref slot.Completed, 1) == 0)
                {
                    slot.Tcs.TrySetResult(HyperOutboundRecipe.None);
                }
            }
            _activeProbes.Clear();
        }

        private bool AcquireHedgeLegPermits(
            HedgeRaceState race, int legIndex, uint targetIpHostOrder, out SemaphoreSlim hostSemToRelease, out SemaphoreSlim primarySemToRelease)
        {
            hostSemToRelease = null;
            primarySemToRelease = null;
            HostGateEntry hostGate = GetHostLegGate(race.SniHost, targetIpHostOrder);
            bool acquiredHost = false;
            bool acquiredPrimary = false;
            bool acquiredGlobal = false;
            try
            {
                if (legIndex == 1)
                {
                    // Separate primary cap (32) leaves >= 32 host slots strictly reserved for Leg 2..7 hedges
                    // so a YouTube Shorts burst of 16-32 parallel streams can NEVER starve recovery legs!
                    acquiredPrimary = hostGate.PrimaryGate.Wait(200);
                    if (!acquiredPrimary)
                    {
                        Interlocked.Increment(ref _totalSaturationCount);
                    }
                    acquiredHost = hostGate.Gate.Wait(100);
                }
                else
                {
                    acquiredHost = hostGate.Gate.Wait(0);
                }
                if (!acquiredHost && legIndex == 1)
                {
                    Interlocked.Increment(ref _totalSaturationCount);
                }
                acquiredGlobal = _hedgeLegGate.Wait(legIndex == 1 ? 250 : 0);
            }
            catch
            {
                acquiredGlobal = false;
            }
            if (!acquiredGlobal)
            {
                Interlocked.Increment(ref _totalSaturationCount);
                if (acquiredHost)
                {
                    try { hostGate.Gate.Release(); } catch { }
                }
                if (acquiredPrimary)
                {
                    try { hostGate.PrimaryGate.Release(); } catch { }
                }
                return false;
            }
            if (!acquiredHost && legIndex != 1)
            {
                Interlocked.Increment(ref _totalSaturationCount);
                try { _hedgeLegGate.Release(); } catch { }
                return false;
            }
            hostSemToRelease = acquiredHost ? hostGate.Gate : null;
            primarySemToRelease = acquiredPrimary ? hostGate.PrimaryGate : null;
            return true;
        }

        private bool LaunchHedgeLeg(
            HedgeRaceState race, int legIndex, uint targetIpHostOrder, HyperOutboundRecipe recipe, bool isSibling)
        {
            return LaunchHedgeLeg(race, legIndex, targetIpHostOrder, recipe, isSibling, false);
        }

        private bool LaunchHedgeLeg(
            HedgeRaceState race, int legIndex, uint targetIpHostOrder, HyperOutboundRecipe recipe, bool isSibling, bool useRawHello)
        {
            if (race == null || Volatile.Read(ref race.Finalized) != 0 || !_running) return false;

            SemaphoreSlim hostSemToRelease;
            SemaphoreSlim primarySemToRelease;

            if (!AcquireHedgeLegPermits(race, legIndex, targetIpHostOrder, out hostSemToRelease, out primarySemToRelease))
            {
                return false;
            }

            bool reserved = false;
            lock (race.SyncLock)
            {
                if (race.Finalized == 0 && _running)
                {
                    Interlocked.Increment(ref race.InFlightLegs);
                    Interlocked.Increment(ref race.ResourceRefs);
                    reserved = true;
                }
            }
            if (!reserved)
            {
                if (hostSemToRelease != null)
                {
                    try { hostSemToRelease.Release(); } catch { }
                }
                if (primarySemToRelease != null)
                {
                    try { primarySemToRelease.Release(); } catch { }
                }
                try { _hedgeLegGate.Release(); } catch { }
                return false;
            }

            try
            {
                // Genuine async IOCP worker — releases ThreadPool thread during Connect, Send, and Receive/alert-grace!
                Task _ = RunHedgeLegAsync(race, legIndex, targetIpHostOrder, recipe, isSibling, useRawHello, hostSemToRelease, primarySemToRelease);
                return true;
            }
            catch
            {
                Interlocked.Decrement(ref race.InFlightLegs);
                ReleaseRaceResources(race);
                if (hostSemToRelease != null)
                {
                    try { hostSemToRelease.Release(); } catch { }
                }
                if (primarySemToRelease != null)
                {
                    try { primarySemToRelease.Release(); } catch { }
                }
                try { _hedgeLegGate.Release(); } catch { }
                return false;
            }
        }

        private async Task RunHedgeLegAsync(
            HedgeRaceState race, int legIndex, uint targetIpHostOrder,
            HyperOutboundRecipe recipe, bool isSibling, bool useRawHello,
            SemaphoreSlim hostSemToRelease, SemaphoreSlim primarySemToRelease)
        {
            Socket sock = null;
            ushort localPort = 0;
            bool registered = false;
            bool becameWinner = false;
            bool confirmedFailure = false;
            bool inConnect = false;
            bool helloSent = false;
            CancellationToken ct = CancellationToken.None;
            CancellationTokenRegistration cancelReg = default(CancellationTokenRegistration);

            try
            {
                ct = race.Cts.Token;
                if (ct.IsCancellationRequested || Volatile.Read(ref race.Finalized) != 0 || !_running)
                {
                    return;
                }

                sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                ConfigureDataSocket(sock);
                sock.Bind(new IPEndPoint(IPAddress.Any, 0));
                IPEndPoint boundEp = sock.LocalEndPoint as IPEndPoint;
                if (boundEp == null || boundEp.Port <= 0 || boundEp.Port > 65535)
                {
                    return;
                }
                localPort = (ushort)boundEp.Port;

                // Register (localPort, targetIp, recipe, hint) BEFORE calling Connect (zero self-loop / zero race!).
                // For raw single-send legs (useRawHello==true), pass empty hint so WinDivert computes SNI directly on intact ClientHello.
                RegisterOutboundPort(
                    localPort, targetIpHostOrder, recipe,
                    useRawHello ? default(HyperReframedHint) : race.ReframedHint);
                registered = true;

                Socket sockToAbort = sock;
                cancelReg = ct.Register(delegate
                {
                    try { sockToAbort.Close(); } catch { }
                });

                IPAddress dstAddr = UintHostOrderToIpv4(targetIpHostOrder);
                try { PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, dstAddr); } catch { }

                Stopwatch synSw = Stopwatch.StartNew();
                inConnect = true;
                bool connected = await ConnectSocketAsync(sock, dstAddr, race.TargetPort, LegConnectTimeoutMs, ct).ConfigureAwait(false);
                inConnect = false;
                if (!connected || ct.IsCancellationRequested || Volatile.Read(ref race.Finalized) != 0)
                {
                    if (!connected && !ct.IsCancellationRequested && Volatile.Read(ref race.Finalized) == 0)
                    {
                        confirmedFailure = true;
                        if (!isSibling)
                        {
                            Interlocked.Increment(ref race.OrigDstConnectFailed);
                        }
                    }
                    try { sock.Close(); } catch { }
                    return;
                }
                synSw.Stop();

                if (legIndex == 1)
                {
                    OnLeg1SynConnected(race, (int)synSw.ElapsedMilliseconds);
                }

                if (ct.IsCancellationRequested || Volatile.Read(ref race.Finalized) != 0)
                {
                    return;
                }

                sock.SendTimeout = 1500;
                helloSent = true;
                if (recipe == HyperOutboundRecipe.UserspaceOobMicro)
                {
                    SendUserspaceOobMicroHello(sock, race.ReframedHello, race.SniHost);
                }
                else if (recipe == HyperOutboundRecipe.UserspaceCompact4Tcp16)
                {
                    TlsDpiSplitter.SendCompact4Tcp16(sock, race.RawHello, race.RawHello.Length);
                }
                else if (recipe == HyperOutboundRecipe.UserspaceOobRaw)
                {
                    SendUserspaceOobRawHello(sock, race.RawHello, race.SniHost);
                }
                else if (recipe == HyperOutboundRecipe.None || useRawHello)
                {
                    // Single-send intact raw ClientHello (zero 500B TLS micro-record splitting).
                    // When recipe==None: Handle 1 sees IsOwnOutboundPort==true & TryGetOutboundRecipe==false -> untouched passthrough.
                    // When recipe==Kernel*: Handle 1 applies exact Kernel L4 Desync (S4/S1/S2/S6) to the intact ClientHello.
                    await SendAllSocketAsync(sock, race.RawHello, 0, race.RawHello.Length, ct).ConfigureAwait(false);
                }
                else
                {
                    // Single async send of micro-TLS reframed ClientHello -> Handle 1 applies exact Kernel L4 Desync recipe (S4/S1/S2/S6)!
                    await SendAllSocketAsync(sock, race.ReframedHello, 0, race.ReframedHello.Length, ct).ConfigureAwait(false);
                }

                if (ct.IsCancellationRequested || Volatile.Read(ref race.Finalized) != 0)
                {
                    return;
                }

                // Async wait for valid TLS ServerHello (0x16 0x03 ... 0x02) + 20ms fatal alert grace read
                byte[] respBuf = new byte[16384];
                int respTotal = await ReadStrictServerHelloResponseAsync(sock, respBuf, ct).ConfigureAwait(false);
                if (respTotal < 6 ||
                    respBuf[0] != 0x16 ||
                    respBuf[1] != 0x03 ||
                    respBuf[5] != 0x02 ||
                    ContainsFatalTlsAlert(respBuf, respTotal))
                {
                    if (!ct.IsCancellationRequested && Volatile.Read(ref race.Finalized) == 0)
                    {
                        confirmedFailure = true;
                    }
                    return;
                }

                // Attempt atomic first-winner claim
                lock (race.SyncLock)
                {
                    if (!race.WinnerClaimed && race.Finalized == 0)
                    {
                        race.WinnerClaimed = true;
                        becameWinner = true;
                        race.WinnerSocket = sock;
                        race.WinnerLocalPort = localPort;
                        race.WinnerIp = targetIpHostOrder;
                        race.WinnerRecipe = recipe;
                        race.WinnerFirstResp = respBuf;
                        race.WinnerFirstRespLen = respTotal;
                        race.WinnerLegIndex = legIndex;
                        race.WinnerIsSibling = isSibling;
                    }
                }

                if (becameWinner)
                {
                    try { cancelReg.Dispose(); } catch { }
                    cancelReg = default(CancellationTokenRegistration);
                    MarkOutboundHandshakeComplete(localPort, targetIpHostOrder);
                    CompleteRaceWithWinner(race);
                }
            }
            catch
            {
                if (!ct.IsCancellationRequested && Volatile.Read(ref race.Finalized) == 0)
                {
                    confirmedFailure = true;
                    if (inConnect && !isSibling)
                    {
                        Interlocked.Increment(ref race.OrigDstConnectFailed);
                    }
                }
            }
            finally
            {
                try { cancelReg.Dispose(); } catch { }
                if (!becameWinner)
                {
                    if (confirmedFailure)
                    {
                        if (!isSibling)
                        {
                            Interlocked.Increment(ref race.OrigDstConfirmedFailures);
                        }
                        if (legIndex == 1 && helloSent)
                        {
                            DemoteRecipeOnFailure(race.SniHost, race.OrigDstIp, recipe);
                        }
                    }
                    if (sock != null)
                    {
                        try { sock.LingerState = new LingerOption(true, 0); } catch { }
                        try { sock.Close(); } catch { }
                    }
                    if (registered && localPort != 0)
                    {
                        UnregisterOutboundPort(localPort, targetIpHostOrder, PortReleaseGraceMs);
                    }
                }

                int remainingInFlight = Interlocked.Decrement(ref race.InFlightLegs);
                if (!becameWinner && Volatile.Read(ref race.Finalized) == 0)
                {
                    // Fast failover: if active leg(s) failed early (e.g. RST / TLS alert 0x15), fire next wave immediately!
                    if (legIndex == 1 && Volatile.Read(ref race.Leg2Started) == 0)
                    {
                        TryLaunchLeg2(race);
                    }
                    else if (remainingInFlight <= 0)
                    {
                        AdvanceHedgeOrFinish(race);
                    }
                }

                ReleaseRaceResources(race);
                if (hostSemToRelease != null)
                {
                    try { hostSemToRelease.Release(); } catch { }
                }
                if (primarySemToRelease != null)
                {
                    try { primarySemToRelease.Release(); } catch { }
                }
                try { _hedgeLegGate.Release(); } catch { }
            }
        }

        private static async Task<int> ReceiveChunkAsync(Socket sock, byte[] buf, int offset, int count, CancellationToken ct)
        {
            if (sock == null || ct.IsCancellationRequested || count <= 0) return 0;
            Task<int> recvTask = Task.Factory.FromAsync(
                delegate(AsyncCallback cb, object state)
                {
                    return sock.BeginReceive(buf, offset, count, SocketFlags.None, cb, state);
                },
                delegate(IAsyncResult ar)
                {
                    return sock.EndReceive(ar);
                },
                null);
            return await recvTask.ConfigureAwait(false);
        }

        private static async Task SendAllSocketAsync(Socket sock, byte[] buf, int offset, int count, CancellationToken ct)
        {
            int sentTotal = 0;
            while (sentTotal < count)
            {
                if (ct.IsCancellationRequested)
                {
                    throw new OperationCanceledException(ct);
                }
                int curOff = offset + sentTotal;
                int curRem = count - sentTotal;
                int n = await Task.Factory.FromAsync(
                    delegate(AsyncCallback cb, object state)
                    {
                        return sock.BeginSend(buf, curOff, curRem, SocketFlags.None, cb, state);
                    },
                    delegate(IAsyncResult ar)
                    {
                        return sock.EndSend(ar);
                    },
                    null).ConfigureAwait(false);
                if (n <= 0)
                {
                    throw new SocketException((int)SocketError.ConnectionReset);
                }
                sentTotal += n;
            }
        }

        private static async Task<bool> ConnectSocketAsync(
            Socket sock, IPAddress dstAddr, int targetPort, int timeoutMs, CancellationToken ct)
        {
            if (sock == null || ct.IsCancellationRequested) return false;
            Task connectTask = Task.Factory.FromAsync(
                delegate(AsyncCallback cb, object state)
                {
                    return sock.BeginConnect(dstAddr, targetPort, cb, state);
                },
                delegate(IAsyncResult ar)
                {
                    sock.EndConnect(ar);
                },
                null);
            try
            {
                using (CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    Task delayTask = Task.Delay(timeoutMs, timeoutCts.Token);
                    Task completed = await Task.WhenAny(connectTask, delayTask).ConfigureAwait(false);
                    if (completed != connectTask || ct.IsCancellationRequested)
                    {
                        try { sock.Close(); } catch { }
                        return false;
                    }
                    timeoutCts.Cancel();
                    await connectTask.ConfigureAwait(false);
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        private static async Task<int> ReadStrictServerHelloResponseAsync(Socket sock, byte[] respBuf, CancellationToken ct)
        {
            int total = 0;
            Stopwatch sw = Stopwatch.StartNew();
            using (CancellationTokenSource overallCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                overallCts.CancelAfter(LegFirstByteTimeoutMs);
                CancellationToken linkedCt = overallCts.Token;
                CancellationTokenRegistration abortReg = linkedCt.Register(delegate
                {
                    try { sock.Close(); } catch { }
                });
                try
                {
                    while (total < 6)
                    {
                        if (linkedCt.IsCancellationRequested) return 0;
                        int remMs = LegFirstByteTimeoutMs - (int)sw.ElapsedMilliseconds;
                        if (remMs <= 0) return 0;

                        int n = await ReceiveChunkAsync(sock, respBuf, total, respBuf.Length - total, linkedCt).ConfigureAwait(false);
                        if (n <= 0) return 0;
                        total += n;

                        // Reject immediate fatal alert (0x15) or non-TLS response on byte 0 without waiting
                        if (respBuf[0] == 0x15 || respBuf[0] != 0x16)
                        {
                            return 0;
                        }
                        if (total >= 2 && respBuf[1] != 0x03)
                        {
                            return 0;
                        }
                        if (total >= 6 && respBuf[5] != 0x02)
                        {
                            return 0;
                        }
                    }

                    // Drain any already-queued bytes (0ms wait)
                    while (!ct.IsCancellationRequested && total < respBuf.Length && sock.Available > 0)
                    {
                        int extra = sock.Receive(respBuf, total, respBuf.Length - total, SocketFlags.None);
                        if (extra <= 0) break;
                        total += extra;
                    }

                    // Disarm first-byte timeout once valid ServerHello arrived so the 20ms alert grace read
                    // cannot abort a healthy handshake that arrived near LegFirstByteTimeoutMs.
                    abortReg.Dispose();
                    abortReg = ct.Register(delegate
                    {
                        try { sock.Close(); } catch { }
                    });

                    // 20ms non-destructive alert grace read using Task.Delay + zero-timeout Poll (NO dangling BeginReceive!)
                    // Catches late fatal TLS alerts (0x15) and early RST/EOF while keeping ALL arrived bytes in respBuf.
                    if (!ct.IsCancellationRequested && total < respBuf.Length && ServerHelloAlertGraceMs > 0 &&
                        !ContainsFatalTlsAlert(respBuf, total))
                    {
                        int waitedMs = 0;
                        while (waitedMs < ServerHelloAlertGraceMs && !ct.IsCancellationRequested && total < respBuf.Length)
                        {
                            if (sock.Available > 0)
                            {
                                int extra = sock.Receive(respBuf, total, respBuf.Length - total, SocketFlags.None);
                                if (extra <= 0) return 0;
                                total += extra;
                                if (ContainsFatalTlsAlert(respBuf, total)) return 0;
                                break;
                            }
                            if (sock.Poll(0, SelectMode.SelectRead))
                            {
                                if (sock.Available == 0)
                                {
                                    // Early EOF/RST immediately after ServerHello -> reject leg!
                                    return 0;
                                }
                                int extra = sock.Receive(respBuf, total, respBuf.Length - total, SocketFlags.None);
                                if (extra <= 0) return 0;
                                total += extra;
                                if (ContainsFatalTlsAlert(respBuf, total)) return 0;
                                break;
                            }
                            if (sock.Poll(0, SelectMode.SelectError))
                            {
                                return 0;
                            }
                            int sliceMs = Math.Min(5, ServerHelloAlertGraceMs - waitedMs);
                            await Task.Delay(sliceMs, ct).ConfigureAwait(false);
                            waitedMs += sliceMs;
                        }
                    }
                }
                catch
                {
                    return 0;
                }
                finally
                {
                    try { abortReg.Dispose(); } catch { }
                }
            }

            return total;
        }

        private static bool ContainsFatalTlsAlert(byte[] data, int len)
        {
            if (data == null || len < 7) return false;
            int pos = 0;
            while (pos + 5 <= len)
            {
                byte contentType = data[pos];
                byte verMaj = data[pos + 1];
                int recLen = ((data[pos + 3] & 0xFF) << 8) | (data[pos + 4] & 0xFF);
                if (verMaj != 0x03 || recLen <= 0 || pos + 5 + recLen > len)
                {
                    break;
                }
                if (contentType == 0x15 && recLen == 2 && data[pos + 5] == 0x02)
                {
                    return true;
                }
                pos += 5 + recLen;
            }
            return TlsDpiSplitter.LooksLikeFatalTlsAlert(data, len);
        }

        private static void SendUserspaceOobMicroHello(Socket sock, byte[] reframedHello, string sniHost)
        {
            if (sock == null || reframedHello == null || reframedHello.Length == 0) return;

            bool oobHostile = !string.IsNullOrEmpty(sniHost) &&
                (PacketDesyncCodec.IsOobHostileOrCloudFrontHost(sniHost) ||
                 PacketDesyncCodec.IsPureDomesticDomain(sniHost) ||
                 PacketDesyncCodec.IsAntiCheatDomain(sniHost));

            if (!oobHostile)
            {
                try
                {
                    byte preOob = PolymorphicStealthCodec.NextNonZeroOobByte();
                    sock.Send(new byte[] { preOob }, 0, 1, SocketFlags.OutOfBand);
                    TlsDpiSplitter.WaitMicroFlush(100);
                }
                catch { }
            }

            // Stream the pre-built micro-TLS records cleanly, flushing separate TCP segments across the first 8 records
            int pos = 0;
            int recIdx = 0;
            int totalLen = reframedHello.Length;
            while (pos < totalLen)
            {
                int chunkLen = totalLen - pos;
                if (pos + 5 <= totalLen && reframedHello[pos] == 0x16 && reframedHello[pos + 1] == 0x03)
                {
                    int rLen = ((reframedHello[pos + 3] & 0xFF) << 8) | (reframedHello[pos + 4] & 0xFF);
                    if (rLen > 0 && pos + 5 + rLen <= totalLen)
                    {
                        chunkLen = 5 + rLen;
                    }
                }

                SendAllSocket(sock, reframedHello, pos, chunkLen);
                pos += chunkLen;
                recIdx++;
                if (pos < totalLen && recIdx <= 8)
                {
                    TlsDpiSplitter.WaitMicroFlush(80);
                }
            }
        }

        private static void SendUserspaceOobRawHello(Socket sock, byte[] rawHello, string sniHost)
        {
            if (sock == null || rawHello == null || rawHello.Length == 0) return;

            int recEnd = TlsDpiSplitter.ExpectedClientHelloLength(rawHello, rawHello.Length);
            if (recEnd < 45 || recEnd > rawHello.Length)
            {
                TlsDpiSplitter.SendCompact4Tcp16(sock, rawHello, rawHello.Length);
                return;
            }

            int[] sni = TlsDpiSplitter.FindTlsSniSpan(rawHello, 0, recEnd);
            if (sni == null || sni.Length < 2 || sni[1] - sni[0] < 2)
            {
                TlsDpiSplitter.SendCompact4Tcp16(sock, rawHello, rawHello.Length);
                return;
            }

            int sniStart = sni[0];
            int sniEnd = sni[1];
            int sniLen = sniEnd - sniStart;
            int sldMid = TlsDpiSplitter.FindSldMidpoint(rawHello, sniStart, sniEnd);
            int cut1 = (sldMid > sniStart + 2)
                ? (sniStart + 1)
                : (sniStart + Math.Min(3, Math.Max(1, sniLen / 2)));
            if (cut1 <= 6 || cut1 >= recEnd - 1)
            {
                TlsDpiSplitter.SendCompact4Tcp16(sock, rawHello, rawHello.Length);
                return;
            }

            string detectedSni = TlsDpiSplitter.ExtractSniHostname(rawHello, recEnd);
            string effectiveHost = !string.IsNullOrEmpty(detectedSni) ? detectedSni : sniHost;
            bool oobHostile = !string.IsNullOrEmpty(effectiveHost) &&
                (PacketDesyncCodec.IsOobHostileOrCloudFrontHost(effectiveHost) ||
                 PacketDesyncCodec.IsPureDomesticDomain(effectiveHost) ||
                 PacketDesyncCodec.IsAntiCheatDomain(effectiveHost));

            if (!oobHostile)
            {
                try
                {
                    byte preOob = PolymorphicStealthCodec.NextNonZeroOobByte();
                    sock.Send(new byte[] { preOob }, 0, 1, SocketFlags.OutOfBand);
                    TlsDpiSplitter.WaitMicroFlush(120);
                }
                catch { }
            }

            byte recType = rawHello[0];
            byte verMaj = rawHello[1];
            byte verMin = rawHello[2];
            int trailingLen = rawHello.Length - recEnd;
            const int hdrCut = 7;

            if (cut1 > hdrCut)
            {
                EmitChunkedTlsRecordsRaw(sock, rawHello, recType, verMaj, verMin, 5, hdrCut, 0, 0);
                TlsDpiSplitter.WaitMicroFlush(80);
                EmitChunkedTlsRecordsRaw(sock, rawHello, recType, verMaj, verMin, hdrCut, cut1, 0, 0);
            }
            else
            {
                EmitChunkedTlsRecordsRaw(sock, rawHello, recType, verMaj, verMin, 5, cut1, 0, 0);
            }
            TlsDpiSplitter.WaitMicroFlush(80);
            if (sldMid > cut1 + 1 && sldMid < recEnd - 1)
            {
                EmitChunkedTlsRecordsRaw(sock, rawHello, recType, verMaj, verMin, cut1, sldMid, 0, 0);
                TlsDpiSplitter.WaitMicroFlush(80);
                EmitChunkedTlsRecordsRaw(sock, rawHello, recType, verMaj, verMin, sldMid, recEnd, recEnd, trailingLen);
            }
            else
            {
                EmitChunkedTlsRecordsRaw(sock, rawHello, recType, verMaj, verMin, cut1, recEnd, recEnd, trailingLen);
            }
        }

        private static void EmitChunkedTlsRecordsRaw(
            Socket sock, byte[] src, byte recType, byte verMaj, byte verMin,
            int startOff, int endOff, int trailingOff, int trailingLen)
        {
            int pos = startOff;
            while (pos < endOff)
            {
                int chunkLen = Math.Min(MaxChunkPayloadBytes, endOff - pos);
                bool isLast = (pos + chunkLen >= endOff);
                int extraTail = (isLast && trailingLen > 0) ? trailingLen : 0;
                byte[] rec = new byte[5 + chunkLen + extraTail];
                rec[0] = recType;
                rec[1] = verMaj;
                rec[2] = verMin;
                rec[3] = (byte)((chunkLen >> 8) & 0xFF);
                rec[4] = (byte)(chunkLen & 0xFF);
                Buffer.BlockCopy(src, pos, rec, 5, chunkLen);
                if (extraTail > 0)
                {
                    Buffer.BlockCopy(src, trailingOff, rec, 5 + chunkLen, extraTail);
                }
                SendAllSocket(sock, rec, 0, rec.Length);
                pos += chunkLen;
            }
        }

        private static void DisposeRaceTimersLocked(HedgeRaceState race)
        {
            if (race.Leg2Timer != null)
            {
                try { race.Leg2Timer.Dispose(); } catch { }
                race.Leg2Timer = null;
            }
            if (race.Leg3Timer != null)
            {
                try { race.Leg3Timer.Dispose(); } catch { }
                race.Leg3Timer = null;
            }
            if (race.Leg5Timer != null)
            {
                try { race.Leg5Timer.Dispose(); } catch { }
                race.Leg5Timer = null;
            }
            if (race.Wave3Timer != null)
            {
                try { race.Wave3Timer.Dispose(); } catch { }
                race.Wave3Timer = null;
            }
            if (race.DeadlineTimer != null)
            {
                try { race.DeadlineTimer.Dispose(); } catch { }
                race.DeadlineTimer = null;
            }
        }

        private static void ReleaseRaceResources(HedgeRaceState race)
        {
            if (Interlocked.Decrement(ref race.ResourceRefs) == 0)
            {
                try { race.Cts.Dispose(); } catch { }
            }
        }

        private void CompleteRaceWithWinner(HedgeRaceState race)
        {
            lock (race.SyncLock)
            {
                if (race.Finalized != 0)
                {
                    return;
                }
                Volatile.Write(ref race.Finalized, 1);
                DisposeRaceTimersLocked(race);
            }

            // Immediately cancel & abort all losing legs and unblock any coalesced waiter!
            ReleaseOwnedProbeSlot(race, race.WinnerRecipe);
            try { race.Cts.Cancel(); } catch { }

            Socket winnerSock = race.WinnerSocket;
            ushort winnerPort = race.WinnerLocalPort;
            uint winnerIp = race.WinnerIp;
            HyperOutboundRecipe winnerRecipe = race.WinnerRecipe;
            byte[] firstResp = race.WinnerFirstResp;
            int firstRespLen = race.WinnerFirstRespLen;
            int legIndex = race.WinnerLegIndex;
            bool isSibling = race.WinnerIsSibling;

            // Record ServerHello-only win strictly as Provisional (3m TTL; NEVER overwrites Verified 15m entries!)
            if (winnerRecipe == HyperOutboundRecipe.None && IsForeignGgc(race.IsLocalGgc, race.SniHost))
            {
                string rawKey = GetForeignGgcRawKey(race.SniHost);
                if (!string.IsNullOrEmpty(rawKey))
                {
                    if (_foreignGgcRawFirstUntilTicks.Count > 256) _foreignGgcRawFirstUntilTicks.Clear();
                    _foreignGgcRawFirstUntilTicks[rawKey] = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(10).Ticks;
                }
            }
            RememberWinningRecipe(race.SniHost, winnerIp, winnerRecipe, false);
            if (isSibling && race.OrigDstIp != 0u && race.OrigDstIp != winnerIp && IsGgcHost(race.SniHost))
            {
                int origFailures = Volatile.Read(ref race.OrigDstConfirmedFailures);
                int origConnectFailed = Volatile.Read(ref race.OrigDstConnectFailed);
                if (origFailures >= 2 || origConnectFailed >= 1)
                {
                    try { DohResolver.MarkGgcSiblingDead(race.OrigDstIp, 30); } catch { }
                }
            }

            Interlocked.Increment(ref _totalWinsCount);
            if (legIndex >= 2)
            {
                Interlocked.Increment(ref _totalHedgeWinsCount);
            }
            if (isSibling)
            {
                Interlocked.Increment(ref _totalSiblingWinsCount);
            }

            ReleaseRaceResources(race);

            try
            {
                winnerSock.ReceiveTimeout = 0;
                winnerSock.SendTimeout = 0;
                SendAllSocket(race.ClientSocket, firstResp, 0, firstRespLen);

                StartAsyncBidirectionalSplice(
                    race.SessionId,
                    race.ClientSocket,
                    winnerSock,
                    winnerPort,
                    winnerIp,
                    race.SniHost,
                    winnerRecipe,
                    isSibling,
                    race.ReleaseSessionCount);
            }
            catch
            {
                try { race.ClientSocket.Close(); } catch { }
                try { winnerSock.Close(); } catch { }
                if (winnerPort != 0)
                {
                    UnregisterOutboundPort(winnerPort, winnerIp, PortReleaseGraceMs);
                }
                race.ReleaseSessionCount();
            }
        }

        private void FinishRaceWithoutWinner(HedgeRaceState race)
        {
            lock (race.SyncLock)
            {
                if (race.WinnerClaimed || race.Finalized != 0)
                {
                    return;
                }
                Volatile.Write(ref race.Finalized, 1);
                DisposeRaceTimersLocked(race);
            }

            ReleaseOwnedProbeSlot(race, HyperOutboundRecipe.None);
            try { race.Cts.Cancel(); } catch { }
            Interlocked.Increment(ref _totalFailuresCount);

            // Mark dead GGC/blackholed origin IP when confirmed failures hit threshold (fixes silent dead-GGC blind spot)
            int origFailures = Volatile.Read(ref race.OrigDstConfirmedFailures);
            int origConnectFailed = Volatile.Read(ref race.OrigDstConnectFailed);
            if (race.OrigDstIp != 0u && (origFailures >= 2 || origConnectFailed >= 1))
            {
                if (IsGgcHost(race.SniHost) || race.IsLocalGgc)
                {
                    try { DohResolver.MarkGgcSiblingDead(race.OrigDstIp, 45); } catch { }
                }
                try
                {
                    IspStrategyCore.RecordBlackholedTcp443Ip(race.OrigDstIp, race.SniHost, origConnectFailed >= 1);
                }
                catch { }
            }

            try { race.ClientSocket.Close(); } catch { }
            race.ReleaseSessionCount();
            ReleaseRaceResources(race);
        }

        private void AbortRaceExternal(HedgeRaceState race)
        {
            FinishRaceWithoutWinner(race);
        }

        private static bool IsGgcHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return host.EndsWith(".googlevideo.com", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".c.youtube.com", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(host, "googlevideo.com", StringComparison.OrdinalIgnoreCase);
        }

        private static bool ConnectSocketWithTimeout(
            Socket sock, IPAddress dstAddr, int targetPort, int timeoutMs, CancellationToken ct)
        {
            if (sock == null || ct.IsCancellationRequested) return false;
            ManualResetEventSlim connectDone = new ManualResetEventSlim(false);
            int connectRefs = 2;
            Action releaseConnectEvent = delegate
            {
                if (Interlocked.Decrement(ref connectRefs) == 0)
                {
                    try { connectDone.Dispose(); } catch { }
                }
            };

            IAsyncResult connectAr;
            try
            {
                connectAr = sock.BeginConnect(dstAddr, targetPort, delegate(IAsyncResult ar)
                {
                    try { connectDone.Set(); } catch { }
                    releaseConnectEvent();
                }, null);
            }
            catch
            {
                releaseConnectEvent();
                releaseConnectEvent();
                throw;
            }

            bool signaled = false;
            try
            {
                signaled = ct.CanBeCanceled
                    ? connectDone.Wait(timeoutMs, ct)
                    : connectDone.Wait(timeoutMs);
            }
            catch (OperationCanceledException)
            {
                signaled = false;
            }
            finally
            {
                releaseConnectEvent();
            }

            if (!signaled || ct.IsCancellationRequested)
            {
                return false;
            }
            sock.EndConnect(connectAr);
            return true;
        }

        private static void SendAllSocket(Socket sock, byte[] buf, int offset, int count)
        {
            int sentTotal = 0;
            while (sentTotal < count)
            {
                int n = sock.Send(buf, offset + sentTotal, count - sentTotal, SocketFlags.None);
                if (n <= 0)
                {
                    throw new SocketException((int)SocketError.ConnectionReset);
                }
                sentTotal += n;
            }
        }

        // =========================================================================
        // 6. High-Speed Bidirectional Pooled 128KB Zero-Parse Async IOCP Splice
        //    (ZERO blocked ThreadPool threads, ZERO post-TLS stall watchdog!)
        // =========================================================================

        private void StartAsyncBidirectionalSplice(
            long sessionId,
            Socket clientSocket,
            Socket remoteSocket,
            ushort remoteLocalPort,
            uint remoteDstIp,
            string sniHost,
            HyperOutboundRecipe winnerRecipe,
            bool winnerIsSibling,
            Action releaseSessionCount)
        {
            if (!_running)
            {
                try { clientSocket.Close(); } catch { }
                try { remoteSocket.Close(); } catch { }
                if (remoteLocalPort != 0)
                {
                    UnregisterOutboundPort(remoteLocalPort, remoteDstIp, PortReleaseGraceMs);
                }
                releaseSessionCount();
                return;
            }

            AsyncSpliceSession session = new AsyncSpliceSession(
                this, clientSocket, remoteSocket, remoteLocalPort, remoteDstIp,
                sniHost, winnerRecipe, winnerIsSibling, releaseSessionCount);
            _activeSessionTeardowns[sessionId] = delegate
            {
                session.CloseBoth();
            };

            if (!_running)
            {
                session.CloseBoth();
                return;
            }

            session.Start();
        }

        private sealed class AsyncSpliceSession
        {
            private readonly object _timerLock = new object();
            private readonly HyperDesyncReframer _owner;
            private readonly Socket _client;
            private readonly Socket _remote;
            private readonly ushort _remoteLocalPort;
            private readonly uint _remoteDstIp;
            private readonly string _sniHost;
            private readonly HyperOutboundRecipe _winnerRecipe;
            private readonly bool _winnerIsSibling;
            private readonly Action _releaseSessionCount;
            private readonly Stopwatch _clock = Stopwatch.StartNew();
            private readonly DirectionPump _clientToRemote;
            private readonly DirectionPump _remoteToClient;
            private Timer _halfCloseWatchdog;
            private int _closed;
            private int _halfClosedDirections;
            private long _remoteRxBytes;
            private int _verifiedPromoted;
            private int _isp64KbVerified;
            private int _clientInitiatedClose;
            private int _outcomeReported;
            private int _bulkUpsized;

            public AsyncSpliceSession(
                HyperDesyncReframer owner,
                Socket client,
                Socket remote,
                ushort remoteLocalPort,
                uint remoteDstIp,
                string sniHost,
                HyperOutboundRecipe winnerRecipe,
                bool winnerIsSibling,
                Action releaseSessionCount)
            {
                _owner = owner;
                _client = client;
                _remote = remote;
                _remoteLocalPort = remoteLocalPort;
                _remoteDstIp = remoteDstIp;
                _sniHost = sniHost;
                _winnerRecipe = winnerRecipe;
                _winnerIsSibling = winnerIsSibling;
                _releaseSessionCount = releaseSessionCount;
                _clientToRemote = new DirectionPump(this, client, remote, false);
                _remoteToClient = new DirectionPump(this, remote, client, true);
            }

            public void Start()
            {
                _clientToRemote.Start();
                _remoteToClient.Start();
            }

            public void RecordRemoteRxBytes(int count)
            {
                if (count <= 0) return;

                // Keep half-close watchdog idle-based so active 1080p/4K downloads never get killed mid-transfer!
                if (Volatile.Read(ref _halfClosedDirections) == 1 && Volatile.Read(ref _closed) == 0)
                {
                    lock (_timerLock)
                    {
                        if (Volatile.Read(ref _closed) == 0 && _halfCloseWatchdog != null)
                        {
                            try { _halfCloseWatchdog.Change(HalfCloseWatchdogMs, Timeout.Infinite); } catch { }
                        }
                    }
                }

                long total = Interlocked.Add(ref _remoteRxBytes, count);
                if (Volatile.Read(ref _bulkUpsized) == 0 && total >= BulkUpsizeThresholdBytes &&
                    Interlocked.CompareExchange(ref _bulkUpsized, 1, 0) == 0)
                {
                    try { _remote.ReceiveBufferSize = BulkSocketBufferSize; } catch { }
                    try { _remote.SendBufferSize = BulkSocketBufferSize; } catch { }
                    try { _client.ReceiveBufferSize = BulkSocketBufferSize; } catch { }
                    try { _client.SendBufferSize = BulkSocketBufferSize; } catch { }
                }
                int elapsedMs = (int)_clock.ElapsedMilliseconds;
                if (Volatile.Read(ref _verifiedPromoted) == 0 &&
                    (total >= VerifiedMinRxBytes || (elapsedMs >= VerifiedMinElapsedMs && total >= VerifiedMinRxBytes / 2)))
                {
                    if (Interlocked.CompareExchange(ref _verifiedPromoted, 1, 0) == 0)
                    {
                        if (_winnerRecipe != HyperOutboundRecipe.None)
                        {
                            _owner.OnPostTlsVerifiedLocal(_sniHost, _remoteDstIp, _winnerRecipe, _winnerIsSibling);
                        }
                        else if (IsGgcHost(_sniHost) && _remoteDstIp != 0u)
                        {
                            long remQ;
                            _owner._softQuarantinedIps.TryRemove(_remoteDstIp, out remQ);
                            try { DohResolver.MarkGgcSiblingAlive(_remoteDstIp); } catch { }
                        }
                    }
                }
                if (_winnerRecipe != HyperOutboundRecipe.None &&
                    Volatile.Read(ref _isp64KbVerified) == 0 && total >= IspVerifiedMinRxBytes)
                {
                    if (Interlocked.CompareExchange(ref _isp64KbVerified, 1, 0) == 0)
                    {
                        ReportIspPostTlsOutcome(_sniHost, _remoteDstIp, _winnerRecipe, true, total, elapsedMs);
                    }
                }
            }

            public void OnDirectionFinish(bool fromRemote, bool hardError)
            {
                if (!fromRemote && !hardError)
                {
                    Volatile.Write(ref _clientInitiatedClose, 1);
                }

                long rx = Interlocked.Read(ref _remoteRxBytes);
                int elapsedMs = (int)_clock.ElapsedMilliseconds;
                bool ignoreClientFin = Volatile.Read(ref _clientInitiatedClose) != 0 && !hardError;
                bool trackPlainGgc = _winnerRecipe == HyperOutboundRecipe.None && IsGgcHost(_sniHost);

                if (fromRemote && (_winnerRecipe != HyperOutboundRecipe.None || trackPlainGgc))
                {
                    bool verifiedEnough = rx >= VerifiedMinRxBytes && Volatile.Read(ref _verifiedPromoted) != 0;
                    bool earlyBad = hardError
                        ? (rx < EarlyFailureMaxRxBytes && elapsedMs < EarlyFailureMaxElapsedMs && !verifiedEnough)
                        : (!ignoreClientFin && rx == 0 && elapsedMs < EarlyFailureMaxElapsedMs && !verifiedEnough);

                    if (earlyBad)
                    {
                        if (Interlocked.CompareExchange(ref _outcomeReported, 1, 0) == 0)
                        {
                            _owner.OnPostTlsEarlyFailure(
                                _sniHost, _remoteDstIp, _winnerRecipe, _winnerIsSibling,
                                hardError, rx, elapsedMs);
                        }
                    }
                    else if (!hardError && _winnerRecipe != HyperOutboundRecipe.None)
                    {
                        if (rx >= IspVerifiedMinRxBytes && Interlocked.CompareExchange(ref _isp64KbVerified, 1, 0) == 0)
                        {
                            if (Interlocked.CompareExchange(ref _verifiedPromoted, 1, 0) == 0)
                            {
                                _owner.OnPostTlsVerifiedLocal(_sniHost, _remoteDstIp, _winnerRecipe, _winnerIsSibling);
                            }
                            ReportIspPostTlsOutcome(_sniHost, _remoteDstIp, _winnerRecipe, true, rx, elapsedMs);
                        }
                        else if (rx > 0 && Volatile.Read(ref _isp64KbVerified) == 0 &&
                                 Interlocked.CompareExchange(ref _outcomeReported, 1, 0) == 0)
                        {
                            // Clean EOF under 64KB: report cleanTransfer=true (no penalty, no 6h promotion)
                            ReportIspPostTlsOutcome(_sniHost, _remoteDstIp, _winnerRecipe, true, rx, elapsedMs);
                        }
                    }
                }

                if (hardError)
                {
                    CloseBoth();
                }
                else
                {
                    OnDirectionCleanEof();
                }
            }

            public void OnDirectionCleanEof()
            {
                int halfClosed = Interlocked.Increment(ref _halfClosedDirections);
                if (halfClosed >= 2)
                {
                    CloseBoth();
                }
                else if (halfClosed == 1)
                {
                    lock (_timerLock)
                    {
                        if (Volatile.Read(ref _closed) == 0 && _halfCloseWatchdog == null)
                        {
                            Timer t = new Timer(delegate { CloseBoth(); }, null, Timeout.Infinite, Timeout.Infinite);
                            _halfCloseWatchdog = t;
                            try { t.Change(HalfCloseWatchdogMs, Timeout.Infinite); } catch { }
                        }
                    }
                }
            }

            public void CloseBoth()
            {
                if (Interlocked.Exchange(ref _closed, 1) != 0)
                {
                    return;
                }
                Timer watchdog;
                lock (_timerLock)
                {
                    watchdog = _halfCloseWatchdog;
                    _halfCloseWatchdog = null;
                }
                if (watchdog != null)
                {
                    try { watchdog.Dispose(); } catch { }
                }
                try { _client.Close(); } catch { }
                try { _remote.Close(); } catch { }
                if (_remoteLocalPort != 0)
                {
                    UnregisterOutboundPort(_remoteLocalPort, _remoteDstIp, PortReleaseGraceMs);
                }
                _releaseSessionCount();
            }
        }

        private sealed class DirectionPump
        {
            private readonly AsyncSpliceSession _session;
            private readonly Socket _src;
            private readonly Socket _dst;
            private readonly bool _fromRemote;
            private readonly AsyncCallback _onRecv;
            private readonly AsyncCallback _onSend;
            private byte[] _buf;
            private int _sendOffset;
            private int _sendRemaining;
            private int _done;

            public DirectionPump(AsyncSpliceSession session, Socket src, Socket dst, bool fromRemote)
            {
                _session = session;
                _src = src;
                _dst = dst;
                _fromRemote = fromRemote;
                _buf = RentSpliceBuffer();
                _onRecv = OnReceiveCompleted;
                _onSend = OnSendCompleted;
            }

            public void Start()
            {
                ReceiveLoop();
            }

            private void ReceiveLoop()
            {
                while (Volatile.Read(ref _done) == 0)
                {
                    byte[] buf = _buf;
                    if (buf == null) return;
                    IAsyncResult ar;
                    try
                    {
                        ar = _src.BeginReceive(buf, 0, buf.Length, SocketFlags.None, _onRecv, null);
                    }
                    catch
                    {
                        Finish(true);
                        return;
                    }

                    if (!ar.CompletedSynchronously)
                    {
                        return;
                    }

                    if (!ProcessReceiveAndSendSync(ar))
                    {
                        return;
                    }
                }
            }

            private void OnReceiveCompleted(IAsyncResult ar)
            {
                if (ar.CompletedSynchronously) return;
                if (ProcessReceiveAndSendSync(ar))
                {
                    ReceiveLoop();
                }
            }

            private bool ProcessReceiveAndSendSync(IAsyncResult ar)
            {
                int n;
                try
                {
                    n = _src.EndReceive(ar);
                }
                catch
                {
                    Finish(true);
                    return false;
                }

                if (n <= 0)
                {
                    Finish(false);
                    return false;
                }

                if (_fromRemote)
                {
                    _session.RecordRemoteRxBytes(n);
                }

                _sendOffset = 0;
                _sendRemaining = n;
                return SendLoopSync();
            }

            private bool SendLoopSync()
            {
                byte[] buf = _buf;
                if (buf == null) return false;

                while (_sendRemaining > 0)
                {
                    IAsyncResult sendAr;
                    try
                    {
                        sendAr = _dst.BeginSend(buf, _sendOffset, _sendRemaining, SocketFlags.None, _onSend, null);
                    }
                    catch
                    {
                        Finish(true);
                        return false;
                    }

                    if (!sendAr.CompletedSynchronously)
                    {
                        return false;
                    }

                    int sent;
                    try
                    {
                        sent = _dst.EndSend(sendAr);
                    }
                    catch
                    {
                        Finish(true);
                        return false;
                    }

                    if (sent <= 0)
                    {
                        Finish(true);
                        return false;
                    }

                    _sendOffset += sent;
                    _sendRemaining -= sent;
                }

                return true;
            }

            private void OnSendCompleted(IAsyncResult ar)
            {
                if (ar.CompletedSynchronously) return;

                int sent;
                try
                {
                    sent = _dst.EndSend(ar);
                }
                catch
                {
                    Finish(true);
                    return;
                }

                if (sent <= 0)
                {
                    Finish(true);
                    return;
                }

                _sendOffset += sent;
                _sendRemaining -= sent;

                if (_sendRemaining > 0)
                {
                    if (!SendLoopSync())
                    {
                        return;
                    }
                }

                ReceiveLoop();
            }

            private void Finish(bool hardError)
            {
                if (Interlocked.Exchange(ref _done, 1) != 0)
                {
                    return;
                }

                byte[] buf = Interlocked.Exchange(ref _buf, null);
                if (buf != null)
                {
                    ReturnSpliceBuffer(buf);
                }

                if (hardError)
                {
                    _session.OnDirectionFinish(_fromRemote, true);
                }
                else
                {
                    try { _dst.Shutdown(SocketShutdown.Send); } catch { }
                    _session.OnDirectionFinish(_fromRemote, false);
                }
            }
        }

        private void Log(string msg)
        {
            Action<string> handler = OnLogEvent;
            if (handler != null)
            {
                try { handler("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg); } catch { }
            }
        }

        public void Dispose()
        {
            Stop();
        }
    }
}
