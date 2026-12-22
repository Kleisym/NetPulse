using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Threading;

namespace NetPulse.Bypass
{
    public struct TcpFlowKey : IEquatable<TcpFlowKey>
    {
        public readonly uint ClientIp;
        public readonly ushort ClientPort;
        public readonly uint ServerIp;
        public readonly ushort ServerPort;

        public TcpFlowKey(uint clientIp, ushort clientPort, uint serverIp, ushort serverPort)
        {
            ClientIp = clientIp;
            ClientPort = clientPort;
            ServerIp = serverIp;
            ServerPort = serverPort;
        }

        public bool Equals(TcpFlowKey other) =>
            ClientIp == other.ClientIp && ClientPort == other.ClientPort &&
            ServerIp == other.ServerIp && ServerPort == other.ServerPort;

        public override bool Equals(object obj) => obj is TcpFlowKey other && Equals(other);

        public override int GetHashCode()
        {
            unchecked
            {
                uint h = ClientIp ^ ((uint)ClientPort << 16) ^ ServerPort;
                h ^= ServerIp * 0x9E3779B1u;
                return (int)h;
            }
        }
    }

    internal enum TcpTcbState
    {
        SynReceived = 0,
        Established = 1,
        CloseWait = 2,
        FinWait1 = 3,
        FinWait2 = 4,
        LastAck = 5,
        TimeWait = 6,
        Closed = 7
    }

    /// <remarks>
    /// Single-writer invariant per stream: callers must serialize concurrent Write / TryWriteNonBlocking calls
    /// so chunked TX lock slices (TxLockChunkBytes) never interleave SndNxt or packet batches.
    /// </remarks>
    internal sealed class TunTcpStream : Stream, IAbortableStream
    {
        private readonly UserspaceTcpStack _stack;
        private readonly UserspaceTcpStack.TcpTcb _tcb;
        private int _readTimeoutMs = Timeout.Infinite;
        private int _writeTimeoutMs = Timeout.Infinite;
        private int _closed;

        internal TunTcpStream(UserspaceTcpStack stack, UserspaceTcpStack.TcpTcb tcb)
        {
            _stack = stack;
            _tcb = tcb;
            _tcb.AcquireStreamRef();
        }

        internal bool IsClosedOrAborted => Volatile.Read(ref _closed) != 0 || _tcb.Aborted || _tcb.State == TcpTcbState.Closed;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override bool CanTimeout => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int ReadTimeout
        {
            get => _readTimeoutMs;
            set => _readTimeoutMs = value;
        }

        public override int WriteTimeout
        {
            get => _writeTimeoutMs;
            set => _writeTimeoutMs = value;
        }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (buffer == null) throw new ArgumentNullException(nameof(buffer));
            if (offset < 0 || count < 0 || offset + count > buffer.Length) throw new ArgumentOutOfRangeException();
            if (count == 0) return 0;
            return _stack.ReadFromTcb(_tcb, buffer, offset, count, _readTimeoutMs);
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (buffer == null) throw new ArgumentNullException(nameof(buffer));
            if (offset < 0 || count < 0 || offset + count > buffer.Length) throw new ArgumentOutOfRangeException();
            if (count == 0) return;
            _stack.WriteToTcb(_tcb, buffer, offset, count, _writeTimeoutMs);
        }

        public void CloseWriteHalf()
        {
            if (Volatile.Read(ref _closed) == 0)
            {
                _stack.CloseTcbGracefully(_tcb);
            }
        }

        public void AbortWithRst()
        {
            Abort();
        }

        public void SendResetAndClose()
        {
            Abort();
        }

        internal int TryReadNonBlocking(byte[] buffer, int offset, int count, Action onReady, out bool eof, out bool aborted)
        {
            if (Volatile.Read(ref _closed) != 0)
            {
                eof = false;
                aborted = true;
                return 0;
            }
            return _stack.TryReadFromTcbNonBlocking(_tcb, buffer, offset, count, onReady, out eof, out aborted);
        }

        internal int TryWriteNonBlocking(byte[] buffer, int offset, int count, Action onReady, out bool closed)
        {
            if (Volatile.Read(ref _closed) != 0)
            {
                closed = true;
                return 0;
            }
            return _stack.TryWriteToTcbNonBlocking(_tcb, buffer, offset, count, onReady, out closed);
        }

        public void Abort()
        {
            if (Interlocked.Exchange(ref _closed, 1) == 0)
            {
                _stack.AbortTcb(_tcb, true);
                _tcb.ReleaseStreamRef();
            }
            else
            {
                _stack.AbortTcb(_tcb, true);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (Interlocked.Exchange(ref _closed, 1) == 0)
            {
                _stack.CloseTcbGracefully(_tcb);
                _tcb.ReleaseStreamRef();
            }
            base.Dispose(disposing);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    /// <summary>
    /// Compact RFC 793/2018/6298 IPv4 userspace TCP endpoint for Wintun Split-Tunnel:
    /// - Instant TCP RST+ACK for stale pre-launch sockets (srcIp != tunIp)
    /// - Full SYN MSS + Window Scale (WS=8) + SACK-Permitted negotiation; zero-LOH 64 KB -> 192 KB -> 512 KB -> 1 MB adaptive Rx ring (shrinks idle after 20s back to 64 KB floor), 2 MB unacked Tx cap, 128 KB burst
    /// - Immediate ACK on interactive &lt;16 KB turns (8ms delayed-ACK cap), RFC 6298 SRTT/RTTVAR RTO (40ms floor, 20ms active-unacked fast sweep), RFC 2018 SACK selective recovery, 3-dup-ACK fast retransmit, liveness-aware zero-window persist (200ms->30s backoff, 120s unresponsive / 600s cap)
    /// - Injectable packet sink and accept callback for deterministic in-memory self-tests.
    /// </summary>
    public sealed class UserspaceTcpStack : IDisposable
    {
        private const int MaxFlows = 8192;
        public const int InitialRxRingCapacity = 65536;               // 64 KB initial per flow (strictly < 85 KB LOH threshold!)
        public const int MediumRxRingCapacity = 196608;               // 192 KB intermediate bulk tier
        internal const int LargeRxRingCapacity = 524288;              // 512 KB sustained bulk tier
        internal const int XLargeRxRingCapacity = 1048576;            // 1 MB high-BDP bulk tier
        internal const int XXLargeRxRingCapacity = 2097152;           // 2 MB high-BDP bulk tier
        public const int MaxRxRingCapacity = 4194304;                 // 4 MB upsized cap for uncapped high-BDP bulk flows (idle shrinks to 64 KB)
        private const int RxRingMediumUpsizeThresholdBytes = 131072;  // Upsize 64 KB -> 192 KB after >= 128 KB sustained bulk (or > 75% fill)
        private const int RxRingLargeUpsizeThresholdBytes = 524288;   // Upsize 192 KB -> 512 KB after >= 512 KB sustained bulk (or > 75% fill)
        private const int RxRingXLargeUpsizeThresholdBytes = 1048576; // Upsize 512 KB -> 1 MB after >= 1 MB sustained bulk (or > 75% fill)
        private const int RxRingXXLargeUpsizeThresholdBytes = 2097152;// Upsize 1 MB -> 2 MB after >= 2 MB sustained bulk (or > 75% fill)
        private const int RxRingMaxUpsizeThresholdBytes = 4194304;    // Upsize 2 MB -> 4 MB after >= 4 MB sustained bulk (or > 75% fill)
        private const long RxRingSustainedBulkBytesPerSec = 524288L;  // >= 512 KB/s sustained rate required to leave 64 KB without backpressure
        internal const int RxRingIdleShrinkSeconds = 20;              // Shrink idle upsized rings back to 64 KB floor after 20s with 0 RX
        public const int MaxUnackedBytes = 8388608;                   // 8 MB in-flight per flow (dynamically bounded by ClientWnd)
        public const int MaxTxBurstBytes = 131072;                    // 128 KB per batch (<1ms TTFB flush, while MaxUnackedBytes=8 MB keeps pipe full!)
        internal const int TxLockChunkBytes = 32768;                  // Cap per-lock TX slice to 32 KB (wire build + checksums run outside tcb.Lock!)
        internal const int BaseRtoMs = 100;                           // 100ms RFC 6298 RTO floor (avoids spurious retx on 40ms Windows Delayed-ACK)
        internal const int InitialRtoMs = 120;                        // Conservative initial RTO until first Karn-safe RTT sample arrives
        internal const int MaxDataRtoMs = 10000;                      // 10s cap across retries
        internal const int MaxFinRtoMs = 1920;                        // 1.92s FIN RTO cap (aligned with 20s HalfClosedFinTimeoutSeconds)
        internal const int DataRtoMaxShift = 8;                       // 100ms << 8 -> capped at MaxDataRtoMs (10s)
        internal const int FinRtoMaxShift = 6;                        // 100ms << 6 -> capped at MaxFinRtoMs (1.92s)
        internal const int SweepDelayedAckIntervalMs = 8;             // 8ms delayed-ACK sweep (capped in 5-10ms) ONLY while PendingAckSegments > 0
        internal const int SweepFastIntervalMs = 20;                  // 20ms fast sweep ONLY while any flow has UnackedTx
        internal const int SweepIdleFlowIntervalMs = 150;             // 150ms sweep when flows are open & idle (0 flows stays suspended!)
        private const int MaxOooSegments = 256;
        private const int DefaultMss = 1460;
        public const int ServerWindowShift = 8;                       // Advertises up to 16 MB window (65535 << 8)
        private const int IdleTimeoutMinutes = 30;
        private const int HalfClosedFinTimeoutSeconds = 20;
        private const int FinWait2TimeoutSeconds = 60;
        private const int CloseWaitTimeoutSeconds = 120;
        internal const int CapacityEvictMinIdleSeconds = 60;          // Only evict oldest-idle flows >= 60s when MaxFlows is reached
        internal static int IdleTimeoutMinutesForTest => IdleTimeoutMinutes;
        internal static int FinWait2TimeoutSecondsForTest => FinWait2TimeoutSeconds;
        internal static int CloseWaitTimeoutSecondsForTest => CloseWaitTimeoutSeconds;
        public const int MaxConsecutiveUnansweredZeroWndProbes = 15;  // Hard upper bound on unanswered persist probes
        public const int ZeroWindowProbeInitialIntervalMs = 200;      // Exponential persist backoff: 200ms -> 400 -> 800 -> 1.6s -> 3.2s -> 6.4s -> 12.8s -> 25.6s -> 30s
        public const int ZeroWindowProbeMaxIntervalMs = 30000;        // 30s capped zero-window persist probe interval
        public const int ZeroWindowUnresponsiveTimeoutSeconds = 120;  // Only abort silent zero-window peer after >= 120s with zero ACK response
        internal const int MinUnansweredZeroWndProbesForTimeout = 3;  // Require >= 3 unanswered probes before elapsed timeout aborts (sleep/clock-jump safe)
        public const int ZeroWindowZombieCapSeconds = 600;            // 10 min hard cap on continuous Win=0 without ACK advance
        public const int ZeroWindowZombieTimeoutSeconds = ZeroWindowZombieCapSeconds;
        private const int SegmentSlabSize = 1500;
        private const int MaxPooledSegmentSlabs = 6144;               // Holds full 8 MB in-flight burst (~8.7 MB) with zero GC churn

        internal sealed class UnackedSegment
        {
            public uint Seq;
            public byte[] Payload; // null/empty if pure FIN
            public int PayloadOffset;
            public int PayloadLength;
            public bool PayloadPooled;
            public bool IsFin;
            public bool WasRetransmitted;
            public bool Sacked;
            public bool NeedsFastResend;
            public int RingDropRetries;
            public long SentTicks;
            public int RetransmitCount;
        }

        private struct SackBlock
        {
            public uint Left;
            public uint Right;
        }

        private struct SackSpan
        {
            public int Left;
            public int Right;
        }

        private struct SackBlocks4
        {
            public int Count;
            public uint L0, R0, L1, R1, L2, R2, L3, R3;
        }

        internal sealed class OutOfOrderSegment
        {
            public uint Seq;
            public byte[] Data;
            public int Length;
            public bool DataPooled;
        }

        private struct PooledPacket
        {
            public byte[] Buffer;
            public int Length;
            public bool Pooled;
        }

        internal const int MaxPooledRxRings = 2;          // Max 2 * 64 KB = 128 KB zero-LOH idle pool cap
        private const int MaxPooledMediumRxRings = 1;     // Max 1 * 192 KB while bulk active (trimmed to 0 when no bulk RX)
        private const int MaxPooledLargeRxRings = 1;      // Max 1 * 512 KB while bulk active (trimmed to 0 when no bulk RX)
        private const int MaxPooledXLargeRxRings = 1;     // Max 1 * 1 MB while bulk active (trimmed to 0 when no bulk RX)
        private const int MaxPooledXXLargeRxRings = 1;    // Max 1 * 2 MB while bulk active (trimmed to 0 when no bulk RX)
        private const int MaxPooledMaxRxRings = 1;        // Max 1 * 4 MB while bulk active (trimmed to 0 when no bulk RX)
        private static readonly ConcurrentStack<byte[]> _rxRingPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> _mediumRxRingPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> _largeRxRingPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> _xlargeRxRingPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> _xxlargeRxRingPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> _maxRxRingPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> _segmentSlabPool = new ConcurrentStack<byte[]>();
        private static long _leasedRxRings;
        private static long _lastSmallRingReturnUtcTicks;
        private static long _lastMediumRingReturnUtcTicks;
        private static long _lastLargeRingReturnUtcTicks;
        private static long _lastXLargeRingReturnUtcTicks;
        private static long _lastXXLargeRingReturnUtcTicks;
        private static long _lastMaxRingReturnUtcTicks;
        private static long _lastSlabActivityUtcTicks;
        [ThreadStatic]
        private static int _tlsSweepAntiThrottleEpochPlusOne;
        [ThreadStatic]
        private static SackBlock[] _tlsSackInBuf;
        [ThreadStatic]
        private static SackSpan[] _tlsSackSortBuf;

        public static long LeasedRxRingCount => Math.Max(0, Interlocked.Read(ref _leasedRxRings));
        internal static int PooledSmallRxRingCountForTest => _rxRingPool.Count;
        internal static int PooledMediumRxRingCountForTest => _mediumRxRingPool.Count;
        internal static int PooledLargeRxRingCountForTest => _largeRxRingPool.Count;
        internal static int PooledMaxRxRingCountForTest => _maxRxRingPool.Count;

        private static byte[] RentRxRing()
        {
            byte[] ring;
            return _rxRingPool.TryPop(out ring) ? ring : new byte[InitialRxRingCapacity];
        }

        private static byte[] TryPopRxRingFromPool(int targetCap)
        {
            byte[] ring;
            if (targetCap >= MaxRxRingCapacity) return _maxRxRingPool.TryPop(out ring) ? ring : null;
            if (targetCap >= XXLargeRxRingCapacity) return _xxlargeRxRingPool.TryPop(out ring) ? ring : null;
            if (targetCap >= XLargeRxRingCapacity) return _xlargeRxRingPool.TryPop(out ring) ? ring : null;
            if (targetCap >= LargeRxRingCapacity) return _largeRxRingPool.TryPop(out ring) ? ring : null;
            if (targetCap >= MediumRxRingCapacity) return _mediumRxRingPool.TryPop(out ring) ? ring : null;
            return _rxRingPool.TryPop(out ring) ? ring : null;
        }

        private static void ReturnRxRing(byte[] ring)
        {
            if (ring == null) return;
            long now = DateTime.UtcNow.Ticks;
            if (ring.Length == InitialRxRingCapacity)
            {
                if (_rxRingPool.Count < MaxPooledRxRings)
                {
                    _rxRingPool.Push(ring);
                    Interlocked.Exchange(ref _lastSmallRingReturnUtcTicks, now);
                }
            }
            else if (ring.Length == MediumRxRingCapacity)
            {
                if (_mediumRxRingPool.Count < MaxPooledMediumRxRings)
                {
                    _mediumRxRingPool.Push(ring);
                    Interlocked.Exchange(ref _lastMediumRingReturnUtcTicks, now);
                }
            }
            else if (ring.Length == LargeRxRingCapacity)
            {
                if (_largeRxRingPool.Count < MaxPooledLargeRxRings)
                {
                    _largeRxRingPool.Push(ring);
                    Interlocked.Exchange(ref _lastLargeRingReturnUtcTicks, now);
                }
            }
            else if (ring.Length == XLargeRxRingCapacity)
            {
                if (_xlargeRxRingPool.Count < MaxPooledXLargeRxRings)
                {
                    _xlargeRxRingPool.Push(ring);
                    Interlocked.Exchange(ref _lastXLargeRingReturnUtcTicks, now);
                }
            }
            else if (ring.Length == XXLargeRxRingCapacity)
            {
                if (_xxlargeRxRingPool.Count < MaxPooledXXLargeRxRings)
                {
                    _xxlargeRxRingPool.Push(ring);
                    Interlocked.Exchange(ref _lastXXLargeRingReturnUtcTicks, now);
                }
            }
            else if (ring.Length == MaxRxRingCapacity)
            {
                // Keep at most 1 max 4 MB ring briefly for back-to-back bulk handoffs; periodic sweep drops it immediately when no bulk RX remains
                if (_maxRxRingPool.Count < MaxPooledMaxRxRings)
                {
                    _maxRxRingPool.Push(ring);
                    Interlocked.Exchange(ref _lastMaxRingReturnUtcTicks, now);
                }
            }
        }

        private static byte[] RentSegmentSlab(int requiredSize)
        {
            if (requiredSize <= SegmentSlabSize)
            {
                Interlocked.Exchange(ref _lastSlabActivityUtcTicks, DateTime.UtcNow.Ticks);
                byte[] buf;
                if (_segmentSlabPool.TryPop(out buf)) return buf;
                return new byte[SegmentSlabSize];
            }
            return new byte[requiredSize];
        }

        private static void ReturnSegmentSlab(byte[] buf)
        {
            if (buf != null && buf.Length == SegmentSlabSize && _segmentSlabPool.Count < MaxPooledSegmentSlabs)
            {
                _segmentSlabPool.Push(buf);
            }
        }

        private static void TrimSegmentSlabPool(int maxRetain)
        {
            byte[] dropped;
            while (_segmentSlabPool.Count > maxRetain && _segmentSlabPool.TryPop(out dropped)) { }
        }

        internal static void TrimAllPoolsForTest()
        {
            TrimIdleRxRingPool(0);
            TrimSegmentSlabPool(0);
        }

        internal sealed class TcpTcb
        {
            public readonly TcpFlowKey Key;
            public readonly object Lock = new object();
            public readonly ManualResetEventSlim RxReady = new ManualResetEventSlim(false);
            public readonly ManualResetEventSlim TxReady = new ManualResetEventSlim(true);

            public TcpTcbState State = TcpTcbState.SynReceived;
            public TunTcpStream Stream;
            public bool AcceptedDispatched;

            public uint ClientIsn;
            public uint RcvNxt;
            public uint ServerIsn;
            public uint SndUna;
            public uint SndNxt;

            public int PeerMss = DefaultMss;
            public int ClientWsShift = -1; // -1 if client did not send Window Scale
            public int OurWsShift;
            public bool SackPermitted;
            public uint ClientWnd = 65535;
            public int DupAckCount;
            public bool InFastRecovery;
            public uint RecoverSeq;
            public bool HasRttSample;
            public double SrttMs;
            public double RttVarMs;
            public int RtoMs = InitialRtoMs;
            public long SynAckSentTicks;

            public byte[] RxRing;
            public int RxCapacity = InitialRxRingCapacity;
            public int RxHead;
            public int RxTail;
            public int RxCount;
            public long TotalRxBytes;
            public long RxBytesSinceShrink;
            public long RxRateWindowStartTicks;
            public long RxRateWindowBytes;
            public int LastAdvertisedFree = InitialRxRingCapacity;
            public int PendingAckSegments;
            public long FirstUnackedRxTicks;
            public bool RemoteFinQueued;
            public uint RemoteFinSeq;
            public bool RemoteFinProcessed;
            public bool Aborted;
            public bool PendingFin;
            public bool LocalFinSent;
            public bool EventsDisposed;
            public Action OnRxAvailable;
            public Action OnTxAvailable;

            public readonly List<OutOfOrderSegment> OooList = new List<OutOfOrderSegment>(8);
            public readonly LinkedList<UnackedSegment> UnackedTx = new LinkedList<UnackedSegment>();
            public int UnackedBytes;
            public bool HasRingDropFastResend;

            public long CreatedTicks;
            public long LastActivityTicks;
            public long LastRxTicks;
            public long StateTimestampTicks;
            public long ZeroWndSinceTicks;
            public long ZeroWindowStartTicks;
            public long ZeroWindowLastAckTicks;
            public long FirstZeroWndProbeSentTicks;
            public int ConsecutiveUnansweredZeroWndProbes;
            public int SynAckRetries;

            private int _resourceRefs = 1; // 1 = stack (_flows); AcquireStreamRef adds +1 for TunTcpStream
            private int _stackReleased;
            private int _streamReleased;
            public int ResourcesDisposed;

            public TcpTcb(TcpFlowKey key, long nowTicks)
            {
                Key = key;
                CreatedTicks = nowTicks;
                LastActivityTicks = nowTicks;
                LastRxTicks = nowTicks;
                StateTimestampTicks = nowTicks;
                RxRing = RentRxRing();
                RxCapacity = RxRing.Length;
                LastAdvertisedFree = RxCapacity;
                Interlocked.Increment(ref _leasedRxRings);
            }

            public byte[] DetachRxRingLocked()
            {
                byte[] ring = Interlocked.Exchange(ref RxRing, null);
                if (ring != null)
                {
                    RxCapacity = 0;
                    RxHead = 0;
                    RxTail = 0;
                    RxCount = 0;
                    LastAdvertisedFree = 0;
                    Interlocked.Decrement(ref _leasedRxRings);
                }
                return ring;
            }

            public void ClearOooLocked()
            {
                for (int i = 0; i < OooList.Count; i++)
                {
                    OutOfOrderSegment ooo = OooList[i];
                    if (ooo != null && ooo.DataPooled && ooo.Data != null)
                    {
                        ReturnSegmentSlab(ooo.Data);
                        ooo.Data = null;
                        ooo.DataPooled = false;
                    }
                }
                OooList.Clear();
            }

            public void ClearUnackedLocked()
            {
                foreach (UnackedSegment seg in UnackedTx)
                {
                    if (seg != null && seg.PayloadPooled && seg.Payload != null)
                    {
                        ReturnSegmentSlab(seg.Payload);
                        seg.Payload = null;
                        seg.PayloadPooled = false;
                    }
                }
                UnackedTx.Clear();
                UnackedBytes = 0;
            }

            public void AcquireStreamRef()
            {
                Interlocked.Increment(ref _resourceRefs);
            }

            public void ReleaseStackRef()
            {
                if (Interlocked.Exchange(ref _stackReleased, 1) == 0)
                {
                    ReleaseOneRef();
                }
            }

            public void ReleaseStreamRef()
            {
                if (Interlocked.Exchange(ref _streamReleased, 1) == 0)
                {
                    ReleaseOneRef();
                }
            }

            private void ReleaseOneRef()
            {
                if (Interlocked.Decrement(ref _resourceRefs) == 0)
                {
                    Action rxCb = null;
                    Action txCb = null;
                    byte[] ringToReturn = null;
                    lock (Lock)
                    {
                        EventsDisposed = true;
                        Interlocked.Exchange(ref ResourcesDisposed, 1);
                        rxCb = OnRxAvailable;
                        OnRxAvailable = null;
                        txCb = OnTxAvailable;
                        OnTxAvailable = null;

                        ClearUnackedLocked();
                        ClearOooLocked();
                        ringToReturn = DetachRxRingLocked();

                        try { RxReady.Set(); } catch { }
                        try { TxReady.Set(); } catch { }
                        try { RxReady.Dispose(); } catch { }
                        try { TxReady.Dispose(); } catch { }
                    }

                    if (ringToReturn != null)
                    {
                        ReturnRxRing(ringToReturn);
                    }

                    if (rxCb != null) ScheduleCallback(rxCb);
                    if (txCb != null) ScheduleCallback(txCb);
                }
            }
        }

        private readonly uint _tunIpHostOrder;
        private readonly Action<byte[], int> _writePacket;
        private readonly Action<byte[][], int[], int> _writePacketBatch;
        private readonly Action<TunTcpStream, uint, ushort> _onAccepted;
        private readonly Action<string> _log;
        private int _maxMtu = 1500;
        private readonly ConcurrentDictionary<TcpFlowKey, TcpTcb> _flows = new ConcurrentDictionary<TcpFlowKey, TcpTcb>();
        private readonly object _sweepTimerLock = new object();
        private readonly Timer _sweepTimer;
        private int _sweepTimerArmed;
        private int _sweepTimerPeriodMs = Timeout.Infinite;
        private long _sweepArmGen;
        private int _sweepInFlight;
        [ThreadStatic]
        private static byte[][] _tlsBatchBufs;
        [ThreadStatic]
        private static int[] _tlsBatchLens;
        [ThreadStatic]
        private static byte[] _tlsCtlScratch;
        private int _isnSeed = Environment.TickCount ^ 0x4E505431;
        private int _disposed;
        private long _zeroWindowPersistRetransmits;
        private long _fastRetransmits;
        private long _ringDropFastRetransmits;
        private long _halfClosedReapedCount;
        private long _deferredFinFlushes;
        private long _adaptiveRxRingUpsizes;
        private long _adaptiveRxRingShrinks;
        private long _batchedTxCalls;
        private long _capacityEvictedFlows;
        private long _lastPoolTrimSweepUtcTicks;

        public long ZeroWindowPersistRetransmits { get { return Interlocked.Read(ref _zeroWindowPersistRetransmits); } }
        public long FastRetransmits { get { return Interlocked.Read(ref _fastRetransmits); } }
        public long RingDropFastRetransmits { get { return Interlocked.Read(ref _ringDropFastRetransmits); } }
        public long HalfClosedReapedCount { get { return Interlocked.Read(ref _halfClosedReapedCount); } }
        public long DeferredFinFlushes { get { return Interlocked.Read(ref _deferredFinFlushes); } }
        public long AdaptiveRxRingUpsizes { get { return Interlocked.Read(ref _adaptiveRxRingUpsizes); } }
        public long AdaptiveRxRingShrinks { get { return Interlocked.Read(ref _adaptiveRxRingShrinks); } }
        public long BatchedTxCalls { get { return Interlocked.Read(ref _batchedTxCalls); } }
        public long CapacityEvictedFlows { get { return Interlocked.Read(ref _capacityEvictedFlows); } }
        internal int MaxFlowsOverrideForTest { get; set; }
        private int EffectiveMaxFlows => (MaxFlowsOverrideForTest > 0 && MaxFlowsOverrideForTest < MaxFlows) ? MaxFlowsOverrideForTest : MaxFlows;

        internal static int ComputeZeroWindowProbeIntervalMs(int consecutiveUnanswered)
        {
            int shift = Math.Max(0, Math.Min(8, consecutiveUnanswered));
            int ms = ZeroWindowProbeInitialIntervalMs << shift; // 200, 400, 800, 1600, 3200, 6400, 12800, 25600, 51200 -> capped at 30000
            return Math.Min(ZeroWindowProbeMaxIntervalMs, ms);
        }

        internal static int ComputeRtoMsForTest(int retransmitCount, bool isFin)
        {
            int maxShift = isFin ? FinRtoMaxShift : DataRtoMaxShift;
            int maxRto = isFin ? MaxFinRtoMs : MaxDataRtoMs;
            int shift = Math.Max(0, Math.Min(retransmitCount, maxShift));
            return Math.Min(maxRto, BaseRtoMs << shift);
        }

        internal int GetFlowRxRingCapacityForTest(ushort clientPort)
        {
            foreach (var kv in _flows)
            {
                if (kv.Key.ClientPort == clientPort && kv.Value != null)
                {
                    lock (kv.Value.Lock)
                    {
                        return kv.Value.RxCapacity;
                    }
                }
            }
            return -1;
        }

        private static void SafeSetEventLocked(TcpTcb tcb, ManualResetEventSlim evt)
        {
            if (tcb == null || evt == null || tcb.EventsDisposed || Volatile.Read(ref tcb.ResourcesDisposed) != 0)
                return;
            try { evt.Set(); } catch (ObjectDisposedException) { } catch { }
        }

        private static void SafeResetEventLocked(TcpTcb tcb, ManualResetEventSlim evt)
        {
            if (tcb == null || evt == null || tcb.EventsDisposed || Volatile.Read(ref tcb.ResourcesDisposed) != 0)
                return;
            try { evt.Reset(); } catch (ObjectDisposedException) { } catch { }
        }

        private static void SignalRxReadyLocked(TcpTcb tcb, ref Action rxCb)
        {
            SafeSetEventLocked(tcb, tcb.RxReady);
            if (tcb.OnRxAvailable != null)
            {
                rxCb = tcb.OnRxAvailable;
                tcb.OnRxAvailable = null;
            }
        }

        private static void SignalTxReadyLocked(TcpTcb tcb, ref Action txCb)
        {
            SafeSetEventLocked(tcb, tcb.TxReady);
            if (tcb.OnTxAvailable != null)
            {
                txCb = tcb.OnTxAvailable;
                tcb.OnTxAvailable = null;
            }
        }

        private static int ComputeTxBudgetLocked(TcpTcb tcb)
        {
            if (tcb == null || tcb.Aborted || tcb.LocalFinSent || tcb.PendingFin ||
                tcb.State == TcpTcbState.Closed || tcb.EventsDisposed)
                return 0;
            if (tcb.ClientWnd == 0)
                return 0;
            int seqInFlight = Math.Max(0, unchecked((int)(tcb.SndNxt - tcb.SndUna)));
            int inFlight = Math.Max(tcb.UnackedBytes, seqInFlight);
            long effectiveMaxInFlight = Math.Min((long)MaxUnackedBytes, (long)tcb.ClientWnd);
            long avail = effectiveMaxInFlight - inFlight;
            if (avail <= 0) return 0;
            return (avail > int.MaxValue) ? int.MaxValue : (int)avail;
        }

        private static bool CanAcceptTxLocked(TcpTcb tcb)
        {
            return ComputeTxBudgetLocked(tcb) > 0;
        }

        private static void SyncTxReadyLocked(TcpTcb tcb, ref Action txCb)
        {
            if (tcb == null || tcb.EventsDisposed) return;
            if (tcb.Aborted || tcb.LocalFinSent || tcb.PendingFin || tcb.State == TcpTcbState.Closed)
            {
                SignalTxReadyLocked(tcb, ref txCb);
                return;
            }
            if (CanAcceptTxLocked(tcb))
            {
                SignalTxReadyLocked(tcb, ref txCb);
            }
            else
            {
                SafeResetEventLocked(tcb, tcb.TxReady);
            }
        }

        private static void ScheduleCallback(Action cb)
        {
            if (cb == null) return;
            ThreadPool.UnsafeQueueUserWorkItem(state =>
            {
                try { ((Action)state)(); } catch { }
            }, cb);
        }

        private static void TrimIdleRxRingPool(int maxRetain)
        {
            int cap = Math.Max(0, Math.Min(maxRetain, MaxPooledRxRings));
            byte[] dropped;
            while (_rxRingPool.Count > cap && _rxRingPool.TryPop(out dropped)) { }
            while (_mediumRxRingPool.TryPop(out dropped)) { }
            while (_largeRxRingPool.TryPop(out dropped)) { }
            while (_xlargeRxRingPool.TryPop(out dropped)) { }
            while (_xxlargeRxRingPool.TryPop(out dropped)) { }
            while (_maxRxRingPool.TryPop(out dropped)) { }
        }

        private void TrimStaleIdlePoolsPeriodic(long nowTicks, bool hasActiveBulkRx)
        {
            long prevTrim = Interlocked.Read(ref _lastPoolTrimSweepUtcTicks);
            if (prevTrim != 0 && (nowTicks - prevTrim) < TimeSpan.FromSeconds(5).Ticks)
                return;
            if (Interlocked.CompareExchange(ref _lastPoolTrimSweepUtcTicks, nowTicks, prevTrim) != prevTrim)
                return;

            long wallNow = DateTime.UtcNow.Ticks;
            byte[] dropped;
            bool lowActivity = !hasActiveBulkRx && _flows.Count <= 2;
            if (_maxRxRingPool.Count > 0)
            {
                long lastMax = Interlocked.Read(ref _lastMaxRingReturnUtcTicks);
                if (!hasActiveBulkRx || (wallNow - lastMax) >= TimeSpan.FromSeconds(10).Ticks)
                {
                    while (_maxRxRingPool.TryPop(out dropped)) { }
                }
            }
            if (_xxlargeRxRingPool.Count > 0)
            {
                long lastXxl = Interlocked.Read(ref _lastXXLargeRingReturnUtcTicks);
                if (!hasActiveBulkRx || (wallNow - lastXxl) >= TimeSpan.FromSeconds(10).Ticks)
                {
                    while (_xxlargeRxRingPool.TryPop(out dropped)) { }
                }
            }
            if (_xlargeRxRingPool.Count > 0)
            {
                long lastXl = Interlocked.Read(ref _lastXLargeRingReturnUtcTicks);
                if (!hasActiveBulkRx || (wallNow - lastXl) >= TimeSpan.FromSeconds(10).Ticks)
                {
                    while (_xlargeRxRingPool.TryPop(out dropped)) { }
                }
            }
            if (_largeRxRingPool.Count > 0)
            {
                long lastLarge = Interlocked.Read(ref _lastLargeRingReturnUtcTicks);
                if (!hasActiveBulkRx || (wallNow - lastLarge) >= TimeSpan.FromSeconds(10).Ticks)
                {
                    while (_largeRxRingPool.TryPop(out dropped)) { }
                }
            }
            if (_mediumRxRingPool.Count > 0)
            {
                long lastMed = Interlocked.Read(ref _lastMediumRingReturnUtcTicks);
                if (!hasActiveBulkRx || (wallNow - lastMed) >= TimeSpan.FromSeconds(15).Ticks)
                {
                    while (_mediumRxRingPool.TryPop(out dropped)) { }
                }
            }
            if (lowActivity)
            {
                TrimIdleRxRingPool(MaxPooledRxRings);
                if (_segmentSlabPool.Count > 64)
                {
                    long lastSlab = Interlocked.Read(ref _lastSlabActivityUtcTicks);
                    if ((wallNow - lastSlab) >= TimeSpan.FromSeconds(10).Ticks)
                    {
                        TrimSegmentSlabPool(64);
                    }
                }
            }
            else if (_rxRingPool.Count > MaxPooledRxRings)
            {
                while (_rxRingPool.Count > MaxPooledRxRings && _rxRingPool.TryPop(out dropped)) { }
            }
            if (_segmentSlabPool.Count > 128)
            {
                long lastSlab = Interlocked.Read(ref _lastSlabActivityUtcTicks);
                if ((wallNow - lastSlab) >= TimeSpan.FromSeconds(15).Ticks)
                {
                    TrimSegmentSlabPool(128);
                }
            }
        }

        public int ActiveFlowCount => _flows.Count;

        internal HashSet<uint> SnapshotActiveServerIps()
        {
            var set = new HashSet<uint>();
            if (_flows.IsEmpty) return set;
            foreach (var kv in _flows)
            {
                TcpTcb tcb = kv.Value;
                if (tcb != null && !tcb.Aborted && tcb.State != TcpTcbState.Closed)
                {
                    set.Add(kv.Key.ServerIp);
                }
            }
            return set;
        }

        private bool TryRemoveFlowIfMatch(TcpFlowKey key, TcpTcb expectedTcb)
        {
            if (expectedTcb == null) return false;
            var coll = (ICollection<KeyValuePair<TcpFlowKey, TcpTcb>>)_flows;
            return coll.Remove(new KeyValuePair<TcpFlowKey, TcpTcb>(key, expectedTcb));
        }

        private void ReapExpiredAndTimeWaitFlowsForCapacity()
        {
            int maxFlows = EffectiveMaxFlows;
            SweepFlows();
            if (_flows.Count < maxFlows) return;
            foreach (var kv in _flows)
            {
                TcpTcb tcb = kv.Value;
                if (tcb == null) continue;
                bool reap = false;
                byte[] detachedRing = null;
                Action rxCb = null;
                Action txCb = null;
                lock (tcb.Lock)
                {
                    if (tcb.State == TcpTcbState.Closed || tcb.State == TcpTcbState.TimeWait)
                    {
                        tcb.State = TcpTcbState.Closed;
                        tcb.ClearUnackedLocked();
                        tcb.ClearOooLocked();
                        detachedRing = tcb.DetachRxRingLocked();
                        SignalRxReadyLocked(tcb, ref rxCb);
                        SignalTxReadyLocked(tcb, ref txCb);
                        reap = true;
                    }
                }
                if (detachedRing != null) ReturnRxRing(detachedRing);
                if (reap)
                {
                    bool removed = TryRemoveFlowIfMatch(kv.Key, tcb);
                    if (rxCb != null) ScheduleCallback(rxCb);
                    if (txCb != null) ScheduleCallback(txCb);
                    if (removed) tcb.ReleaseStackRef();
                }
            }
            if (_flows.Count < maxFlows) return;

            // Still at capacity after reaping Closed/TimeWait -> evict the oldest-idle flow (>= 60s idle)
            // so stale Established/CloseWait flows cannot permanently RST every new SYN.
            TryEvictOldestIdleFlowForCapacity(NowUtcTicks());
        }

        private void TryEvictOldestIdleFlowForCapacity(long nowTicks)
        {
            long minIdleTicks = TimeSpan.FromSeconds(CapacityEvictMinIdleSeconds).Ticks;
            TcpFlowKey cleanVictimKey = default(TcpFlowKey);
            TcpTcb cleanVictimTcb = null;
            long cleanOldestTicks = long.MaxValue;
            TcpFlowKey fallbackVictimKey = default(TcpFlowKey);
            TcpTcb fallbackVictimTcb = null;
            long fallbackOldestTicks = long.MaxValue;

            foreach (var kv in _flows)
            {
                TcpTcb tcb = kv.Value;
                if (tcb == null) continue;
                long lastAct;
                bool isIdleCandidate;
                bool isCleanIdle;
                lock (tcb.Lock)
                {
                    lastAct = tcb.LastActivityTicks;
                    isIdleCandidate = !tcb.Aborted &&
                                      tcb.State != TcpTcbState.Closed &&
                                      tcb.State != TcpTcbState.SynReceived &&
                                      (nowTicks - lastAct) >= minIdleTicks;
                    isCleanIdle = isIdleCandidate && tcb.RxCount == 0 && tcb.UnackedTx.Count == 0;
                }
                if (isCleanIdle && lastAct < cleanOldestTicks)
                {
                    cleanOldestTicks = lastAct;
                    cleanVictimKey = kv.Key;
                    cleanVictimTcb = tcb;
                }
                else if (isIdleCandidate && lastAct < fallbackOldestTicks)
                {
                    fallbackOldestTicks = lastAct;
                    fallbackVictimKey = kv.Key;
                    fallbackVictimTcb = tcb;
                }
            }

            TcpFlowKey victimKey = cleanVictimTcb != null ? cleanVictimKey : fallbackVictimKey;
            TcpTcb victimTcb = cleanVictimTcb ?? fallbackVictimTcb;
            if (victimTcb == null) return;

            uint seq = 0, unaSeq = 0, ack = 0;
            bool evicted = false;
            bool sendDualRst = false;
            byte[] detachedRing = null;
            Action rxCb = null;
            Action txCb = null;
            long verifyNowTicks = NowUtcTicks();
            lock (victimTcb.Lock)
            {
                if (!victimTcb.Aborted &&
                    victimTcb.State != TcpTcbState.Closed &&
                    victimTcb.State != TcpTcbState.SynReceived &&
                    (verifyNowTicks - victimTcb.LastActivityTicks) >= minIdleTicks)
                {
                    victimTcb.Aborted = true;
                    victimTcb.PendingFin = false;
                    victimTcb.State = TcpTcbState.Closed;
                    seq = victimTcb.SndNxt;
                    unaSeq = victimTcb.SndUna;
                    ack = victimTcb.RcvNxt;
                    sendDualRst = (victimTcb.SndUna != victimTcb.SndNxt);
                    victimTcb.ClearUnackedLocked();
                    victimTcb.ClearOooLocked();
                    detachedRing = victimTcb.DetachRxRingLocked();
                    SignalRxReadyLocked(victimTcb, ref rxCb);
                    SignalTxReadyLocked(victimTcb, ref txCb);
                    evicted = true;
                }
            }
            if (!evicted) return;

            bool removed = TryRemoveFlowIfMatch(victimKey, victimTcb);
            if (detachedRing != null) ReturnRxRing(detachedRing);
            if (sendDualRst)
            {
                SendControlPacket(victimKey.ServerIp, victimKey.ServerPort, victimKey.ClientIp, victimKey.ClientPort,
                    unaSeq, ack, (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
            }
            SendControlPacket(victimKey.ServerIp, victimKey.ServerPort, victimKey.ClientIp, victimKey.ClientPort,
                seq, ack, (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
            if (rxCb != null) ScheduleCallback(rxCb);
            if (txCb != null) ScheduleCallback(txCb);
            if (removed) victimTcb.ReleaseStackRef();
            Interlocked.Increment(ref _capacityEvictedFlows);
        }
        internal bool IsSweepTimerArmedForTest => Volatile.Read(ref _sweepTimerArmed) != 0;
        internal int SweepTimerPeriodMsForTest => Volatile.Read(ref _sweepTimerPeriodMs);
        internal long SweepArmGenForTest => Volatile.Read(ref _sweepArmGen);
        internal Func<long> UtcNowTicksOverrideForTest { get; set; }

        private long NowUtcTicks()
        {
            var ov = UtcNowTicksOverrideForTest;
            return ov != null ? ov() : DateTime.UtcNow.Ticks;
        }
        internal int EffectiveMss => Math.Max(536, Math.Min(DefaultMss, Volatile.Read(ref _maxMtu) - 40));

        public void SetInterfaceMtu(int mtu)
        {
            int clamped = (mtu >= 576 && mtu <= 9000) ? mtu : 1400;
            Volatile.Write(ref _maxMtu, clamped);
        }

        internal UserspaceTcpStack(
            uint tunIpHostOrder,
            Action<byte[], int> writePacketToTun,
            Action<TunTcpStream, uint, ushort> onConnectionAccepted,
            Action<string> logger = null,
            int interfaceMtu = 1500,
            Action<byte[][], int[], int> writePacketsBatchToTun = null)
        {
            _tunIpHostOrder = tunIpHostOrder;
            if (writePacketToTun == null) throw new ArgumentNullException("writePacketToTun");
            if (onConnectionAccepted == null) throw new ArgumentNullException("onConnectionAccepted");
            _writePacket = writePacketToTun;
            _writePacketBatch = writePacketsBatchToTun;
            _onAccepted = onConnectionAccepted;
            _log = logger;
            SetInterfaceMtu(interfaceMtu);
            EnsureThreadPoolHeadroom();
            // v6.4 idle-zero: stay parked (Timeout.Infinite) until the first active flow arrives!
            _sweepTimer = new Timer(delegate(object state) { try { SweepFlows(); } catch { } }, null, Timeout.Infinite, Timeout.Infinite);
        }

        private void EnsureSweepTimerArmed(bool fastRto = false, bool delayedAck = false)
        {
            int desiredPeriod = delayedAck
                ? SweepDelayedAckIntervalMs
                : (fastRto ? SweepFastIntervalMs : SweepIdleFlowIntervalMs);

            // Always serialize under _sweepTimerLock and bump _sweepArmGen so SweepFlows can NEVER
            // race an empty->non-empty insert into Timeout.Infinite or downgrade an active 20ms/50ms arm!
            lock (_sweepTimerLock)
            {
                if (Volatile.Read(ref _disposed) != 0) return;
                Interlocked.Increment(ref _sweepArmGen);
                if (_sweepTimerArmed != 0 && _sweepTimerPeriodMs != Timeout.Infinite && _sweepTimerPeriodMs <= desiredPeriod)
                    return;
                Timer t = _sweepTimer;
                if (t == null) return;
                try
                {
                    t.Change(desiredPeriod, desiredPeriod);
                    Volatile.Write(ref _sweepTimerPeriodMs, desiredPeriod);
                    Volatile.Write(ref _sweepTimerArmed, 1);
                }
                catch
                {
                    Volatile.Write(ref _sweepTimerPeriodMs, Timeout.Infinite);
                    Volatile.Write(ref _sweepTimerArmed, 0);
                }
            }
        }

        internal static int ComputeTargetMinThreads(int processorCount)
        {
            int cores = processorCount > 0 ? processorCount : 4;
            return Math.Max(16, Math.Min(24, cores * 2));
        }

        public static int TargetMinThreads
        {
            get { return ComputeTargetMinThreads(Environment.ProcessorCount); }
        }

        private static void EnsureThreadPoolHeadroom()
        {
            try
            {
                int targetMin = TargetMinThreads;
                int curW, curIo;
                ThreadPool.GetMinThreads(out curW, out curIo);
                if (curW < targetMin || curIo < targetMin)
                {
                    ThreadPool.SetMinThreads(Math.Max(curW, targetMin), Math.Max(curIo, targetMin));
                }
            }
            catch { }
        }

        public void ProcessOutboundPacket(byte[] buf, int len, in ParsedPacket pkt)
        {
            if (Volatile.Read(ref _disposed) != 0 || pkt.IsIPv6 || pkt.Protocol != 6)
                return;

            // Pre-launch stale socket bound to physical NIC IP -> instant RST+ACK
            if (pkt.IPv4SrcAddr != _tunIpHostOrder)
            {
                if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagRst) == 0)
                {
                    bool synOnly = (pkt.TcpFlags & (PacketDesyncCodec.TcpFlagSyn | PacketDesyncCodec.TcpFlagAck)) == PacketDesyncCodec.TcpFlagSyn;
                    uint seq = synOnly ? 0u : pkt.TcpAck;
                    uint ack = unchecked(pkt.TcpSeq + (uint)(pkt.PayloadLength +
                        (((pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 ? 1 : 0) +
                         ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0 ? 1 : 0))));
                    SendControlPacket(pkt.IPv4DstAddr, pkt.DstPort, pkt.IPv4SrcAddr, pkt.SrcPort,
                        seq, ack, (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
                }
                return;
            }

            var key = new TcpFlowKey(pkt.IPv4SrcAddr, pkt.SrcPort, pkt.IPv4DstAddr, pkt.DstPort);
            bool isSyn = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 && (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0;
            bool isRst = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0;
            bool isAck = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) != 0;
            bool isFin = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0;
            long nowTicks = NowUtcTicks();

            if (isSyn)
            {
                TcpTcb oldTcb;
                if (_flows.TryGetValue(key, out oldTcb))
                {
                    bool sameIsn = false;
                    lock (oldTcb.Lock)
                    {
                        if (oldTcb.State == TcpTcbState.SynReceived && oldTcb.ClientIsn == pkt.TcpSeq)
                        {
                            sameIsn = true;
                        }
                    }
                    if (sameIsn)
                    {
                        lock (oldTcb.Lock)
                        {
                            oldTcb.SynAckSentTicks = 0; // Karn's rule: do not sample RTT across retried SYN-ACK
                        }
                        SendSynAck(oldTcb);
                        return;
                    }
                    RemoveAndAbortFlow(key, oldTcb, false);
                }

                int maxFlows = EffectiveMaxFlows;
                if (_flows.Count >= maxFlows)
                {
                    ReapExpiredAndTimeWaitFlowsForCapacity();
                }
                if (_flows.Count >= maxFlows)
                {
                    SendControlPacket(pkt.IPv4DstAddr, pkt.DstPort, pkt.IPv4SrcAddr, pkt.SrcPort,
                        0u, unchecked(pkt.TcpSeq + 1u),
                        (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
                    return;
                }

                int peerMss, clientWsShift;
                bool sackPermitted;
                ParseSynOptions(buf, pkt.L4Offset, pkt.L4HeaderLength, out peerMss, out clientWsShift, out sackPermitted);
                ushort rawWnd = ParsedPacket.ReadUInt16Be(buf, pkt.L4Offset + 14);

                var tcb = new TcpTcb(key, nowTicks);
                tcb.ClientIsn = pkt.TcpSeq;
                tcb.RcvNxt = unchecked(pkt.TcpSeq + 1u);
                tcb.ServerIsn = NextIsn(pkt.SrcPort);
                tcb.SndUna = tcb.ServerIsn;
                tcb.SndNxt = unchecked(tcb.ServerIsn + 1u);
                tcb.PeerMss = Math.Min(peerMss, EffectiveMss);
                tcb.ClientWsShift = clientWsShift;
                tcb.OurWsShift = (clientWsShift >= 0) ? ServerWindowShift : 0;
                tcb.SackPermitted = sackPermitted;
                // RFC 7323 §2.2: SYN window field itself is NEVER scaled (scaling starts on post-SYN ACK segments)
                tcb.ClientWnd = rawWnd;
                if (tcb.ClientWnd == 0)
                {
                    SafeResetEventLocked(tcb, tcb.TxReady);
                }
                // Defer TunTcpStream allocation + AcquireStreamRef until handshake ACK transitions to Established!
                _flows[key] = tcb;
                EnsureSweepTimerArmed();
                SendSynAck(tcb);
                return;
            }

            TcpTcb existing;
            if (!_flows.TryGetValue(key, out existing))
            {
                if (!isRst)
                {
                    uint rstSeq = isAck ? pkt.TcpAck : 0u;
                    byte rstFlags = isAck ? PacketDesyncCodec.TcpFlagRst : (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck);
                    uint rstAck = isAck ? 0u : unchecked(pkt.TcpSeq + (uint)(pkt.PayloadLength + (isFin ? 1 : 0)));
                    SendControlPacket(pkt.IPv4DstAddr, pkt.DstPort, pkt.IPv4SrcAddr, pkt.SrcPort,
                        rstSeq, rstAck, rstFlags, 0);
                }
                return;
            }

            bool dispatchAccepted = false;
            PooledPacket fastRetransmitPkt = default(PooledPacket);
            List<PooledPacket> extraSackRetransmits = null;
            PooledPacket deferredFinPkt = default(PooledPacket);
            bool sendAckNow = false;
            uint ackSeqToSend = 0, ackAckToSend = 0;
            ushort ackWndToSend = 0;
            SackBlocks4 sackOutToSend = default(SackBlocks4);
            bool removeFlowNow = false;
            byte[] earlyDetachedRing = null;
            Action rxCb = null;
            Action txCb = null;

            bool armFastSweep = false;
            bool armDelayedAckSweep = false;
            bool ackProcessed = false;
            byte[] candidateRing = null;
            byte[] returnedRing0 = null;
            List<byte[]> returnedRingsExtra = null;
            int deferredUpsizeCap = 0;
            for (int rxAttempt = 0; rxAttempt < 6; rxAttempt++)
            {
                int retryAllocCap = 0;
                byte[] swappedOldRing = null;
                lock (existing.Lock)
                {
                    if (!ackProcessed)
                    {
                        existing.LastActivityTicks = nowTicks;
                    }

                    if (candidateRing != null)
                    {
                        if (!existing.Aborted && !existing.EventsDisposed && !existing.RemoteFinProcessed &&
                            existing.State != TcpTcbState.Closed && existing.RxRing != null &&
                            existing.RxRing.Length < candidateRing.Length)
                        {
                            SwapRxRingLocked(existing, candidateRing, out swappedOldRing);
                        }
                        candidateRing = null; // drop candidate if another thread already grew or disposed
                    }

                    if (isRst && !ackProcessed)
                    {
                        ackProcessed = true;
                        existing.Aborted = true;
                        existing.PendingFin = false;
                        existing.State = TcpTcbState.Closed;
                        existing.ClearUnackedLocked();
                        existing.ClearOooLocked();
                        earlyDetachedRing = existing.DetachRxRingLocked();
                        SignalRxReadyLocked(existing, ref rxCb);
                        SignalTxReadyLocked(existing, ref txCb);
                        removeFlowNow = true;
                    }
                    else
                    {
                        if (isAck && !ackProcessed)
                        {
                            ackProcessed = true;
                            ushort rawWnd = ParsedPacket.ReadUInt16Be(buf, pkt.L4Offset + 14);
                            uint prevClientWnd = existing.ClientWnd;
                            uint newClientWnd = prevClientWnd;

                            bool validAck = (existing.State == TcpTcbState.SynReceived && pkt.TcpAck == existing.SndNxt) ||
                                            (SeqLessOrEqual(existing.SndUna, pkt.TcpAck) && SeqLessOrEqual(pkt.TcpAck, existing.SndNxt));
                            if (validAck)
                            {
                                newClientWnd = existing.ClientWsShift >= 0 ? ((uint)rawWnd << existing.ClientWsShift) : rawWnd;
                                existing.ClientWnd = newClientWnd;
                                existing.ConsecutiveUnansweredZeroWndProbes = 0;
                                existing.FirstZeroWndProbeSentTicks = 0;
                                if (newClientWnd > 0)
                                {
                                    if (prevClientWnd == 0 && existing.UnackedTx.Count > 0)
                                    {
                                        UnackedSegment headUnacked = existing.UnackedTx.First.Value;
                                        if (!headUnacked.IsFin)
                                        {
                                            // Refresh SentTicks on zero-window reopen so an old unpaused MSE stream does not fire a spurious RTO
                                            headUnacked.SentTicks = nowTicks;
                                        }
                                        else
                                        {
                                            // Window reopened while only FIN remained unacked -> re-emit FIN immediately
                                            headUnacked.SentTicks = nowTicks;
                                            deferredFinPkt = BuildDataPacket(existing, headUnacked, false);
                                        }
                                    }
                                    existing.ZeroWndSinceTicks = 0;
                                    existing.ZeroWindowStartTicks = 0;
                                    existing.ZeroWindowLastAckTicks = 0;
                                }
                                else
                                {
                                    existing.ZeroWindowLastAckTicks = nowTicks;
                                    existing.ZeroWndSinceTicks = nowTicks;
                                    if (existing.ZeroWindowStartTicks == 0)
                                        existing.ZeroWindowStartTicks = nowTicks;
                                }
                            }

                            if (existing.State == TcpTcbState.SynReceived)
                            {
                                if (pkt.TcpAck == existing.SndNxt)
                                {
                                    if (existing.SynAckRetries == 0 && existing.SynAckSentTicks > 0)
                                    {
                                        UpdateRttLocked(existing, existing.SynAckSentTicks, nowTicks);
                                        existing.SynAckSentTicks = 0;
                                    }
                                    existing.SndUna = existing.SndNxt;
                                    existing.State = TcpTcbState.Established;
                                    existing.StateTimestampTicks = nowTicks;
                                    if (!existing.AcceptedDispatched)
                                    {
                                        existing.AcceptedDispatched = true;
                                        if (existing.Stream == null)
                                        {
                                            existing.Stream = new TunTcpStream(this, existing);
                                        }
                                        dispatchAccepted = true;
                                    }
                                }
                            }
                            else if (SeqInAckRange(existing.SndUna, pkt.TcpAck, existing.SndNxt))
                            {
                                existing.SndUna = pkt.TcpAck;
                                existing.DupAckCount = 0;
                                existing.ConsecutiveUnansweredZeroWndProbes = 0;
                                existing.FirstZeroWndProbeSentTicks = 0;
                                PruneAckedSegmentsLocked(existing, pkt.TcpAck, nowTicks);
                                existing.ZeroWindowStartTicks = (existing.ClientWnd == 0) ? nowTicks : 0;
                                existing.ZeroWindowLastAckTicks = (existing.ClientWnd == 0) ? nowTicks : 0;

                                uint maxSackRight = 0;
                                bool hasSacked = existing.SackPermitted && pkt.L4HeaderLength > 20 && existing.UnackedTx.Count > 0 &&
                                    ParseAndApplySackBlocksLocked(existing, buf, pkt.L4Offset, pkt.L4HeaderLength, out maxSackRight);

                                if (existing.InFastRecovery)
                                {
                                    if (SeqLessThan(pkt.TcpAck, existing.RecoverSeq) && existing.UnackedTx.Count > 0)
                                    {
                                        // RFC 6582 NewReno Partial ACK (+ SACK hole fill): retransmit next unsacked hole immediately!
                                        UnackedSegment nextLost = existing.UnackedTx.First.Value;
                                        nextLost.SentTicks = nowTicks;
                                        nextLost.WasRetransmitted = true;
                                        bool setPsh = !nextLost.IsFin && existing.UnackedTx.Count == 1;
                                        fastRetransmitPkt = BuildDataPacket(existing, nextLost, setPsh);
                                        Interlocked.Increment(ref _fastRetransmits);
                                        if (hasSacked)
                                        {
                                            extraSackRetransmits = BuildExtraSackHoleRetransmitsLocked(existing, nextLost, maxSackRight, nowTicks, 2);
                                        }
                                    }
                                    else
                                    {
                                        existing.InFastRecovery = false;
                                    }
                                }

                                if (existing.State == TcpTcbState.FinWait1 && existing.LocalFinSent && existing.SndUna == existing.SndNxt)
                                {
                                    existing.State = TcpTcbState.FinWait2;
                                    existing.StateTimestampTicks = nowTicks;
                                }
                                else if (existing.State == TcpTcbState.LastAck && existing.LocalFinSent && existing.SndUna == existing.SndNxt)
                                {
                                    existing.State = TcpTcbState.Closed;
                                    existing.ClearOooLocked();
                                    if (existing.RxCount == 0)
                                    {
                                        earlyDetachedRing = existing.DetachRxRingLocked();
                                    }
                                    removeFlowNow = true;
                                }
                            }
                            else if (pkt.TcpAck == existing.SndUna && !isFin && existing.UnackedTx.Count > 0)
                            {
                                uint maxSackRight = 0;
                                bool addedNewSack = false;
                                bool hasSacked = existing.SackPermitted && pkt.L4HeaderLength > 20 &&
                                    ParseAndApplySackBlocksLocked(existing, buf, pkt.L4Offset, pkt.L4HeaderLength, out maxSackRight, out addedNewSack);

                                // RFC 5681 §2: Pure Window-Update ACKs (newClientWnd != prevClientWnd) and Zero-Window persist ACKs
                                // (newClientWnd == 0) are NEVER duplicate ACKs that trigger full-MSS FastRetransmit.
                                // RFC 6675: Piggybacked ACKs (PayloadLength > 0) carrying NEW SACK blocks during active H2 uploads
                                // DO count as duplicate ACKs and drive Fast Recovery / SACK hole retransmission.
                                bool isPureDupAck = pkt.PayloadLength == 0 && newClientWnd == prevClientWnd && newClientWnd > 0;
                                bool isPiggybackedSackDupAck = pkt.PayloadLength > 0 && addedNewSack && newClientWnd > 0;
                                if (isPureDupAck || isPiggybackedSackDupAck)
                                {
                                    existing.DupAckCount++;
                                    if (existing.DupAckCount >= 3 && (existing.DupAckCount % 3 == 0))
                                    {
                                        UnackedSegment headSeg = existing.UnackedTx.First.Value;
                                        // Never increment RTO RetransmitCount on FastRetransmit (peer is alive and ACKing!);
                                        // 100ms pacing avoids flooding the same segment during a high-BDP OOO dup-ACK train.
                                        if (existing.DupAckCount == 3 ||
                                            (headSeg.SentTicks > 0 && (nowTicks - headSeg.SentTicks) >= TimeSpan.FromMilliseconds(100).Ticks))
                                        {
                                            if (!existing.InFastRecovery)
                                            {
                                                existing.InFastRecovery = true;
                                                existing.RecoverSeq = existing.SndNxt;
                                            }
                                            headSeg.SentTicks = nowTicks;
                                            headSeg.WasRetransmitted = true;
                                            bool setPsh = !headSeg.IsFin && existing.UnackedTx.Count == 1;
                                            fastRetransmitPkt = BuildDataPacket(existing, headSeg, setPsh);
                                            Interlocked.Increment(ref _fastRetransmits);
                                            if (hasSacked)
                                            {
                                                extraSackRetransmits = BuildExtraSackHoleRetransmitsLocked(existing, headSeg, maxSackRight, nowTicks, 3);
                                            }
                                        }
                                    }
                                }
                                else if (pkt.PayloadLength == 0)
                                {
                                    existing.DupAckCount = 0;
                                }
                            }

                            // Lock-latched TxReady synchronization based on exact CanAcceptTxLocked(tcb)
                            SyncTxReadyLocked(existing, ref txCb);
                        }
                        ackProcessed = true;

                        if (pkt.PayloadLength > 0 && existing.State != TcpTcbState.Closed && !existing.Aborted)
                        {
                            // Pre-check RxRing upsize before mutating payload state so LOH allocation always runs outside tcb.Lock!
                            if (!existing.RemoteFinProcessed && existing.RxRing != null)
                            {
                                int preDiff = unchecked((int)(pkt.TcpSeq - existing.RcvNxt));
                                int preIncoming = 0;
                                int preExtra = 0;
                                bool shouldCheck = false;
                                if (preDiff == 0)
                                {
                                    preIncoming = pkt.PayloadLength;
                                    preExtra = pkt.PayloadLength;
                                    shouldCheck = true;
                                }
                                else if (preDiff < 0)
                                {
                                    int overlap = preDiff + pkt.PayloadLength;
                                    if (overlap > 0)
                                    {
                                        preIncoming = overlap;
                                        preExtra = overlap;
                                        shouldCheck = true;
                                    }
                                }
                                else if (preDiff < MaxRxRingCapacity && existing.OooList.Count < MaxOooSegments)
                                {
                                    long requiredEnd = (long)preDiff + pkt.PayloadLength;
                                    preIncoming = requiredEnd <= MaxRxRingCapacity ? (int)requiredEnd : MaxRxRingCapacity;
                                    shouldCheck = true;
                                }
                                if (shouldCheck && rxAttempt < 5)
                                {
                                    TryUpsizeRxRingFromPoolLocked(existing, preIncoming, preExtra, nowTicks, out retryAllocCap, ref returnedRing0, ref returnedRingsExtra);
                                }
                            }

                            if (retryAllocCap == 0)
                            {
                                bool isPsh = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagPsh) != 0;
                                bool isExactNext = (pkt.TcpSeq == existing.RcvNxt);
                                int accepted = IngestInboundDataLocked(existing, buf, pkt.PayloadOffset, pkt.PayloadLength, pkt.TcpSeq, nowTicks, ref deferredUpsizeCap, ref returnedRing0, ref returnedRingsExtra);
                                if (accepted > 0)
                                {
                                    existing.LastRxTicks = nowTicks;
                                    SignalRxReadyLocked(existing, ref rxCb);
                                }
                                int segMss = Math.Max(536, Math.Min(existing.PeerMss, EffectiveMss));
                                bool isFullMssInOrder = isExactNext && accepted == pkt.PayloadLength && pkt.PayloadLength >= segMss && existing.OooList.Count == 0;
                                bool isInteractiveFirstBytes = existing.TotalRxBytes <= 16384;
                                if (!isFullMssInOrder || isInteractiveFirstBytes || isPsh || ShouldSendWindowUpdateLocked(existing))
                                {
                                    existing.PendingAckSegments = 0;
                                    existing.FirstUnackedRxTicks = 0;
                                    sendAckNow = true;
                                }
                                else
                                {
                                    existing.PendingAckSegments++;
                                    if (existing.PendingAckSegments >= 2)
                                    {
                                        existing.PendingAckSegments = 0;
                                        existing.FirstUnackedRxTicks = 0;
                                        sendAckNow = true;
                                    }
                                    else
                                    {
                                        if (existing.FirstUnackedRxTicks == 0)
                                            existing.FirstUnackedRxTicks = nowTicks;
                                        armFastSweep = true;
                                        armDelayedAckSweep = true;
                                    }
                                }
                            }
                        }

                        if (retryAllocCap == 0)
                        {
                            if (isFin && existing.State != TcpTcbState.Closed && !existing.Aborted)
                            {
                                uint finSeq = unchecked(pkt.TcpSeq + (uint)pkt.PayloadLength);
                                if (!existing.RemoteFinQueued)
                                {
                                    existing.RemoteFinQueued = true;
                                    existing.RemoteFinSeq = finSeq;
                                }
                                existing.PendingAckSegments = 0;
                                existing.FirstUnackedRxTicks = 0;
                                sendAckNow = true;
                            }

                            if (existing.RemoteFinQueued && !existing.RemoteFinProcessed && existing.RcvNxt == existing.RemoteFinSeq)
                            {
                                existing.RemoteFinProcessed = true;
                                existing.RcvNxt = unchecked(existing.RcvNxt + 1u);
                                existing.ClearOooLocked();
                                SignalRxReadyLocked(existing, ref rxCb);
                                existing.PendingAckSegments = 0;
                                existing.FirstUnackedRxTicks = 0;
                                sendAckNow = true;
                                if (existing.State == TcpTcbState.Established)
                                {
                                    existing.State = TcpTcbState.CloseWait;
                                    existing.StateTimestampTicks = nowTicks;
                                }
                                else if (existing.State == TcpTcbState.FinWait1)
                                {
                                    // Only enter TimeWait if our FIN was already sent & ACKed; if tail data or FIN is still
                                    // pending/unacked, stay in LastAck so deferred FIN & final ACK complete cleanly!
                                    existing.State = (existing.LocalFinSent && existing.SndUna == existing.SndNxt)
                                        ? TcpTcbState.TimeWait
                                        : TcpTcbState.LastAck;
                                    existing.StateTimestampTicks = nowTicks;
                                }
                                else if (existing.State == TcpTcbState.FinWait2)
                                {
                                    existing.State = TcpTcbState.TimeWait;
                                    existing.StateTimestampTicks = nowTicks;
                                }

                                // Remote peer closed its send half: if no unread bytes remain, release RxRing immediately!
                                if (existing.RxCount == 0 && earlyDetachedRing == null)
                                {
                                    earlyDetachedRing = existing.DetachRxRingLocked();
                                }
                            }

                            // Flush any queued PendingFin immediately once peer window has room (ClientWnd > 0 && inFlight < ClientWnd)
                            // with zero RTO or 40ms Delayed-ACK wait!
                            if (deferredFinPkt.Buffer == null && CanEmitFinLocked(existing, false))
                            {
                                deferredFinPkt = FlushDeferredFinLocked(existing, nowTicks, false);
                                if (deferredFinPkt.Buffer != null)
                                {
                                    // Deferred FIN packet carries ACK + latest RcvNxt + advertised window
                                    existing.PendingAckSegments = 0;
                                    existing.FirstUnackedRxTicks = 0;
                                    sendAckNow = false;
                                    armFastSweep = true;
                                }
                            }

                            if (sendAckNow)
                            {
                                existing.PendingAckSegments = 0;
                                existing.FirstUnackedRxTicks = 0;
                                ackSeqToSend = existing.SndNxt;
                                ackAckToSend = existing.RcvNxt;
                                ackWndToSend = ComputeAdvertisedWindowLocked(existing);
                                if (existing.SackPermitted && existing.OooList.Count > 0)
                                {
                                    sackOutToSend = BuildOutboundSackBlocksLocked(existing);
                                }
                            }
                        }
                    }
                }

                if (swappedOldRing != null)
                {
                    ReturnRxRing(swappedOldRing);
                }
                if (retryAllocCap > 0)
                {
                    ReturnRingsBatch(ref returnedRing0, ref returnedRingsExtra);
                    candidateRing = new byte[retryAllocCap];
                    continue;
                }
                break;
            }

            ReturnRingsBatch(ref returnedRing0, ref returnedRingsExtra);
            if (deferredUpsizeCap > 0)
            {
                byte[] deferredCandidate = new byte[deferredUpsizeCap];
                byte[] swappedOld = null;
                lock (existing.Lock)
                {
                    if (!existing.Aborted && !existing.EventsDisposed && !existing.RemoteFinProcessed &&
                        existing.State != TcpTcbState.Closed && existing.RxRing != null &&
                        existing.RxRing.Length < deferredCandidate.Length)
                    {
                        SwapRxRingLocked(existing, deferredCandidate, out swappedOld);
                    }
                }
                if (swappedOld != null)
                {
                    ReturnRxRing(swappedOld);
                }
            }

            if (armFastSweep || armDelayedAckSweep)
            {
                EnsureSweepTimerArmed(true, armDelayedAckSweep);
            }

            if (earlyDetachedRing != null)
            {
                ReturnRxRing(earlyDetachedRing);
            }
            if (removeFlowNow)
            {
                if (TryRemoveFlowIfMatch(key, existing))
                {
                    existing.ReleaseStackRef();
                }
            }
            if (fastRetransmitPkt.Buffer != null)
            {
                SendAndReleasePacket(fastRetransmitPkt);
            }
            if (extraSackRetransmits != null)
            {
                SendAndReleasePacketBatch(extraSackRetransmits);
            }
            if (deferredFinPkt.Buffer != null)
            {
                SendAndReleasePacket(deferredFinPkt);
            }
            if (sendAckNow)
            {
                if (sackOutToSend.Count > 0)
                {
                    SendAckWithSack(key.ServerIp, key.ServerPort, key.ClientIp, key.ClientPort,
                        ackSeqToSend, ackAckToSend, ackWndToSend, sackOutToSend);
                }
                else
                {
                    SendControlPacket(key.ServerIp, key.ServerPort, key.ClientIp, key.ClientPort,
                        ackSeqToSend, ackAckToSend, PacketDesyncCodec.TcpFlagAck, ackWndToSend);
                }
            }
            if (rxCb != null) ScheduleCallback(rxCb);
            if (txCb != null) ScheduleCallback(txCb);
            if (dispatchAccepted)
            {
                ThreadPool.UnsafeQueueUserWorkItem(_ =>
                {
                    try { _onAccepted(existing.Stream, key.ServerIp, key.ServerPort); }
                    catch
                    {
                        try { existing.Stream.Abort(); } catch { }
                    }
                }, null);
            }
        }

        private static bool IsSustainedBulkRx(long rateStartTicks, long lastRxTicks, long rateWindowBytes, int extraBytes, long nowTicks)
        {
            long twoSecTicks = TimeSpan.FromSeconds(2).Ticks;
            long start = rateStartTicks;
            long bytes = rateWindowBytes;
            if (extraBytes > 0)
            {
                if (start == 0 || (nowTicks - lastRxTicks) > twoSecTicks || (nowTicks - start) > twoSecTicks)
                {
                    start = nowTicks;
                    bytes = extraBytes;
                }
                else
                {
                    bytes += extraBytes;
                }
            }
            if (start == 0) return false;
            long elapsedTicks = nowTicks - start;
            if (elapsedTicks <= 0)
            {
                // Instantaneous burst within same tick (e.g. high-speed loopback or synthetic unit test)
                return bytes >= RxRingMediumUpsizeThresholdBytes;
            }
            double bytesPerSec = (double)bytes * ((double)TimeSpan.TicksPerSecond / (double)elapsedTicks);
            return bytesPerSec >= RxRingSustainedBulkBytesPerSec;
        }

        private static void RecordReturnedRing(ref byte[] r0, ref List<byte[]> extra, byte[] ring)
        {
            if (ring == null) return;
            if (r0 == null) r0 = ring;
            else
            {
                if (extra == null) extra = new List<byte[]>(2);
                extra.Add(ring);
            }
        }

        private static void ReturnRingsBatch(ref byte[] r0, ref List<byte[]> extra)
        {
            if (r0 != null)
            {
                ReturnRxRing(r0);
                r0 = null;
            }
            if (extra != null)
            {
                for (int i = 0; i < extra.Count; i++)
                {
                    ReturnRxRing(extra[i]);
                }
                extra.Clear();
            }
        }

        private static int ComputeRxRingUpsizeTargetLocked(TcpTcb tcb, int incomingBytes, int extraRxBytes, long nowTicks)
        {
            if (tcb == null || tcb.EventsDisposed || tcb.Aborted || tcb.RemoteFinProcessed || tcb.State == TcpTcbState.Closed)
                return 0;
            byte[] oldRing = tcb.RxRing;
            if (oldRing == null || oldRing.Length >= MaxRxRingCapacity)
                return 0;

            int oldCap = oldRing.Length;
            int projectedFill = tcb.RxCount + incomingBytes;
            long bytesSinceShrink = tcb.RxBytesSinceShrink + extraRxBytes;
            bool sustainedBulk = IsSustainedBulkRx(
                tcb.RxRateWindowStartTicks, tcb.LastRxTicks, tcb.RxRateWindowBytes, extraRxBytes, nowTicks);

            // Allow direct jump to smallest tier fitting an explicit large incoming/OOO requirement
            if (incomingBytes > XXLargeRxRingCapacity)
                return MaxRxRingCapacity;
            if (incomingBytes > XLargeRxRingCapacity && oldCap < XXLargeRxRingCapacity)
                return XXLargeRxRingCapacity;
            if (incomingBytes > LargeRxRingCapacity && oldCap < XLargeRxRingCapacity)
                return XLargeRxRingCapacity;
            if (incomingBytes > MediumRxRingCapacity && oldCap < LargeRxRingCapacity)
                return LargeRxRingCapacity;

            if (oldCap < MediumRxRingCapacity)
            {
                // Stage 1: 64 KB -> 192 KB (only on sustained bulk >= 512 KB/s or > 75% ring pressure / OOO > 64 KB)
                if (projectedFill > ((oldCap * 3) >> 2) || incomingBytes > oldCap ||
                    (bytesSinceShrink >= RxRingMediumUpsizeThresholdBytes && sustainedBulk))
                {
                    return MediumRxRingCapacity;
                }
            }
            else if (oldCap < LargeRxRingCapacity)
            {
                // Stage 2: 192 KB -> 512 KB
                if (projectedFill > ((oldCap * 3) >> 2) ||
                    (bytesSinceShrink >= RxRingLargeUpsizeThresholdBytes && sustainedBulk))
                {
                    return LargeRxRingCapacity;
                }
            }
            else if (oldCap < XLargeRxRingCapacity)
            {
                // Stage 3: 512 KB -> 1 MB
                if (projectedFill > ((oldCap * 3) >> 2) ||
                    (bytesSinceShrink >= RxRingXLargeUpsizeThresholdBytes && sustainedBulk))
                {
                    return XLargeRxRingCapacity;
                }
            }
            else if (oldCap < XXLargeRxRingCapacity)
            {
                // Stage 4: 1 MB -> 2 MB
                if (projectedFill > ((oldCap * 3) >> 2) ||
                    (bytesSinceShrink >= RxRingXXLargeUpsizeThresholdBytes && sustainedBulk))
                {
                    return XXLargeRxRingCapacity;
                }
            }
            else if (oldCap < MaxRxRingCapacity)
            {
                // Stage 5: 2 MB -> 4 MB for sustained high-BDP bulk flows
                if (projectedFill > ((oldCap * 3) >> 2) ||
                    (bytesSinceShrink >= RxRingMaxUpsizeThresholdBytes && sustainedBulk))
                {
                    return MaxRxRingCapacity;
                }
            }
            return 0;
        }

        private void SwapRxRingLocked(TcpTcb tcb, byte[] newRing, out byte[] oldRing)
        {
            oldRing = tcb.RxRing;
            int oldCap = oldRing.Length;
            int unread = tcb.RxCount;
            if (unread > 0)
            {
                int first = Math.Min(unread, oldCap - tcb.RxHead);
                Buffer.BlockCopy(oldRing, tcb.RxHead, newRing, 0, first);
                int second = unread - first;
                if (second > 0)
                {
                    Buffer.BlockCopy(oldRing, 0, newRing, first, second);
                }
            }
            tcb.RxRing = newRing;
            tcb.RxCapacity = newRing.Length;
            tcb.RxHead = 0;
            tcb.RxTail = unread;
            Interlocked.Increment(ref _adaptiveRxRingUpsizes);
        }

        private void TryUpsizeRxRingFromPoolLocked(TcpTcb tcb, int incomingBytes, int extraRxBytes, long nowTicks, out int allocNeededCap, ref byte[] r0, ref List<byte[]> rExtra)
        {
            allocNeededCap = 0;
            int targetCap = ComputeRxRingUpsizeTargetLocked(tcb, incomingBytes, extraRxBytes, nowTicks);
            if (targetCap <= 0)
                return;

            byte[] pooled = TryPopRxRingFromPool(targetCap);
            if (pooled != null)
            {
                byte[] oldRing;
                SwapRxRingLocked(tcb, pooled, out oldRing);
                RecordReturnedRing(ref r0, ref rExtra, oldRing);
                return;
            }
            allocNeededCap = targetCap;
        }

        private void TryUpsizeRxRingDeferredLocked(TcpTcb tcb, int incomingBytes, long nowTicks, ref int deferredUpsizeCap, ref byte[] r0, ref List<byte[]> rExtra)
        {
            int allocNeededCap;
            TryUpsizeRxRingFromPoolLocked(tcb, incomingBytes, 0, nowTicks, out allocNeededCap, ref r0, ref rExtra);
            if (allocNeededCap > deferredUpsizeCap)
            {
                deferredUpsizeCap = allocNeededCap;
            }
        }

        private byte[] TryShrinkIdleRxRingLocked(TcpTcb tcb, long nowTicks)
        {
            if (tcb == null || tcb.EventsDisposed || tcb.Aborted || tcb.State == TcpTcbState.Closed)
                return null;
            byte[] oldRing = tcb.RxRing;
            if (oldRing == null || oldRing.Length <= InitialRxRingCapacity)
                return null;
            if (tcb.RxCount != 0 || tcb.OooList.Count != 0)
                return null;
            if ((nowTicks - tcb.LastRxTicks) < TimeSpan.FromSeconds(RxRingIdleShrinkSeconds).Ticks)
                return null;

            byte[] compact = RentRxRing();
            tcb.RxRing = compact;
            tcb.RxCapacity = compact.Length;
            tcb.RxHead = 0;
            tcb.RxTail = 0;
            tcb.RxBytesSinceShrink = 0;
            tcb.RxRateWindowStartTicks = 0;
            tcb.RxRateWindowBytes = 0;
            if (tcb.LastAdvertisedFree > compact.Length)
            {
                tcb.LastAdvertisedFree = compact.Length;
            }
            Interlocked.Increment(ref _adaptiveRxRingShrinks);
            return oldRing;
        }

        private int IngestInboundDataLocked(TcpTcb tcb, byte[] buf, int payloadOff, int payloadLen, uint seq, long nowTicks, ref int deferredUpsizeCap, ref byte[] r0, ref List<byte[]> rExtra)
        {
            if (tcb.RemoteFinProcessed || tcb.RxRing == null)
                return 0;
            int diff = unchecked((int)(seq - tcb.RcvNxt));
            int totalAccepted = 0;

            if (diff == 0)
            {
                TryUpsizeRxRingDeferredLocked(tcb, payloadLen, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                int avail = tcb.RxCapacity - tcb.RxCount;
                int take = Math.Min(avail, payloadLen);
                if (take > 0)
                {
                    WriteToRingLocked(tcb, buf, payloadOff, take);
                    tcb.RcvNxt = unchecked(tcb.RcvNxt + (uint)take);
                    totalAccepted += take;
                    TryUpsizeRxRingDeferredLocked(tcb, 0, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                    totalAccepted += DrainOooSegmentsLocked(tcb, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                }
            }
            else if (diff < 0)
            {
                int overlap = diff + payloadLen;
                if (overlap > 0)
                {
                    TryUpsizeRxRingDeferredLocked(tcb, overlap, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                    int skip = -diff;
                    int avail = tcb.RxCapacity - tcb.RxCount;
                    int take = Math.Min(avail, overlap);
                    if (take > 0)
                    {
                        WriteToRingLocked(tcb, buf, payloadOff + skip, take);
                        tcb.RcvNxt = unchecked(tcb.RcvNxt + (uint)take);
                        totalAccepted += take;
                        TryUpsizeRxRingDeferredLocked(tcb, 0, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                        totalAccepted += DrainOooSegmentsLocked(tcb, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                    }
                }
            }
            else if (diff > 0 && diff < MaxRxRingCapacity && tcb.OooList.Count < MaxOooSegments)
            {
                long requiredEnd = (long)diff + payloadLen;
                if (requiredEnd <= MaxRxRingCapacity)
                {
                    TryUpsizeRxRingDeferredLocked(tcb, (int)requiredEnd, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                }
                else
                {
                    TryUpsizeRxRingDeferredLocked(tcb, MaxRxRingCapacity, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                }
                if (diff < tcb.RxCapacity)
                {
                    bool dup = false;
                    for (int i = 0; i < tcb.OooList.Count; i++)
                    {
                        if (tcb.OooList[i].Seq == seq) { dup = true; break; }
                    }
                    if (!dup)
                    {
                        byte[] copy = RentSegmentSlab(payloadLen);
                        Buffer.BlockCopy(buf, payloadOff, copy, 0, payloadLen);
                        tcb.OooList.Add(new OutOfOrderSegment
                        {
                            Seq = seq,
                            Data = copy,
                            Length = payloadLen,
                            DataPooled = (copy.Length == SegmentSlabSize)
                        });
                    }
                }
            }

            return totalAccepted;
        }

        private int DrainOooSegmentsLocked(TcpTcb tcb, long nowTicks, ref int deferredUpsizeCap, ref byte[] r0, ref List<byte[]> rExtra)
        {
            if (tcb.OooList.Count == 0) return 0;
            int drained = 0;
            bool progressed = true;
            while (progressed && tcb.OooList.Count > 0)
            {
                progressed = false;
                for (int i = tcb.OooList.Count - 1; i >= 0; i--)
                {
                    OutOfOrderSegment seg = tcb.OooList[i];
                    int diff = unchecked((int)(seg.Seq - tcb.RcvNxt));
                    if (diff <= 0)
                    {
                        int rem = diff + seg.Length;
                        if (rem > 0)
                        {
                            TryUpsizeRxRingDeferredLocked(tcb, rem, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                            int avail = tcb.RxCapacity - tcb.RxCount;
                            int take = Math.Min(avail, rem);
                            if (take > 0)
                            {
                                WriteToRingLocked(tcb, seg.Data, -diff, take);
                                tcb.RcvNxt = unchecked(tcb.RcvNxt + (uint)take);
                                drained += take;
                                TryUpsizeRxRingDeferredLocked(tcb, 0, nowTicks, ref deferredUpsizeCap, ref r0, ref rExtra);
                                if (take == rem)
                                {
                                    tcb.OooList.RemoveAt(i);
                                    if (seg.DataPooled && seg.Data != null)
                                    {
                                        ReturnSegmentSlab(seg.Data);
                                        seg.Data = null;
                                        seg.DataPooled = false;
                                    }
                                    progressed = true;
                                }
                            }
                        }
                        else
                        {
                            tcb.OooList.RemoveAt(i);
                            if (seg.DataPooled && seg.Data != null)
                            {
                                ReturnSegmentSlab(seg.Data);
                                seg.Data = null;
                                seg.DataPooled = false;
                            }
                            progressed = true;
                        }
                    }
                }
            }
            return drained;
        }

        private void WriteToRingLocked(TcpTcb tcb, byte[] src, int srcOff, int count)
        {
            byte[] ring = tcb.RxRing;
            if (ring == null || count <= 0) return;
            int cap = ring.Length;
            int first = Math.Min(count, cap - tcb.RxTail);
            Buffer.BlockCopy(src, srcOff, ring, tcb.RxTail, first);
            int second = count - first;
            if (second > 0)
            {
                Buffer.BlockCopy(src, srcOff + first, ring, 0, second);
            }
            tcb.RxTail = (tcb.RxTail + count) % cap;
            tcb.RxCount += count;
            tcb.TotalRxBytes += count;
            tcb.RxBytesSinceShrink += count;
            long nowTicks = NowUtcTicks();
            long twoSecTicks = TimeSpan.FromSeconds(2).Ticks;
            if (tcb.RxRateWindowStartTicks == 0 ||
                (nowTicks - tcb.LastRxTicks) > twoSecTicks ||
                (nowTicks - tcb.RxRateWindowStartTicks) > twoSecTicks)
            {
                tcb.RxRateWindowStartTicks = nowTicks;
                tcb.RxRateWindowBytes = count;
            }
            else
            {
                tcb.RxRateWindowBytes += count;
            }
        }

        private static int ReadFromRingLocked(TcpTcb tcb, byte[] dst, int dstOff, int maxCount)
        {
            byte[] ring = tcb.RxRing;
            if (ring == null) return 0;
            int take = Math.Min(maxCount, tcb.RxCount);
            if (take <= 0) return 0;
            int cap = ring.Length;
            int first = Math.Min(take, cap - tcb.RxHead);
            Buffer.BlockCopy(ring, tcb.RxHead, dst, dstOff, first);
            int second = take - first;
            if (second > 0)
            {
                Buffer.BlockCopy(ring, 0, dst, dstOff + first, second);
            }
            tcb.RxHead = (tcb.RxHead + take) % cap;
            tcb.RxCount -= take;
            return take;
        }

        private static bool ShouldSendWindowUpdateLocked(TcpTcb tcb)
        {
            if (tcb.RxRing == null || tcb.RxCapacity <= 0) return false;
            int freeNow = Math.Max(0, tcb.RxCapacity - tcb.RxCount);
            int effectiveCap = (tcb.OurWsShift == 0) ? Math.Min(65535, tcb.RxCapacity) : tcb.RxCapacity;
            int effectiveFree = Math.Min(effectiveCap, freeNow);
            int lastAdv = tcb.LastAdvertisedFree;
            int stepThreshold = Math.Min(65536, Math.Max(16384, effectiveCap >> 1));
            return (lastAdv < 16384 && effectiveFree >= 16384) || (effectiveFree - lastAdv >= stepThreshold);
        }

        internal int TryReadFromTcbNonBlocking(TcpTcb tcb, byte[] dst, int offset, int count, Action onReady, out bool eof, out bool aborted)
        {
            eof = false;
            aborted = false;
            ushort sendAckWnd = 0;
            uint seq = 0, ack = 0;
            bool sendWindowUpdate = false;
            byte[] drainedFinRing = null;
            int read = 0;

            lock (tcb.Lock)
            {
                if (tcb.RxCount > 0)
                {
                    read = ReadFromRingLocked(tcb, dst, offset, count);
                    tcb.LastActivityTicks = NowUtcTicks();
                    if (tcb.RxCount == 0 && tcb.RemoteFinProcessed)
                    {
                        drainedFinRing = tcb.DetachRxRingLocked();
                    }
                    else
                    {
                        if (tcb.RxCount == 0 && !tcb.RemoteFinProcessed && !tcb.Aborted)
                        {
                            SafeResetEventLocked(tcb, tcb.RxReady);
                        }
                        if (ShouldSendWindowUpdateLocked(tcb))
                        {
                            tcb.PendingAckSegments = 0;
                            tcb.FirstUnackedRxTicks = 0;
                            sendWindowUpdate = true;
                            seq = tcb.SndNxt;
                            ack = tcb.RcvNxt;
                            sendAckWnd = ComputeAdvertisedWindowLocked(tcb);
                        }
                    }
                }
                else if (tcb.RemoteFinProcessed)
                {
                    drainedFinRing = tcb.DetachRxRingLocked();
                    eof = true;
                }
                else if (tcb.Aborted || tcb.State == TcpTcbState.Closed || tcb.EventsDisposed || Volatile.Read(ref _disposed) != 0)
                {
                    aborted = true;
                    return 0;
                }
                else
                {
                    SafeResetEventLocked(tcb, tcb.RxReady);
                    tcb.OnRxAvailable = onReady;
                    return -1;
                }
            }

            if (drainedFinRing != null)
            {
                ReturnRxRing(drainedFinRing);
            }
            if (eof) return 0;
            if (sendWindowUpdate)
            {
                SendControlPacket(tcb.Key.ServerIp, tcb.Key.ServerPort, tcb.Key.ClientIp, tcb.Key.ClientPort,
                    seq, ack, PacketDesyncCodec.TcpFlagAck, sendAckWnd);
            }
            return read;
        }

        internal int TryWriteToTcbNonBlocking(TcpTcb tcb, byte[] src, int offset, int count, Action onReady, out bool closed)
        {
            closed = false;
            if (count <= 0) return 0;

            List<PooledPacket> packetsToSend = null;
            List<UnackedSegment> burstSegments = null;
            bool lastPacketHasPsh = false;
            int written = 0;
            int maxBurst = Math.Min(MaxTxBurstBytes, count);
            TcpFlowKey flowKey = tcb.Key;

            while (written < maxBurst)
            {
                int chunkStart = written;
                int chunkBytes = 0;
                int chunkMss = 0;
                uint chunkBaseSeq = 0;
                uint chunkAck = 0;
                ushort chunkAdvWnd = 0;
                bool chunkIsFinalWrite = false;

                lock (tcb.Lock)
                {
                    if (tcb.Aborted || tcb.LocalFinSent || tcb.PendingFin || tcb.State == TcpTcbState.Closed || tcb.EventsDisposed || Volatile.Read(ref _disposed) != 0)
                    {
                        if (written == 0)
                        {
                            closed = true;
                            return 0;
                        }
                        break;
                    }

                    int avail = ComputeTxBudgetLocked(tcb);
                    int remBurst = maxBurst - written;
                    int sliceBudget = Math.Min(TxLockChunkBytes, Math.Min(remBurst, avail));

                    if (sliceBudget > 0)
                    {
                        tcb.ZeroWndSinceTicks = 0;
                        tcb.ZeroWindowStartTicks = 0;
                        tcb.ZeroWindowLastAckTicks = 0;
                        tcb.FirstZeroWndProbeSentTicks = 0;
                        tcb.ConsecutiveUnansweredZeroWndProbes = 0;
                        tcb.OnTxAvailable = null;
                        tcb.PendingAckSegments = 0;
                        tcb.FirstUnackedRxTicks = 0;
                        chunkMss = Math.Max(536, Math.Min(tcb.PeerMss, EffectiveMss));
                        long nowTicks = NowUtcTicks();
                        tcb.LastActivityTicks = nowTicks;
                        chunkBaseSeq = tcb.SndNxt;
                        chunkAck = tcb.RcvNxt;
                        chunkAdvWnd = ComputeAdvertisedWindowLocked(tcb);

                        int sliceEnd = written + sliceBudget;
                        while (written < sliceEnd)
                        {
                            int segLen = Math.Min(chunkMss, sliceEnd - written);
                            byte[] copy = RentSegmentSlab(segLen);
                            Buffer.BlockCopy(src, offset + written, copy, 0, segLen);

                            var seg = new UnackedSegment
                            {
                                Seq = tcb.SndNxt,
                                Payload = copy,
                                PayloadOffset = 0,
                                PayloadLength = segLen,
                                PayloadPooled = (copy.Length == SegmentSlabSize),
                                IsFin = false,
                                SentTicks = 0,
                                RetransmitCount = 0
                            };
                            tcb.SndNxt = unchecked(tcb.SndNxt + (uint)segLen);
                            tcb.UnackedTx.AddLast(seg);
                            tcb.UnackedBytes += segLen;
                            if (burstSegments == null) burstSegments = new List<UnackedSegment>(Math.Max(1, (maxBurst / chunkMss) + 2));
                            burstSegments.Add(seg);
                            written += segLen;
                            chunkBytes += segLen;
                        }

                        // Lock-latched TxReady state strictly tracks CanAcceptTxLocked(tcb)
                        bool canMore = CanAcceptTxLocked(tcb);
                        if (canMore)
                        {
                            SafeSetEventLocked(tcb, tcb.TxReady);
                        }
                        else
                        {
                            SafeResetEventLocked(tcb, tcb.TxReady);
                        }
                        chunkIsFinalWrite = (written >= maxBurst) || !canMore;
                    }
                    else
                    {
                        if (written == 0)
                        {
                            if (tcb.ClientWnd == 0)
                            {
                                long nowTicks = NowUtcTicks();
                                if (tcb.ZeroWndSinceTicks == 0) tcb.ZeroWndSinceTicks = nowTicks;
                                if (tcb.ZeroWindowStartTicks == 0) tcb.ZeroWindowStartTicks = nowTicks;
                                if (tcb.ZeroWindowLastAckTicks == 0) tcb.ZeroWindowLastAckTicks = nowTicks;
                            }
                            SafeResetEventLocked(tcb, tcb.TxReady);
                            if (onReady != null)
                            {
                                tcb.OnTxAvailable = onReady;
                            }
                            return 0;
                        }
                        break;
                    }
                }

                // Build wire packets + compute IP/TCP checksums OUTSIDE tcb.Lock directly from caller src buffer
                // so RxLoop ACKs & voice/game UDP flows never stall behind bulk downloads!
                if (chunkBytes > 0)
                {
                    if (packetsToSend == null)
                    {
                        packetsToSend = new List<PooledPacket>(Math.Max(1, (maxBurst / chunkMss) + 2));
                    }
                    uint seq = chunkBaseSeq;
                    int built = 0;
                    while (built < chunkBytes)
                    {
                        int segLen = Math.Min(chunkMss, chunkBytes - built);
                        bool isLast = (built + segLen >= chunkBytes) && chunkIsFinalWrite;
                        packetsToSend.Add(BuildRawDataPacket(
                            flowKey, seq, chunkAck, chunkAdvWnd,
                            src, offset + chunkStart + built, segLen, isLast));
                        lastPacketHasPsh = isLast;
                        seq = unchecked(seq + (uint)segLen);
                        built += segLen;
                    }
                }
                if (chunkIsFinalWrite) break;
            }

            if (packetsToSend != null)
            {
                if (!lastPacketHasPsh && packetsToSend.Count > 0)
                {
                    SetPshFlagOnLastPacket(packetsToSend[packetsToSend.Count - 1]);
                }
                bool abortedNow = false;
                lock (tcb.Lock)
                {
                    if (tcb.Aborted || tcb.State == TcpTcbState.Closed || Volatile.Read(ref _disposed) != 0)
                    {
                        abortedNow = true;
                    }
                }
                if (abortedNow)
                {
                    ReleasePacketBatchOnly(packetsToSend);
                    closed = true;
                    return 0;
                }
                EnsureSweepTimerArmed(true);
                try
                {
                    SendAndReleasePacketBatch(packetsToSend);
                }
                finally
                {
                    // Stamp SentTicks AFTER WritePacketsBatchToTun returns so blocked batches never trigger spurious RTO;
                    // never clobber segments already fast-retransmitted or RTO-retried while sending.
                    if (burstSegments != null)
                    {
                        long sendDoneTicks = NowUtcTicks();
                        lock (tcb.Lock)
                        {
                            if (!tcb.Aborted && tcb.State != TcpTcbState.Closed && Volatile.Read(ref _disposed) == 0)
                            {
                                for (int i = 0; i < burstSegments.Count; i++)
                                {
                                    UnackedSegment seg = burstSegments[i];
                                    if (seg.RetransmitCount == 0 && !seg.WasRetransmitted && seg.SentTicks == 0)
                                        seg.SentTicks = sendDoneTicks;
                                }
                            }
                        }
                    }
                }
            }
            return written;
        }

        internal int ReadFromTcb(TcpTcb tcb, byte[] dst, int offset, int count, int timeoutMs)
        {
            long deadlineTicks = timeoutMs > 0 ? NowUtcTicks() + (long)timeoutMs * TimeSpan.TicksPerMillisecond : 0;
            while (true)
            {
                ushort sendAckWnd = 0;
                uint seq = 0, ack = 0;
                bool sendWindowUpdate = false;
                byte[] drainedFinRing = null;
                int read = 0;

                lock (tcb.Lock)
                {
                    if (tcb.RxCount > 0)
                    {
                        read = ReadFromRingLocked(tcb, dst, offset, count);
                        tcb.LastActivityTicks = NowUtcTicks();
                        if (tcb.RxCount == 0 && tcb.RemoteFinProcessed)
                        {
                            drainedFinRing = tcb.DetachRxRingLocked();
                        }
                        else
                        {
                            if (tcb.RxCount == 0 && !tcb.RemoteFinProcessed && !tcb.Aborted)
                            {
                                SafeResetEventLocked(tcb, tcb.RxReady);
                            }
                            if (ShouldSendWindowUpdateLocked(tcb))
                            {
                                tcb.PendingAckSegments = 0;
                                tcb.FirstUnackedRxTicks = 0;
                                sendWindowUpdate = true;
                                seq = tcb.SndNxt;
                                ack = tcb.RcvNxt;
                                sendAckWnd = ComputeAdvertisedWindowLocked(tcb);
                            }
                        }
                    }
                }

                if (drainedFinRing != null)
                {
                    ReturnRxRing(drainedFinRing);
                }
                if (sendWindowUpdate)
                {
                    SendControlPacket(tcb.Key.ServerIp, tcb.Key.ServerPort, tcb.Key.ClientIp, tcb.Key.ClientPort,
                        seq, ack, PacketDesyncCodec.TcpFlagAck, sendAckWnd);
                }
                if (read > 0) return read;

                byte[] eofRing = null;
                bool hitEof = false;
                lock (tcb.Lock)
                {
                    if (tcb.RxCount > 0) continue;

                    if (tcb.RemoteFinProcessed)
                    {
                        eofRing = tcb.DetachRxRingLocked();
                        hitEof = true;
                    }
                    else
                    {
                        if (tcb.Aborted || tcb.State == TcpTcbState.Closed || tcb.EventsDisposed || Volatile.Read(ref _disposed) != 0)
                            throw new IOException("Connection reset by peer");

                        SafeResetEventLocked(tcb, tcb.RxReady);
                    }
                }
                if (eofRing != null)
                {
                    ReturnRxRing(eofRing);
                }
                if (hitEof) return 0;

                int waitSlice = 500;
                if (deadlineTicks > 0)
                {
                    long remMs = (deadlineTicks - NowUtcTicks()) / TimeSpan.TicksPerMillisecond;
                    if (remMs <= 0)
                        throw new IOException("Read timed out", new SocketException((int)SocketError.TimedOut));
                    waitSlice = (int)Math.Min(500, remMs);
                }

                if (Volatile.Read(ref tcb.ResourcesDisposed) != 0)
                    throw new IOException("Connection reset by peer");
                try { tcb.RxReady.Wait(waitSlice); } catch (ObjectDisposedException) { } catch { }
            }
        }

        internal void WriteToTcb(TcpTcb tcb, byte[] src, int offset, int count, int timeoutMs)
        {
            int written = 0;
            long deadlineTicks = timeoutMs > 0 ? NowUtcTicks() + (long)timeoutMs * TimeSpan.TicksPerMillisecond : 0;
            TcpFlowKey flowKey = tcb.Key;

            while (written < count)
            {
                List<PooledPacket> packetsToSend = null;
                List<UnackedSegment> burstSegments = null;
                bool lastPacketHasPsh = false;
                int burstTarget = Math.Min(MaxTxBurstBytes, count - written);
                int burstDone = 0;

                bool closedDuringBurst = false;
                while (burstDone < burstTarget)
                {
                    int chunkStart = written;
                    int chunkBytes = 0;
                    int chunkMss = 0;
                    uint chunkBaseSeq = 0;
                    uint chunkAck = 0;
                    ushort chunkAdvWnd = 0;
                    bool chunkIsFinal = false;

                    lock (tcb.Lock)
                    {
                        if (tcb.Aborted || tcb.LocalFinSent || tcb.PendingFin || tcb.State == TcpTcbState.Closed || tcb.EventsDisposed || Volatile.Read(ref _disposed) != 0)
                        {
                            if (packetsToSend == null)
                                throw new IOException("TCP connection closed");
                            closedDuringBurst = true;
                            break;
                        }

                        int avail = ComputeTxBudgetLocked(tcb);
                        int sliceBudget = Math.Min(TxLockChunkBytes, Math.Min(burstTarget - burstDone, avail));

                        if (sliceBudget > 0)
                        {
                            tcb.ZeroWndSinceTicks = 0;
                            tcb.ZeroWindowStartTicks = 0;
                            tcb.ZeroWindowLastAckTicks = 0;
                            tcb.FirstZeroWndProbeSentTicks = 0;
                            tcb.ConsecutiveUnansweredZeroWndProbes = 0;
                            tcb.PendingAckSegments = 0;
                            tcb.FirstUnackedRxTicks = 0;
                            chunkMss = Math.Max(536, Math.Min(tcb.PeerMss, EffectiveMss));
                            long nowTicks = NowUtcTicks();
                            tcb.LastActivityTicks = nowTicks;
                            chunkBaseSeq = tcb.SndNxt;
                            chunkAck = tcb.RcvNxt;
                            chunkAdvWnd = ComputeAdvertisedWindowLocked(tcb);

                            int end = written + sliceBudget;
                            while (written < end)
                            {
                                int chunkLen = Math.Min(chunkMss, end - written);
                                byte[] copy = RentSegmentSlab(chunkLen);
                                Buffer.BlockCopy(src, offset + written, copy, 0, chunkLen);

                                var seg = new UnackedSegment
                                {
                                    Seq = tcb.SndNxt,
                                    Payload = copy,
                                    PayloadOffset = 0,
                                    PayloadLength = chunkLen,
                                    PayloadPooled = (copy.Length == SegmentSlabSize),
                                    IsFin = false,
                                    SentTicks = 0,
                                    RetransmitCount = 0
                                };
                                tcb.SndNxt = unchecked(tcb.SndNxt + (uint)chunkLen);
                                tcb.UnackedTx.AddLast(seg);
                                tcb.UnackedBytes += chunkLen;
                                if (burstSegments == null) burstSegments = new List<UnackedSegment>(Math.Max(1, (burstTarget / chunkMss) + 2));
                                burstSegments.Add(seg);
                                written += chunkLen;
                                chunkBytes += chunkLen;
                                burstDone += chunkLen;
                            }

                            bool canMore = CanAcceptTxLocked(tcb);
                            if (canMore)
                            {
                                SafeSetEventLocked(tcb, tcb.TxReady);
                            }
                            else
                            {
                                SafeResetEventLocked(tcb, tcb.TxReady);
                            }
                            chunkIsFinal = (burstDone >= burstTarget) || !canMore;
                        }
                        else
                        {
                            if (burstDone == 0)
                            {
                                if (tcb.ClientWnd == 0)
                                {
                                    long nowTicks = NowUtcTicks();
                                    if (tcb.ZeroWndSinceTicks == 0) tcb.ZeroWndSinceTicks = nowTicks;
                                    if (tcb.ZeroWindowStartTicks == 0) tcb.ZeroWindowStartTicks = nowTicks;
                                    if (tcb.ZeroWindowLastAckTicks == 0) tcb.ZeroWindowLastAckTicks = nowTicks;
                                }
                                SafeResetEventLocked(tcb, tcb.TxReady);
                            }
                            break;
                        }
                    }

                    if (chunkBytes > 0)
                    {
                        if (packetsToSend == null)
                        {
                            packetsToSend = new List<PooledPacket>(Math.Max(1, (burstTarget / chunkMss) + 2));
                        }
                        uint seq = chunkBaseSeq;
                        int built = 0;
                        while (built < chunkBytes)
                        {
                            int segLen = Math.Min(chunkMss, chunkBytes - built);
                            bool isLast = (built + segLen >= chunkBytes) && chunkIsFinal;
                            packetsToSend.Add(BuildRawDataPacket(
                                flowKey, seq, chunkAck, chunkAdvWnd,
                                src, offset + chunkStart + built, segLen, isLast));
                            lastPacketHasPsh = isLast;
                            seq = unchecked(seq + (uint)segLen);
                            built += segLen;
                        }
                    }
                    if (chunkIsFinal) break;
                }

                if (packetsToSend != null)
                {
                    if (!lastPacketHasPsh && packetsToSend.Count > 0)
                    {
                        SetPshFlagOnLastPacket(packetsToSend[packetsToSend.Count - 1]);
                    }
                    bool abortedNow = false;
                    lock (tcb.Lock)
                    {
                        if (tcb.Aborted || tcb.State == TcpTcbState.Closed || Volatile.Read(ref _disposed) != 0)
                        {
                            abortedNow = true;
                        }
                    }
                    if (abortedNow)
                    {
                        ReleasePacketBatchOnly(packetsToSend);
                        throw new IOException("TCP connection closed");
                    }
                    EnsureSweepTimerArmed(true);
                    try
                    {
                        SendAndReleasePacketBatch(packetsToSend);
                    }
                    finally
                    {
                        // Stamp SentTicks AFTER WritePacketsBatchToTun returns so blocked batches never trigger spurious RTO;
                        // never clobber segments already fast-retransmitted or RTO-retried while sending.
                        if (burstSegments != null)
                        {
                            long sendDoneTicks = NowUtcTicks();
                            lock (tcb.Lock)
                            {
                                if (!tcb.Aborted && tcb.State != TcpTcbState.Closed && Volatile.Read(ref _disposed) == 0)
                                {
                                    for (int i = 0; i < burstSegments.Count; i++)
                                    {
                                        UnackedSegment seg = burstSegments[i];
                                        if (seg.RetransmitCount == 0 && !seg.WasRetransmitted && seg.SentTicks == 0)
                                            seg.SentTicks = sendDoneTicks;
                                    }
                                }
                            }
                        }
                    }
                    if (closedDuringBurst)
                    {
                        throw new IOException("TCP connection closed");
                    }
                    continue;
                }

                int waitSlice = 250;
                if (deadlineTicks > 0)
                {
                    long remMs = (deadlineTicks - NowUtcTicks()) / TimeSpan.TicksPerMillisecond;
                    if (remMs <= 0)
                        throw new IOException("Write timed out", new SocketException((int)SocketError.TimedOut));
                    waitSlice = (int)Math.Min(250, remMs);
                }

                if (Volatile.Read(ref tcb.ResourcesDisposed) != 0)
                    throw new IOException("TCP connection closed");
                try { tcb.TxReady.Wait(waitSlice); } catch (ObjectDisposedException) { } catch { }
            }
        }

        private static bool CanEmitFinLocked(TcpTcb tcb, bool allowZeroWindow)
        {
            if (tcb == null || !tcb.PendingFin || tcb.LocalFinSent || tcb.Aborted ||
                tcb.State == TcpTcbState.Closed)
            {
                return false;
            }
            if (allowZeroWindow)
            {
                return tcb.UnackedTx.Count == 0;
            }
            if (tcb.ClientWnd == 0)
            {
                return false;
            }
            int seqInFlight = Math.Max(0, unchecked((int)(tcb.SndNxt - tcb.SndUna)));
            int inFlight = Math.Max(tcb.UnackedBytes, seqInFlight);
            return (long)inFlight < (long)tcb.ClientWnd;
        }

        private PooledPacket FlushDeferredFinLocked(TcpTcb tcb, long nowTicks, bool allowZeroWindow)
        {
            if (!CanEmitFinLocked(tcb, allowZeroWindow))
            {
                return default(PooledPacket);
            }

            tcb.PendingFin = false;
            tcb.LocalFinSent = true;
            tcb.LastActivityTicks = nowTicks;
            tcb.StateTimestampTicks = nowTicks;

            var finSeg = new UnackedSegment
            {
                Seq = tcb.SndNxt,
                Payload = null,
                PayloadOffset = 0,
                PayloadLength = 0,
                PayloadPooled = false,
                IsFin = true,
                SentTicks = nowTicks,
                RetransmitCount = 0
            };
            tcb.SndNxt = unchecked(tcb.SndNxt + 1u);
            tcb.UnackedTx.AddLast(finSeg);
            if (tcb.State == TcpTcbState.CloseWait)
            {
                tcb.State = TcpTcbState.LastAck;
            }
            else if (tcb.State == TcpTcbState.Established || tcb.State == TcpTcbState.SynReceived)
            {
                tcb.State = TcpTcbState.FinWait1;
            }
            Interlocked.Increment(ref _deferredFinFlushes);
            return BuildDataPacket(tcb, finSeg, false);
        }

        internal void FlushDeferredFin(TcpTcb tcb)
        {
            if (tcb == null) return;
            PooledPacket finPkt = default(PooledPacket);
            lock (tcb.Lock)
            {
                finPkt = FlushDeferredFinLocked(tcb, NowUtcTicks(), false);
            }
            if (finPkt.Buffer != null)
            {
                SendAndReleasePacket(finPkt);
            }
        }

        internal void CloseTcbGracefully(TcpTcb tcb)
        {
            PooledPacket finPkt = default(PooledPacket);
            Action rxCb = null;
            Action txCb = null;
            lock (tcb.Lock)
            {
                if (tcb.Aborted || tcb.LocalFinSent || tcb.PendingFin || tcb.State == TcpTcbState.Closed)
                    return;

                long nowTicks = NowUtcTicks();
                tcb.PendingFin = true;
                tcb.LastActivityTicks = nowTicks;

                // Emit FIN|ACK immediately alongside pending data whenever peer window has room
                // (ClientWnd > 0 && UnackedBytes < ClientWnd) to eliminate Windows TCP's 40ms Delayed-ACK deadlock!
                // If peer window is full/zero, keep PendingFin queued without prematurely entering FinWait1/LastAck
                // so ProcessOutboundPacket/SweepFlows transitions state only when the FIN actually emits!
                if (CanEmitFinLocked(tcb, false))
                {
                    finPkt = FlushDeferredFinLocked(tcb, nowTicks, false);
                }
                else if (tcb.ClientWnd == 0)
                {
                    if (tcb.ZeroWndSinceTicks == 0) tcb.ZeroWndSinceTicks = nowTicks;
                    if (tcb.ZeroWindowStartTicks == 0) tcb.ZeroWindowStartTicks = nowTicks;
                    if (tcb.ZeroWindowLastAckTicks == 0) tcb.ZeroWindowLastAckTicks = nowTicks;
                }

                SignalRxReadyLocked(tcb, ref rxCb);
                SignalTxReadyLocked(tcb, ref txCb);
            }

            EnsureSweepTimerArmed(true);
            if (finPkt.Buffer != null)
            {
                SendAndReleasePacket(finPkt);
            }
            if (rxCb != null) ScheduleCallback(rxCb);
            if (txCb != null) ScheduleCallback(txCb);
        }

        internal void AbortTcb(TcpTcb tcb, bool sendRst)
        {
            RemoveAndAbortFlow(tcb.Key, tcb, sendRst);
        }

        private void RemoveAndAbortFlow(TcpFlowKey key, TcpTcb tcb, bool sendRst)
        {
            TryRemoveFlowIfMatch(key, tcb);

            uint seq = 0, unaSeq = 0, ack = 0;
            bool shouldSend = false;
            bool sendDualRst = false;
            byte[] detachedRing = null;
            Action rxCb = null;
            Action txCb = null;
            lock (tcb.Lock)
            {
                if (!tcb.Aborted)
                {
                    tcb.Aborted = true;
                    tcb.PendingFin = false;
                    tcb.State = TcpTcbState.Closed;
                    seq = tcb.SndNxt;
                    unaSeq = tcb.SndUna;
                    ack = tcb.RcvNxt;
                    shouldSend = sendRst;
                    // RFC 5961 §3.2: if unacked data is in flight, emit RST at SndUna (in-window exact match if
                    // peer missed tail or advertised win=0) AND at SndNxt (exact match if peer received all data).
                    sendDualRst = sendRst && (tcb.SndUna != tcb.SndNxt);
                    tcb.ClearUnackedLocked();
                    tcb.ClearOooLocked();
                    detachedRing = tcb.DetachRxRingLocked();
                    SignalRxReadyLocked(tcb, ref rxCb);
                    SignalTxReadyLocked(tcb, ref txCb);
                }
            }
            if (detachedRing != null)
            {
                ReturnRxRing(detachedRing);
            }
            if (shouldSend)
            {
                if (sendDualRst)
                {
                    SendControlPacket(key.ServerIp, key.ServerPort, key.ClientIp, key.ClientPort,
                        unaSeq, ack, (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
                }
                SendControlPacket(key.ServerIp, key.ServerPort, key.ClientIp, key.ClientPort,
                    seq, ack, (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
            }
            if (rxCb != null) ScheduleCallback(rxCb);
            if (txCb != null) ScheduleCallback(txCb);
            tcb.ReleaseStackRef();
        }

        internal void ExpireSynReceivedForTest()
        {
            long staleTicks = NowUtcTicks() - TimeSpan.FromSeconds(10).Ticks;
            foreach (var kv in _flows)
            {
                lock (kv.Value.Lock)
                {
                    if (kv.Value.State == TcpTcbState.SynReceived)
                    {
                        kv.Value.SynAckRetries = 4;
                        kv.Value.StateTimestampTicks = staleTicks;
                    }
                }
            }
            SweepFlows();
        }

        internal void SweepFlowsForTest() => SweepFlows();

        private void SweepFlows()
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            if (Interlocked.CompareExchange(ref _sweepInFlight, 1, 0) != 0) return;
            try
            {
                int localEpoch = _tlsSweepAntiThrottleEpochPlusOne - 1;
                NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref localEpoch);
                _tlsSweepAntiThrottleEpochPlusOne = localEpoch + 1;

                long sweepGen = Volatile.Read(ref _sweepArmGen);

                if (_flows.IsEmpty)
                {
                    TrimIdleRxRingPool(2);
                    TrimSegmentSlabPool(64);
                    lock (_sweepTimerLock)
                    {
                        if (Volatile.Read(ref _disposed) == 0 && _flows.IsEmpty && _sweepTimerArmed != 0 &&
                            Volatile.Read(ref _sweepArmGen) == sweepGen)
                        {
                            try
                            {
                                Timer t = _sweepTimer;
                                if (t != null) t.Change(Timeout.Infinite, Timeout.Infinite);
                                Volatile.Write(ref _sweepTimerPeriodMs, Timeout.Infinite);
                                Volatile.Write(ref _sweepTimerArmed, 0);
                            }
                            catch { }
                        }
                    }
                    return;
                }
                long nowTicks = NowUtcTicks();
                long timeWaitCutoff = TimeSpan.FromSeconds(2).Ticks;
                long halfClosedFinCutoff = TimeSpan.FromSeconds(HalfClosedFinTimeoutSeconds).Ticks;
                long finWait2Cutoff = TimeSpan.FromSeconds(FinWait2TimeoutSeconds).Ticks;
                long closeWaitCutoff = TimeSpan.FromSeconds(CloseWaitTimeoutSeconds).Ticks;
                long idleCutoff = TimeSpan.FromMinutes(IdleTimeoutMinutes).Ticks;
                long zeroWndUnresponsiveCutoff = TimeSpan.FromSeconds(ZeroWindowUnresponsiveTimeoutSeconds).Ticks;
                long zeroWndZombieCutoff = TimeSpan.FromSeconds(ZeroWindowZombieCapSeconds).Ticks;
                long delayedAckCutoff = TimeSpan.FromMilliseconds(SweepDelayedAckIntervalMs).Ticks;
                bool anyBulkRxFlow = false;
                bool anyPendingDelayedAck = false;
                bool anyUnackedTx = false;

                foreach (var kv in _flows)
                {
                    TcpTcb tcb = kv.Value;
                    bool remove = false;
                    bool abortWithRst = false;
                    bool resendSynAck = false;
                    bool sendZeroWndAck = false;
                    uint ackSeq = 0, ackAck = 0, abortSeq = 0, abortAck = 0;
                    ushort ackWnd = 0;
                    PooledPacket zeroWndDataProbe = default(PooledPacket);
                    PooledPacket deferredFinPkt = default(PooledPacket);
                    List<PooledPacket> retransmits = null;
                    List<UnackedSegment> resentSegments = null;
                    long rtoStampTicks = 0;
                    byte[] shrunkOrDetachedRing = null;
                    Action rxCb = null;
                    Action txCb = null;

                    lock (tcb.Lock)
                    {
                        if (tcb.State == TcpTcbState.Closed)
                        {
                            tcb.ClearUnackedLocked();
                            tcb.ClearOooLocked();
                            shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                            remove = true;
                        }
                        else if (tcb.State == TcpTcbState.TimeWait && (nowTicks - tcb.StateTimestampTicks) >= timeWaitCutoff)
                        {
                            tcb.State = TcpTcbState.Closed;
                            tcb.ClearUnackedLocked();
                            tcb.ClearOooLocked();
                            shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                            remove = true;
                        }
                        else if (tcb.State == TcpTcbState.SynReceived)
                        {
                            if ((nowTicks - tcb.StateTimestampTicks) >= TimeSpan.FromSeconds(1).Ticks)
                            {
                                if (++tcb.SynAckRetries > 3)
                                {
                                    tcb.Aborted = true;
                                    tcb.State = TcpTcbState.Closed;
                                    tcb.ClearUnackedLocked();
                                    tcb.ClearOooLocked();
                                    shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                                    SignalRxReadyLocked(tcb, ref rxCb);
                                    SignalTxReadyLocked(tcb, ref txCb);
                                    remove = true;
                                }
                                else
                                {
                                    tcb.StateTimestampTicks = nowTicks;
                                    resendSynAck = true;
                                }
                            }
                        }
                        else if ((tcb.State == TcpTcbState.FinWait1 ||
                                  tcb.State == TcpTcbState.LastAck) &&
                                 (nowTicks - tcb.LastActivityTicks) >= halfClosedFinCutoff)
                        {
                            tcb.Aborted = true;
                            tcb.State = TcpTcbState.Closed;
                            abortSeq = tcb.SndNxt;
                            abortAck = tcb.RcvNxt;
                            tcb.ClearUnackedLocked();
                            tcb.ClearOooLocked();
                            shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                            SignalRxReadyLocked(tcb, ref rxCb);
                            SignalTxReadyLocked(tcb, ref txCb);
                            remove = true;
                            abortWithRst = true;
                            Interlocked.Increment(ref _halfClosedReapedCount);
                        }
                        else if (tcb.State == TcpTcbState.FinWait2 &&
                                 (nowTicks - tcb.LastActivityTicks) >= finWait2Cutoff)
                        {
                            tcb.Aborted = true;
                            tcb.State = TcpTcbState.Closed;
                            abortSeq = tcb.SndNxt;
                            abortAck = tcb.RcvNxt;
                            tcb.ClearUnackedLocked();
                            tcb.ClearOooLocked();
                            shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                            SignalRxReadyLocked(tcb, ref rxCb);
                            SignalTxReadyLocked(tcb, ref txCb);
                            remove = true;
                            abortWithRst = true;
                            Interlocked.Increment(ref _halfClosedReapedCount);
                        }
                        else if (tcb.State == TcpTcbState.CloseWait &&
                                 (nowTicks - tcb.LastActivityTicks) >= closeWaitCutoff)
                        {
                            tcb.Aborted = true;
                            tcb.State = TcpTcbState.Closed;
                            abortSeq = tcb.SndNxt;
                            abortAck = tcb.RcvNxt;
                            tcb.ClearUnackedLocked();
                            tcb.ClearOooLocked();
                            shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                            SignalRxReadyLocked(tcb, ref rxCb);
                            SignalTxReadyLocked(tcb, ref txCb);
                            remove = true;
                            abortWithRst = true;
                            Interlocked.Increment(ref _halfClosedReapedCount);
                        }
                        else if ((nowTicks - tcb.LastActivityTicks) >= idleCutoff)
                        {
                            tcb.Aborted = true;
                            tcb.State = TcpTcbState.Closed;
                            abortSeq = tcb.SndNxt;
                            abortAck = tcb.RcvNxt;
                            tcb.ClearUnackedLocked();
                            tcb.ClearOooLocked();
                            shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                            SignalRxReadyLocked(tcb, ref rxCb);
                            SignalTxReadyLocked(tcb, ref txCb);
                            remove = true;
                            abortWithRst = true;
                        }
                        else
                        {
                            // Shrink idle upsized 192 KB / 512 KB / 1 MB RX rings back to 64 KB floor after 20s idle so long-lived sockets never pin LOH RAM
                            if (tcb.RxCapacity > InitialRxRingCapacity)
                            {
                                shrunkOrDetachedRing = TryShrinkIdleRxRingLocked(tcb, nowTicks);
                                if (tcb.RxCapacity > InitialRxRingCapacity)
                                {
                                    anyBulkRxFlow = true;
                                }
                            }
                            if (CanEmitFinLocked(tcb, false))
                            {
                                // Safety net: flush deferred FIN immediately once window has room
                                deferredFinPkt = FlushDeferredFinLocked(tcb, nowTicks, false);
                            }
                            else if (tcb.ClientWnd == 0)
                            {
                                // RFC 9293 §3.8.6.1 Zero-Window Persist (MUST run BEFORE UnackedTx RTO!):
                                // Always emit a real 1-byte persist probe (head.Payload[0] at SndUna when unacked data exists,
                                // or byte 0 at SndNxt-1 when UnackedTx is empty — Windows 11 tcpip.sys silently ignores 0-byte
                                // SEQ=RCV.NXT-1 ACKs during WND=0!). Back off exponentially (1s -> 2s -> 4s -> 8s -> 16s -> 30s)
                                // and never kill a live paused flow while ACKs arrive; abort ONLY after >= 120s with zero ACK
                                // response (>= 3 unanswered probes), 15 unanswered probes, or 600s continuous Win=0 without ACK advance.
                                if (tcb.ZeroWindowStartTicks == 0)
                                {
                                    tcb.ZeroWindowStartTicks = nowTicks;
                                }
                                if (tcb.ZeroWindowLastAckTicks == 0)
                                {
                                    tcb.ZeroWindowLastAckTicks = nowTicks;
                                }
                                if (tcb.ZeroWndSinceTicks == 0)
                                {
                                    tcb.ZeroWndSinceTicks = nowTicks;
                                }
                                bool unresponsiveTimedOut =
                                    tcb.ConsecutiveUnansweredZeroWndProbes >= MaxConsecutiveUnansweredZeroWndProbes ||
                                    (tcb.ConsecutiveUnansweredZeroWndProbes >= MinUnansweredZeroWndProbesForTimeout &&
                                     tcb.FirstZeroWndProbeSentTicks != 0 &&
                                     (nowTicks - tcb.FirstZeroWndProbeSentTicks) >= zeroWndUnresponsiveCutoff);
                                if ((nowTicks - tcb.ZeroWindowStartTicks) >= zeroWndZombieCutoff || unresponsiveTimedOut)
                                {
                                    tcb.Aborted = true;
                                    tcb.PendingFin = false;
                                    tcb.State = TcpTcbState.Closed;
                                    abortSeq = tcb.SndNxt;
                                    abortAck = tcb.RcvNxt;
                                    tcb.ClearUnackedLocked();
                                    tcb.ClearOooLocked();
                                    if (shrunkOrDetachedRing == null) shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                                    SignalRxReadyLocked(tcb, ref rxCb);
                                    SignalTxReadyLocked(tcb, ref txCb);
                                    remove = true;
                                    abortWithRst = true;
                                }
                                else
                                {
                                    long zeroWndProbeIntervalTicks = TimeSpan.FromMilliseconds(
                                        ComputeZeroWindowProbeIntervalMs(tcb.ConsecutiveUnansweredZeroWndProbes)).Ticks;
                                    if ((nowTicks - tcb.ZeroWndSinceTicks) >= zeroWndProbeIntervalTicks)
                                    {
                                        if (tcb.FirstZeroWndProbeSentTicks == 0)
                                        {
                                            tcb.FirstZeroWndProbeSentTicks = nowTicks;
                                        }
                                        tcb.ZeroWndSinceTicks = nowTicks;
                                        tcb.ConsecutiveUnansweredZeroWndProbes++;
                                        if (tcb.ConsecutiveUnansweredZeroWndProbes >= MaxConsecutiveUnansweredZeroWndProbes ||
                                            (tcb.ConsecutiveUnansweredZeroWndProbes >= MinUnansweredZeroWndProbesForTimeout &&
                                             (nowTicks - tcb.FirstZeroWndProbeSentTicks) >= zeroWndUnresponsiveCutoff))
                                        {
                                            tcb.Aborted = true;
                                            tcb.PendingFin = false;
                                            tcb.State = TcpTcbState.Closed;
                                            abortSeq = tcb.SndNxt;
                                            abortAck = tcb.RcvNxt;
                                            tcb.ClearUnackedLocked();
                                            tcb.ClearOooLocked();
                                            if (shrunkOrDetachedRing == null) shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                                            SignalRxReadyLocked(tcb, ref rxCb);
                                            SignalTxReadyLocked(tcb, ref txCb);
                                            remove = true;
                                            abortWithRst = true;
                                        }
                                        else
                                        {
                                            if (tcb.UnackedTx.Count > 0)
                                            {
                                                UnackedSegment head = tcb.UnackedTx.First.Value;
                                                if (!head.IsFin && head.Payload != null && head.PayloadLength > 0)
                                                {
                                                    zeroWndDataProbe = BuildZeroWindowProbePacket(tcb, head.Seq, head.Payload[head.PayloadOffset]);
                                                    Interlocked.Increment(ref _zeroWindowPersistRetransmits);
                                                }
                                                else if (head.IsFin)
                                                {
                                                    // Re-emit head FIN during win=0 persist so FIN is never stranded indefinitely
                                                    zeroWndDataProbe = BuildDataPacket(tcb, head, false);
                                                }
                                                ackSeq = unchecked(tcb.SndUna - 1u);
                                                sendZeroWndAck = true;
                                                ackAck = tcb.RcvNxt;
                                                ackWnd = ComputeAdvertisedWindowLocked(tcb);
                                            }
                                            else if (tcb.PendingFin && !tcb.LocalFinSent)
                                            {
                                                // All data already ACKed while win=0 persisted >=1s -> emit FIN so peer sees EOF
                                                deferredFinPkt = FlushDeferredFinLocked(tcb, nowTicks, true);
                                            }
                                            else
                                            {
                                                // RFC 9293 §3.8.6.1: Emit a real 1-byte probe at SndNxt-1 (strictly < RCV.NXT so
                                                // Windows 11 tcpip.sys discards the byte and replies with an ACK carrying RCV.WND).
                                                tcb.PendingAckSegments = 0;
                                                tcb.FirstUnackedRxTicks = 0;
                                                zeroWndDataProbe = BuildZeroWindowProbePacket(tcb, unchecked(tcb.SndNxt - 1u), 0);
                                                Interlocked.Increment(ref _zeroWindowPersistRetransmits);
                                            }
                                        }
                                    }
                                }
                            }
                            else if (tcb.UnackedTx.Count > 0)
                            {
                                anyUnackedTx = true;
                                if (tcb.HasRingDropFastResend)
                                {
                                    tcb.HasRingDropFastResend = false;
                                    int estDropResend = Math.Min(8, tcb.UnackedTx.Count);
                                    int maxDropResend = 8;
                                    bool lastDropWasData = false;
                                    for (var node = tcb.UnackedTx.First; node != null && maxDropResend > 0; node = node.Next)
                                    {
                                        UnackedSegment seg = node.Value;
                                        if (!seg.NeedsFastResend) continue;
                                        seg.NeedsFastResend = false;
                                        if (seg.Sacked || seg.RingDropRetries >= 16) continue;
                                        seg.RingDropRetries++;
                                        seg.SentTicks = nowTicks;
                                        seg.WasRetransmitted = true;
                                        if (retransmits == null)
                                        {
                                            retransmits = new List<PooledPacket>(estDropResend);
                                            resentSegments = new List<UnackedSegment>(estDropResend);
                                            rtoStampTicks = nowTicks;
                                        }
                                        maxDropResend--;
                                        resentSegments.Add(seg);
                                        bool setPsh = !seg.IsFin && (node.Next == null || maxDropResend == 0);
                                        retransmits.Add(BuildDataPacket(tcb, seg, setPsh));
                                        lastDropWasData = !seg.IsFin;
                                    }
                                    if (maxDropResend == 0)
                                    {
                                        foreach (var remSeg in tcb.UnackedTx)
                                        {
                                            if (remSeg.NeedsFastResend) { tcb.HasRingDropFastResend = true; break; }
                                        }
                                    }
                                    if (lastDropWasData && retransmits != null && retransmits.Count > 0)
                                    {
                                        SetPshFlagOnLastPacket(retransmits[retransmits.Count - 1]);
                                    }
                                }
                                UnackedSegment head = tcb.UnackedTx.First.Value;
                                int maxShift = head.IsFin ? FinRtoMaxShift : DataRtoMaxShift;
                                int maxRtoMs = head.IsFin ? MaxFinRtoMs : MaxDataRtoMs;
                                int baseRtoMs = Math.Max(BaseRtoMs, Math.Min(maxRtoMs, tcb.RtoMs));
                                long rtoMs = Math.Min((long)maxRtoMs, (long)baseRtoMs << Math.Min(head.RetransmitCount, maxShift));
                                long rtoTicks = rtoMs * TimeSpan.TicksPerMillisecond;
                                if (retransmits == null && head.SentTicks > 0 && (nowTicks - head.SentTicks) >= rtoTicks)
                                {
                                    if (head.RetransmitCount >= 12)
                                    {
                                        tcb.Aborted = true;
                                        tcb.PendingFin = false;
                                        tcb.State = TcpTcbState.Closed;
                                        abortSeq = tcb.SndNxt;
                                        abortAck = tcb.RcvNxt;
                                        tcb.ClearUnackedLocked();
                                        tcb.ClearOooLocked();
                                        if (shrunkOrDetachedRing == null) shrunkOrDetachedRing = tcb.DetachRxRingLocked();
                                        SignalRxReadyLocked(tcb, ref rxCb);
                                        SignalTxReadyLocked(tcb, ref txCb);
                                        remove = true;
                                        abortWithRst = true;
                                    }
                                    else
                                    {
                                        tcb.InFastRecovery = false;
                                        tcb.PendingAckSegments = 0;
                                        tcb.FirstUnackedRxTicks = 0;
                                        // RFC 2018 §5 reneging safety: on a 2nd+ consecutive RTO clear all SACK bits so reneged data is resent.
                                        if (head.RetransmitCount >= 1)
                                        {
                                            foreach (var s in tcb.UnackedTx) s.Sacked = false;
                                        }
                                        int estResend = Math.Min(8, tcb.UnackedTx.Count);
                                        retransmits = new List<PooledPacket>(estResend);
                                        resentSegments = new List<UnackedSegment>(estResend);
                                        rtoStampTicks = nowTicks;
                                        int maxResend = 8;
                                        bool lastWasData = false;
                                        for (var node = tcb.UnackedTx.First; node != null && maxResend > 0; node = node.Next)
                                        {
                                            UnackedSegment seg = node.Value;
                                            bool isHead = ReferenceEquals(seg, head);
                                            if (!isHead && seg.Sacked) continue;
                                            maxResend--;
                                            seg.SentTicks = nowTicks;
                                            seg.WasRetransmitted = true;
                                            seg.RetransmitCount++;
                                            resentSegments.Add(seg);
                                            bool setPsh = !seg.IsFin && (node.Next == null || maxResend == 0);
                                            retransmits.Add(BuildDataPacket(tcb, seg, setPsh));
                                            lastWasData = !seg.IsFin;
                                        }
                                        if (lastWasData && retransmits.Count > 0)
                                        {
                                            SetPshFlagOnLastPacket(retransmits[retransmits.Count - 1]);
                                        }
                                    }
                                }
                            }

                            if (!remove && tcb.PendingAckSegments > 0)
                            {
                                if (tcb.FirstUnackedRxTicks != 0 && (nowTicks - tcb.FirstUnackedRxTicks) >= delayedAckCutoff)
                                {
                                    tcb.PendingAckSegments = 0;
                                    tcb.FirstUnackedRxTicks = 0;
                                    if (!sendZeroWndAck && deferredFinPkt.Buffer == null && retransmits == null && zeroWndDataProbe.Buffer == null)
                                    {
                                        sendZeroWndAck = true;
                                        ackSeq = tcb.SndNxt;
                                        ackAck = tcb.RcvNxt;
                                        ackWnd = ComputeAdvertisedWindowLocked(tcb);
                                    }
                                }
                                else
                                {
                                    anyPendingDelayedAck = true;
                                }
                            }
                            if (!remove && tcb.UnackedTx.Count > 0)
                            {
                                anyUnackedTx = true;
                            }
                        }
                    }

                    if (shrunkOrDetachedRing != null)
                    {
                        ReturnRxRing(shrunkOrDetachedRing);
                    }

                    if (remove)
                    {
                        bool removedFromMap = TryRemoveFlowIfMatch(kv.Key, tcb);
                        if (abortWithRst)
                        {
                            SendControlPacket(kv.Key.ServerIp, kv.Key.ServerPort, kv.Key.ClientIp, kv.Key.ClientPort,
                                abortSeq, abortAck, (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
                        }
                        if (rxCb != null) ScheduleCallback(rxCb);
                        if (txCb != null) ScheduleCallback(txCb);
                        if (removedFromMap) tcb.ReleaseStackRef();
                        continue;
                    }

                    if (resendSynAck)
                    {
                        SendSynAck(tcb);
                    }
                    if (deferredFinPkt.Buffer != null)
                    {
                        SendAndReleasePacket(deferredFinPkt);
                    }
                    if (retransmits != null)
                    {
                        try
                        {
                            SendAndReleasePacketBatch(retransmits);
                        }
                        finally
                        {
                            if (resentSegments != null)
                            {
                                long rtoDoneTicks = NowUtcTicks();
                                if (rtoDoneTicks > rtoStampTicks)
                                {
                                    lock (tcb.Lock)
                                    {
                                        if (!tcb.Aborted && tcb.State != TcpTcbState.Closed && Volatile.Read(ref _disposed) == 0)
                                        {
                                            for (int i = 0; i < resentSegments.Count; i++)
                                            {
                                                UnackedSegment seg = resentSegments[i];
                                                if (seg.SentTicks == rtoStampTicks)
                                                    seg.SentTicks = rtoDoneTicks;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if (zeroWndDataProbe.Buffer != null)
                    {
                        SendAndReleasePacket(zeroWndDataProbe);
                    }
                    if (sendZeroWndAck)
                    {
                        SendControlPacket(kv.Key.ServerIp, kv.Key.ServerPort, kv.Key.ClientIp, kv.Key.ClientPort,
                            ackSeq, ackAck, PacketDesyncCodec.TcpFlagAck, ackWnd);
                    }
                }

                if (Volatile.Read(ref _disposed) == 0 && !_flows.IsEmpty)
                {
                    int desiredPeriod = anyPendingDelayedAck
                        ? SweepDelayedAckIntervalMs
                        : (anyUnackedTx ? SweepFastIntervalMs : SweepIdleFlowIntervalMs);
                    if (Volatile.Read(ref _sweepTimerPeriodMs) != desiredPeriod)
                    {
                        lock (_sweepTimerLock)
                        {
                            bool isDowngrade = desiredPeriod > _sweepTimerPeriodMs;
                            if (Volatile.Read(ref _disposed) == 0 && !_flows.IsEmpty && _sweepTimerArmed != 0 &&
                                _sweepTimerPeriodMs != desiredPeriod &&
                                (!isDowngrade || Volatile.Read(ref _sweepArmGen) == sweepGen))
                            {
                                try
                                {
                                    Timer t = _sweepTimer;
                                    if (t != null) t.Change(desiredPeriod, desiredPeriod);
                                    Volatile.Write(ref _sweepTimerPeriodMs, desiredPeriod);
                                }
                                catch { }
                            }
                        }
                    }
                }

                TrimStaleIdlePoolsPeriodic(nowTicks, anyBulkRxFlow);
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _sweepInFlight, 0);
            }
        }

        private static void UpdateRttLocked(TcpTcb tcb, long sentTicks, long nowTicks)
        {
            if (sentTicks <= 0 || nowTicks < sentTicks) return;
            double rttMs = (double)(nowTicks - sentTicks) / (double)TimeSpan.TicksPerMillisecond;
            if (rttMs < 0.1) rttMs = 0.1;
            else if (rttMs > 30000.0) rttMs = 30000.0;

            const double gMs = 10.0; // Fine clock granularity for Wintun userspace timer
            if (!tcb.HasRttSample)
            {
                tcb.HasRttSample = true;
                tcb.SrttMs = rttMs;
                tcb.RttVarMs = rttMs * 0.5;
            }
            else
            {
                double diff = Math.Abs(tcb.SrttMs - rttMs);
                tcb.RttVarMs = 0.75 * tcb.RttVarMs + 0.25 * diff;
                tcb.SrttMs = 0.875 * tcb.SrttMs + 0.125 * rttMs;
            }

            double rto = tcb.SrttMs + Math.Max(gMs, 4.0 * tcb.RttVarMs);
            if (rto < BaseRtoMs) rto = BaseRtoMs;
            else if (rto > MaxDataRtoMs) rto = MaxDataRtoMs;
            tcb.RtoMs = (int)Math.Ceiling(rto);
        }

        private static bool ParseAndApplySackBlocksLocked(TcpTcb tcb, byte[] buf, int tcpOff, int tcpHdrLen, out uint maxSackRight)
        {
            bool ignoredNew;
            return ParseAndApplySackBlocksLocked(tcb, buf, tcpOff, tcpHdrLen, out maxSackRight, out ignoredNew);
        }

        private static bool ParseAndApplySackBlocksLocked(TcpTcb tcb, byte[] buf, int tcpOff, int tcpHdrLen, out uint maxSackRight, out bool addedNewSack)
        {
            maxSackRight = tcb.SndUna;
            addedNewSack = false;
            int optEnd = tcpOff + tcpHdrLen;
            int pos = tcpOff + 20;
            if (optEnd > buf.Length) optEnd = buf.Length;

            SackBlock[] blocks = _tlsSackInBuf;
            int count = 0;
            while (pos < optEnd)
            {
                byte kind = buf[pos];
                if (kind == 0) break;
                if (kind == 1) { pos++; continue; }
                if (pos + 1 >= optEnd) break;
                int optLen = buf[pos + 1] & 0xFF;
                if (optLen < 2 || pos + optLen > optEnd) break;
                if (kind == 5 && optLen >= 10 && ((optLen - 2) % 8) == 0)
                {
                    if (blocks == null)
                    {
                        blocks = new SackBlock[4];
                        _tlsSackInBuf = blocks;
                    }
                    int n = (optLen - 2) / 8;
                    int bPos = pos + 2;
                    for (int i = 0; i < n && count < 4; i++)
                    {
                        uint left = ParsedPacket.ReadUInt32Be(buf, bPos);
                        uint right = ParsedPacket.ReadUInt32Be(buf, bPos + 4);
                        bPos += 8;
                        // Strict RFC 2018 validation: SndUna <= Left < Right <= SndNxt
                        if (SeqLessThan(left, right) && SeqLessOrEqual(tcb.SndUna, left) && SeqLessOrEqual(right, tcb.SndNxt))
                        {
                            blocks[count].Left = left;
                            blocks[count].Right = right;
                            count++;
                        }
                    }
                }
                pos += optLen;
            }

            if (count == 0)
            {
                // Still check whether previously SACKed segments exist in UnackedTx
                bool anyExistingSack = false;
                foreach (var seg in tcb.UnackedTx)
                {
                    if (seg.Sacked && !seg.IsFin)
                    {
                        uint segEnd = unchecked(seg.Seq + (uint)seg.PayloadLength);
                        if (!anyExistingSack || SeqLessThan(maxSackRight, segEnd)) maxSackRight = segEnd;
                        anyExistingSack = true;
                    }
                }
                return anyExistingSack;
            }

            bool anySacked = false;
            foreach (var seg in tcb.UnackedTx)
            {
                if (seg.IsFin || seg.PayloadLength <= 0) continue;
                uint segEnd = unchecked(seg.Seq + (uint)seg.PayloadLength);
                if (!seg.Sacked)
                {
                    for (int i = 0; i < count; i++)
                    {
                        if (SeqLessOrEqual(blocks[i].Left, seg.Seq) && SeqLessOrEqual(segEnd, blocks[i].Right))
                        {
                            seg.Sacked = true;
                            addedNewSack = true;
                            break;
                        }
                    }
                }
                if (seg.Sacked)
                {
                    if (!anySacked || SeqLessThan(maxSackRight, segEnd)) maxSackRight = segEnd;
                    anySacked = true;
                }
            }
            return anySacked;
        }

        private List<PooledPacket> BuildExtraSackHoleRetransmitsLocked(
            TcpTcb tcb, UnackedSegment skipSeg, uint maxSackRight, long nowTicks, int maxExtra)
        {
            if (maxExtra <= 0 || tcb.UnackedTx.Count <= 1) return null;
            long repaceTicks = TimeSpan.FromMilliseconds(100).Ticks;
            List<PooledPacket> extra = null;
            int added = 0;
            foreach (var seg in tcb.UnackedTx)
            {
                if (added >= maxExtra) break;
                if (ReferenceEquals(seg, skipSeg) || seg.IsFin || seg.Sacked || seg.PayloadLength <= 0) continue;
                uint segEnd = unchecked(seg.Seq + (uint)seg.PayloadLength);
                if (!SeqLessOrEqual(segEnd, maxSackRight)) break;
                if (seg.WasRetransmitted && (nowTicks - seg.SentTicks) < repaceTicks) continue;

                seg.SentTicks = nowTicks;
                seg.WasRetransmitted = true;
                if (extra == null) extra = new List<PooledPacket>(maxExtra);
                extra.Add(BuildDataPacket(tcb, seg, false));
                Interlocked.Increment(ref _fastRetransmits);
                added++;
            }
            return extra;
        }

        private static SackBlocks4 BuildOutboundSackBlocksLocked(TcpTcb tcb)
        {
            SackBlocks4 result = default(SackBlocks4);
            int oooCount = tcb.OooList.Count;
            if (oooCount == 0) return result;

            SackSpan[] spans = _tlsSackSortBuf;
            if (spans == null || spans.Length < MaxOooSegments)
            {
                spans = new SackSpan[MaxOooSegments];
                _tlsSackSortBuf = spans;
            }

            uint rcvNxt = tcb.RcvNxt;
            int n = 0;
            for (int i = 0; i < oooCount && n < spans.Length; i++)
            {
                OutOfOrderSegment seg = tcb.OooList[i];
                if (seg == null || seg.Length <= 0) continue;
                int left = unchecked((int)(seg.Seq - rcvNxt));
                if (left <= 0) continue;
                long rightLong = (long)left + seg.Length;
                if (rightLong <= left || rightLong > int.MaxValue) continue;
                int right = (int)rightLong;

                // Insertion sort ascending by Left (wraparound-safe relative int offsets)
                int insertAt = n;
                while (insertAt > 0 && spans[insertAt - 1].Left > left)
                {
                    spans[insertAt] = spans[insertAt - 1];
                    insertAt--;
                }
                spans[insertAt].Left = left;
                spans[insertAt].Right = right;
                n++;
            }
            if (n == 0) return result;

            // Merge overlapping/adjacent ranges and keep up to 4 blocks
            int mergedCount = 0;
            int curL = spans[0].Left;
            int curR = spans[0].Right;
            for (int i = 1; i <= n; i++)
            {
                if (i < n && spans[i].Left <= curR)
                {
                    if (spans[i].Right > curR) curR = spans[i].Right;
                    continue;
                }
                uint bL = unchecked(rcvNxt + (uint)curL);
                uint bR = unchecked(rcvNxt + (uint)curR);
                if (mergedCount == 0) { result.L0 = bL; result.R0 = bR; }
                else if (mergedCount == 1) { result.L1 = bL; result.R1 = bR; }
                else if (mergedCount == 2) { result.L2 = bL; result.R2 = bR; }
                else if (mergedCount == 3) { result.L3 = bL; result.R3 = bR; }
                mergedCount++;
                if (mergedCount >= 4 || i >= n) break;
                curL = spans[i].Left;
                curR = spans[i].Right;
            }
            result.Count = mergedCount;
            return result;
        }

        private static void PruneAckedSegmentsLocked(TcpTcb tcb, uint ack, long nowTicks)
        {
            bool anyRetransmitted = false;
            long sampleSentTicks = 0;
            while (tcb.UnackedTx.Count > 0)
            {
                UnackedSegment head = tcb.UnackedTx.First.Value;
                uint segLen = head.IsFin ? 1u : (uint)head.PayloadLength;
                uint segEnd = unchecked(head.Seq + segLen);
                if (SeqLessOrEqual(segEnd, ack))
                {
                    tcb.UnackedTx.RemoveFirst();
                    if (head.WasRetransmitted || head.RetransmitCount > 0)
                    {
                        anyRetransmitted = true;
                    }
                    else if (!head.IsFin && head.SentTicks > 0 && sampleSentTicks == 0)
                    {
                        sampleSentTicks = head.SentTicks;
                    }
                    if (!head.IsFin && head.PayloadLength > 0)
                    {
                        tcb.UnackedBytes = Math.Max(0, tcb.UnackedBytes - head.PayloadLength);
                    }
                    if (head.PayloadPooled && head.Payload != null)
                    {
                        ReturnSegmentSlab(head.Payload);
                        head.Payload = null;
                        head.PayloadPooled = false;
                    }
                }
                else if (!head.IsFin && head.Payload != null && head.PayloadLength > 0 && SeqLessThan(head.Seq, ack) && SeqLessThan(ack, segEnd))
                {
                    // Partial ACK inside head segment: zero-allocation offset advance so UnackedBytes & retransmits stay exact!
                    int ackedPrefix = unchecked((int)(ack - head.Seq));
                    int remaining = head.PayloadLength - ackedPrefix;
                    if (ackedPrefix > 0 && remaining > 0)
                    {
                        head.PayloadOffset += ackedPrefix;
                        head.PayloadLength = remaining;
                        head.Seq = ack;
                        head.RetransmitCount = 0;
                        head.WasRetransmitted = false;
                        head.Sacked = false;
                        tcb.UnackedBytes = Math.Max(0, tcb.UnackedBytes - ackedPrefix);
                    }
                    break;
                }
                else
                {
                    break;
                }
            }
            // RFC 6298 / Karn's algorithm: update SRTT/RTTVAR strictly when no ACKed segment was retransmitted
            if (!anyRetransmitted && sampleSentTicks > 0)
            {
                UpdateRttLocked(tcb, sampleSentTicks, nowTicks);
            }
            if (tcb.UnackedTx.Count == 0)
            {
                tcb.UnackedBytes = 0;
            }
        }

        private static ushort ComputeAdvertisedWindowLocked(TcpTcb tcb)
        {
            if (tcb.RxRing == null || tcb.RxCapacity <= 0)
            {
                tcb.LastAdvertisedFree = 0;
                return 0;
            }
            int free = Math.Max(0, tcb.RxCapacity - tcb.RxCount);
            int scaled = free >> tcb.OurWsShift;
            if (scaled > 65535) scaled = 65535;
            tcb.LastAdvertisedFree = scaled << tcb.OurWsShift;
            return (ushort)scaled;
        }

        private void SendSynAck(TcpTcb tcb)
        {
            bool includeWs;
            bool includeSack;
            uint seq, ack;
            ushort wnd;
            int advMss = EffectiveMss;
            lock (tcb.Lock)
            {
                includeWs = (tcb.ClientWsShift >= 0);
                includeSack = tcb.SackPermitted;
                seq = tcb.ServerIsn;
                ack = tcb.RcvNxt;
                int free = Math.Max(0, tcb.RxCapacity - tcb.RxCount);
                // RFC 7323 §2.2: Window field in SYN-ACK itself is NEVER scaled
                wnd = (ushort)Math.Min(65535, free);
                tcb.LastAdvertisedFree = wnd;
                if (tcb.SynAckRetries == 0)
                {
                    tcb.SynAckSentTicks = NowUtcTicks();
                }
                else
                {
                    tcb.SynAckSentTicks = 0; // Karn's rule
                }
            }

            int optLen = 4 + (includeWs ? 4 : 0) + (includeSack ? 4 : 0);
            int tcpHdrLen = 20 + optLen;
            int totalLen = 20 + tcpHdrLen;
            byte[] pkt = new byte[totalLen];

            pkt[0] = 0x45;
            PacketDesyncCodec.WriteUInt16Be(pkt, 2, (ushort)totalLen);
            PacketDesyncCodec.WriteUInt16Be(pkt, 4, (ushort)(tcb.Key.ClientPort ^ 0x5151));
            pkt[6] = 0x40;
            pkt[8] = 64;
            pkt[9] = 6;
            PacketDesyncCodec.WriteUInt32Be(pkt, 12, tcb.Key.ServerIp);
            PacketDesyncCodec.WriteUInt32Be(pkt, 16, tcb.Key.ClientIp);

            PacketDesyncCodec.WriteUInt16Be(pkt, 20, tcb.Key.ServerPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 22, tcb.Key.ClientPort);
            PacketDesyncCodec.WriteUInt32Be(pkt, 24, seq);
            PacketDesyncCodec.WriteUInt32Be(pkt, 28, ack);
            pkt[32] = (byte)((tcpHdrLen / 4) << 4);
            pkt[33] = (byte)(PacketDesyncCodec.TcpFlagSyn | PacketDesyncCodec.TcpFlagAck);
            PacketDesyncCodec.WriteUInt16Be(pkt, 34, wnd);

            // MSS clamped to interface MTU - 40 (e.g. 1360 on Wintun MTU=1400, 1460 on default 1500)
            int optPos = 40;
            pkt[optPos++] = 2; pkt[optPos++] = 4;
            PacketDesyncCodec.WriteUInt16Be(pkt, optPos, (ushort)advMss);
            optPos += 2;
            if (includeWs)
            {
                // NOP + Window Scale = ServerWindowShift (8 -> up to 16 MB advertised window)
                pkt[optPos++] = 1;
                pkt[optPos++] = 3; pkt[optPos++] = 3; pkt[optPos++] = ServerWindowShift;
            }
            if (includeSack)
            {
                // NOP + NOP + SACK-Permitted (RFC 2018 kind 4, len 2)
                pkt[optPos++] = 1; pkt[optPos++] = 1;
                pkt[optPos++] = 4; pkt[optPos++] = 2;
            }

            PacketDesyncCodec.UpdateChecksums(pkt, totalLen);
            WriteSafe(pkt, totalLen);
        }

        private void SendAckWithSack(uint srcIp, ushort srcPort, uint dstIp, ushort dstPort,
            uint seq, uint ack, ushort window, SackBlocks4 sack)
        {
            int count = sack.Count;
            if (count <= 0)
            {
                SendControlPacket(srcIp, srcPort, dstIp, dstPort, seq, ack, PacketDesyncCodec.TcpFlagAck, window);
                return;
            }
            if (count > 4) count = 4;
            int sackOptLen = 2 + count * 8;
            int optLen = 2 + sackOptLen; // 2 NOPs + SACK option (4-byte aligned)
            int tcpHdrLen = 20 + optLen;
            int totalLen = 20 + tcpHdrLen;
            byte[] pkt = _tlsCtlScratch;
            if (pkt == null || pkt.Length < totalLen)
            {
                pkt = new byte[96];
                _tlsCtlScratch = pkt;
            }
            pkt[0] = 0x45;
            pkt[1] = 0;
            PacketDesyncCodec.WriteUInt16Be(pkt, 2, (ushort)totalLen);
            PacketDesyncCodec.WriteUInt16Be(pkt, 4, (ushort)(dstPort ^ 0x4321));
            pkt[6] = 0x40;
            pkt[7] = 0;
            pkt[8] = 64;
            pkt[9] = 6;
            PacketDesyncCodec.WriteUInt32Be(pkt, 12, srcIp);
            PacketDesyncCodec.WriteUInt32Be(pkt, 16, dstIp);

            PacketDesyncCodec.WriteUInt16Be(pkt, 20, srcPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 22, dstPort);
            PacketDesyncCodec.WriteUInt32Be(pkt, 24, seq);
            PacketDesyncCodec.WriteUInt32Be(pkt, 28, ack);
            pkt[32] = (byte)((tcpHdrLen / 4) << 4);
            pkt[33] = PacketDesyncCodec.TcpFlagAck;
            PacketDesyncCodec.WriteUInt16Be(pkt, 34, window);
            pkt[38] = 0;
            pkt[39] = 0;

            int optPos = 40;
            pkt[optPos++] = 1; // NOP
            pkt[optPos++] = 1; // NOP
            pkt[optPos++] = 5; // SACK (RFC 2018)
            pkt[optPos++] = (byte)sackOptLen;
            if (count >= 1) { PacketDesyncCodec.WriteUInt32Be(pkt, optPos, sack.L0); PacketDesyncCodec.WriteUInt32Be(pkt, optPos + 4, sack.R0); optPos += 8; }
            if (count >= 2) { PacketDesyncCodec.WriteUInt32Be(pkt, optPos, sack.L1); PacketDesyncCodec.WriteUInt32Be(pkt, optPos + 4, sack.R1); optPos += 8; }
            if (count >= 3) { PacketDesyncCodec.WriteUInt32Be(pkt, optPos, sack.L2); PacketDesyncCodec.WriteUInt32Be(pkt, optPos + 4, sack.R2); optPos += 8; }
            if (count >= 4) { PacketDesyncCodec.WriteUInt32Be(pkt, optPos, sack.L3); PacketDesyncCodec.WriteUInt32Be(pkt, optPos + 4, sack.R3); }

            PacketDesyncCodec.UpdateChecksums(pkt, totalLen);
            WriteSafe(pkt, totalLen);
        }

        private void SendControlPacket(uint srcIp, ushort srcPort, uint dstIp, ushort dstPort,
            uint seq, uint ack, byte flags, ushort window)
        {
            const int totalLen = 40;
            // Zero-alloc [ThreadStatic] 96B ACK/RST/SACK scratch buffer: lock-free & GC-free on RxLoop!
            byte[] pkt = _tlsCtlScratch;
            if (pkt == null || pkt.Length < 96)
            {
                pkt = new byte[96];
                _tlsCtlScratch = pkt;
            }
            pkt[0] = 0x45;
            pkt[1] = 0;
            PacketDesyncCodec.WriteUInt16Be(pkt, 2, totalLen);
            PacketDesyncCodec.WriteUInt16Be(pkt, 4, (ushort)(dstPort ^ 0x4321));
            pkt[6] = 0x40;
            pkt[7] = 0;
            pkt[8] = 64;
            pkt[9] = 6;
            PacketDesyncCodec.WriteUInt32Be(pkt, 12, srcIp);
            PacketDesyncCodec.WriteUInt32Be(pkt, 16, dstIp);

            PacketDesyncCodec.WriteUInt16Be(pkt, 20, srcPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 22, dstPort);
            PacketDesyncCodec.WriteUInt32Be(pkt, 24, seq);
            PacketDesyncCodec.WriteUInt32Be(pkt, 28, ack);
            pkt[32] = 0x50;
            pkt[33] = flags;
            PacketDesyncCodec.WriteUInt16Be(pkt, 34, window);
            pkt[38] = 0;
            pkt[39] = 0;

            PacketDesyncCodec.UpdateChecksums(pkt, totalLen);
            WriteSafe(pkt, totalLen);
        }

        internal static void SetPshFlagOnPacketBuffer(byte[] buf, int len)
        {
            if (buf == null || len <= 40) return;
            if ((buf[33] & PacketDesyncCodec.TcpFlagPsh) != 0) return;
            buf[33] |= PacketDesyncCodec.TcpFlagPsh;
            PacketDesyncCodec.UpdateChecksums(buf, len);
        }

        private static void SetPshFlagOnLastPacket(PooledPacket pkt)
        {
            SetPshFlagOnPacketBuffer(pkt.Buffer, pkt.Length);
        }

        private static PooledPacket BuildRawDataPacket(
            TcpFlowKey key, uint seq, uint ack, ushort advWnd,
            byte[] payload, int payloadOffset, int payloadLen, bool psh)
        {
            int totalLen = 40 + payloadLen;
            byte[] pkt = RentSegmentSlab(totalLen);
            pkt[0] = 0x45;
            pkt[1] = 0;
            PacketDesyncCodec.WriteUInt16Be(pkt, 2, (ushort)totalLen);
            PacketDesyncCodec.WriteUInt16Be(pkt, 4, (ushort)((seq ^ key.ClientPort) & 0xFFFF));
            pkt[6] = 0x40;
            pkt[7] = 0;
            pkt[8] = 64;
            pkt[9] = 6;
            PacketDesyncCodec.WriteUInt32Be(pkt, 12, key.ServerIp);
            PacketDesyncCodec.WriteUInt32Be(pkt, 16, key.ClientIp);

            PacketDesyncCodec.WriteUInt16Be(pkt, 20, key.ServerPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 22, key.ClientPort);
            PacketDesyncCodec.WriteUInt32Be(pkt, 24, seq);
            PacketDesyncCodec.WriteUInt32Be(pkt, 28, ack);
            pkt[32] = 0x50;
            byte flags = PacketDesyncCodec.TcpFlagAck;
            if (psh && payloadLen > 0) flags |= PacketDesyncCodec.TcpFlagPsh;
            pkt[33] = flags;
            PacketDesyncCodec.WriteUInt16Be(pkt, 34, advWnd);
            pkt[38] = 0;
            pkt[39] = 0;

            if (payloadLen > 0)
            {
                Buffer.BlockCopy(payload, payloadOffset, pkt, 40, payloadLen);
            }
            PacketDesyncCodec.UpdateChecksums(pkt, totalLen);
            return new PooledPacket { Buffer = pkt, Length = totalLen, Pooled = (pkt.Length == SegmentSlabSize) };
        }

        private PooledPacket BuildDataPacket(TcpTcb tcb, UnackedSegment seg, bool psh = false)
        {
            int payloadLen = (!seg.IsFin && seg.Payload != null) ? seg.PayloadLength : 0;
            int totalLen = 40 + payloadLen;
            byte[] pkt = RentSegmentSlab(totalLen);
            pkt[0] = 0x45;
            pkt[1] = 0;
            PacketDesyncCodec.WriteUInt16Be(pkt, 2, (ushort)totalLen);
            PacketDesyncCodec.WriteUInt16Be(pkt, 4, (ushort)((seg.Seq ^ tcb.Key.ClientPort) & 0xFFFF));
            pkt[6] = 0x40;
            pkt[7] = 0;
            pkt[8] = 64;
            pkt[9] = 6;
            PacketDesyncCodec.WriteUInt32Be(pkt, 12, tcb.Key.ServerIp);
            PacketDesyncCodec.WriteUInt32Be(pkt, 16, tcb.Key.ClientIp);

            PacketDesyncCodec.WriteUInt16Be(pkt, 20, tcb.Key.ServerPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 22, tcb.Key.ClientPort);
            PacketDesyncCodec.WriteUInt32Be(pkt, 24, seg.Seq);
            PacketDesyncCodec.WriteUInt32Be(pkt, 28, tcb.RcvNxt);
            pkt[32] = 0x50;
            byte flags = PacketDesyncCodec.TcpFlagAck;
            if (seg.IsFin) flags |= PacketDesyncCodec.TcpFlagFin;
            else if (psh && payloadLen > 0) flags |= PacketDesyncCodec.TcpFlagPsh;
            pkt[33] = flags;
            PacketDesyncCodec.WriteUInt16Be(pkt, 34, ComputeAdvertisedWindowLocked(tcb));
            pkt[38] = 0;
            pkt[39] = 0;

            if (payloadLen > 0)
            {
                Buffer.BlockCopy(seg.Payload, seg.PayloadOffset, pkt, 40, payloadLen);
            }
            PacketDesyncCodec.UpdateChecksums(pkt, totalLen);
            return new PooledPacket { Buffer = pkt, Length = totalLen, Pooled = (pkt.Length == SegmentSlabSize) };
        }

        private PooledPacket BuildZeroWindowProbePacket(TcpTcb tcb, uint seq, byte probeByte)
        {
            const int totalLen = 41;
            byte[] pkt = RentSegmentSlab(totalLen);
            pkt[0] = 0x45;
            pkt[1] = 0;
            PacketDesyncCodec.WriteUInt16Be(pkt, 2, totalLen);
            PacketDesyncCodec.WriteUInt16Be(pkt, 4, (ushort)((seq ^ tcb.Key.ClientPort) & 0xFFFF));
            pkt[6] = 0x40;
            pkt[7] = 0;
            pkt[8] = 64;
            pkt[9] = 6;
            PacketDesyncCodec.WriteUInt32Be(pkt, 12, tcb.Key.ServerIp);
            PacketDesyncCodec.WriteUInt32Be(pkt, 16, tcb.Key.ClientIp);

            PacketDesyncCodec.WriteUInt16Be(pkt, 20, tcb.Key.ServerPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 22, tcb.Key.ClientPort);
            PacketDesyncCodec.WriteUInt32Be(pkt, 24, seq);
            PacketDesyncCodec.WriteUInt32Be(pkt, 28, tcb.RcvNxt);
            pkt[32] = 0x50;
            pkt[33] = PacketDesyncCodec.TcpFlagAck;
            PacketDesyncCodec.WriteUInt16Be(pkt, 34, ComputeAdvertisedWindowLocked(tcb));
            pkt[38] = 0;
            pkt[39] = 0;
            pkt[40] = probeByte;

            PacketDesyncCodec.UpdateChecksums(pkt, totalLen);
            return new PooledPacket { Buffer = pkt, Length = totalLen, Pooled = (pkt.Length == SegmentSlabSize) };
        }

        private void SendAndReleasePacket(PooledPacket pkt)
        {
            if (pkt.Buffer == null || pkt.Length <= 0) return;
            try
            {
                WriteSafe(pkt.Buffer, pkt.Length);
            }
            finally
            {
                if (pkt.Pooled)
                {
                    ReturnSegmentSlab(pkt.Buffer);
                }
            }
        }

        private static void ReleasePacketBatchOnly(List<PooledPacket> packets)
        {
            if (packets == null) return;
            for (int i = 0; i < packets.Count; i++)
            {
                PooledPacket p = packets[i];
                if (p.Pooled && p.Buffer != null)
                {
                    ReturnSegmentSlab(p.Buffer);
                }
            }
        }

        private void SendAndReleasePacketBatch(List<PooledPacket> packets)
        {
            if (packets == null || packets.Count == 0) return;
            int count = packets.Count;
            Action<byte[][], int[], int> batchWriter = _writePacketBatch;
            try
            {
                if (batchWriter != null && count > 1)
                {
                    byte[][] bufs = _tlsBatchBufs;
                    int[] lens = _tlsBatchLens;
                    if (bufs == null || bufs.Length < count)
                    {
                        int cap = Math.Max(128, count);
                        bufs = new byte[cap][];
                        lens = new int[cap];
                        _tlsBatchBufs = bufs;
                        _tlsBatchLens = lens;
                    }
                    int valid = 0;
                    for (int i = 0; i < count; i++)
                    {
                        PooledPacket p = packets[i];
                        if (p.Buffer != null && p.Length > 0)
                        {
                            bufs[valid] = p.Buffer;
                            lens[valid] = p.Length;
                            valid++;
                        }
                    }
                    if (valid > 0)
                    {
                        Interlocked.Increment(ref _batchedTxCalls);
                        try { batchWriter(bufs, lens, valid); } catch { }
                        Array.Clear(bufs, 0, valid);
                    }
                }
                else
                {
                    for (int i = 0; i < count; i++)
                    {
                        PooledPacket p = packets[i];
                        if (p.Buffer != null && p.Length > 0)
                        {
                            WriteSafe(p.Buffer, p.Length);
                        }
                    }
                }
            }
            finally
            {
                for (int i = 0; i < count; i++)
                {
                    PooledPacket p = packets[i];
                    if (p.Pooled && p.Buffer != null)
                    {
                        ReturnSegmentSlab(p.Buffer);
                    }
                }
            }
        }

        /// <summary>
        /// Surfaces Wintun ring-full drop feedback from WritePacketsBatchToTun / WritePacketToTun so the affected flow
        /// immediately schedules a fast retransmit on the next 20ms sweep instead of stalling on 62.7s exponential RTO.
        /// Must be called while pkt is still valid (before buffer recycle) and without holding _tunBulkLock/_tunSendLock.
        /// </summary>
        internal void NotifyTunPacketDropped(byte[] pkt, int len)
        {
            if (Volatile.Read(ref _disposed) != 0 || pkt == null || len < 40) return;
            if ((pkt[0] >> 4) != 4 || pkt[9] != 6) return;
            int ihl = (pkt[0] & 0x0F) * 4;
            if (ihl < 20 || len < ihl + 20) return;

            // Inbound packets emitted by UserspaceTcpStack have Server as IP/Port source and Client (TUN) as destination.
            uint serverIp = ParsedPacket.ReadUInt32Be(pkt, 12);
            uint clientIp = ParsedPacket.ReadUInt32Be(pkt, 16);
            ushort serverPort = (ushort)((pkt[ihl] << 8) | pkt[ihl + 1]);
            ushort clientPort = (ushort)((pkt[ihl + 2] << 8) | pkt[ihl + 3]);
            uint seq = ParsedPacket.ReadUInt32Be(pkt, ihl + 4);

            TcpFlowKey key = new TcpFlowKey(clientIp, clientPort, serverIp, serverPort);
            TcpTcb tcb;
            if (!_flows.TryGetValue(key, out tcb) || tcb == null) return;

            bool marked = false;
            lock (tcb.Lock)
            {
                if (tcb.Aborted || tcb.State == TcpTcbState.Closed || tcb.UnackedTx.Count == 0)
                    return;
                for (var node = tcb.UnackedTx.First; node != null; node = node.Next)
                {
                    UnackedSegment seg = node.Value;
                    if (seg.Seq == seq)
                    {
                        if (seg.RingDropRetries < 16)
                        {
                            seg.NeedsFastResend = true;
                            tcb.HasRingDropFastResend = true;
                            marked = true;
                        }
                        break;
                    }
                }
            }
            if (marked)
            {
                Interlocked.Increment(ref _ringDropFastRetransmits);
                EnsureSweepTimerArmed(fastRto: true);
            }
        }

        private void WriteSafe(byte[] pkt, int len)
        {
            try { _writePacket(pkt, len); } catch { }
        }

        private static void ParseSynOptions(byte[] buf, int tcpOff, int tcpHdrLen, out int mss, out int wsShift, out bool sackPermitted)
        {
            mss = DefaultMss;
            wsShift = -1;
            sackPermitted = false;
            int optEnd = tcpOff + tcpHdrLen;
            int pos = tcpOff + 20;
            while (pos < optEnd && pos < buf.Length)
            {
                byte kind = buf[pos];
                if (kind == 0) break;
                if (kind == 1) { pos++; continue; }
                if (pos + 1 >= optEnd || pos + 1 >= buf.Length) break;
                int optLen = buf[pos + 1] & 0xFF;
                if (optLen < 2 || pos + optLen > optEnd || pos + optLen > buf.Length) break;
                if (kind == 2 && optLen == 4)
                {
                    int val = ParsedPacket.ReadUInt16Be(buf, pos + 2);
                    if (val >= 536 && val <= DefaultMss) mss = val;
                }
                else if (kind == 3 && optLen == 3)
                {
                    wsShift = Math.Min(14, buf[pos + 2] & 0xFF);
                }
                else if (kind == 4 && optLen == 2)
                {
                    sackPermitted = true;
                }
                pos += optLen;
            }
        }

        private uint NextIsn(ushort salt)
        {
            uint v = unchecked((uint)Interlocked.Add(ref _isnSeed, unchecked((int)0x9E3779B9u)));
            return unchecked(v ^ ((uint)salt << 16) ^ 0x4E500001u);
        }

        private static bool SeqInAckRange(uint una, uint ack, uint nxt)
        {
            return unchecked((int)(ack - una)) > 0 && unchecked((int)(nxt - ack)) >= 0;
        }

        private static bool SeqLessThan(uint a, uint b)
        {
            return unchecked((int)(a - b)) < 0;
        }

        private static bool SeqLessOrEqual(uint a, uint b)
        {
            return unchecked((int)(a - b)) <= 0;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            lock (_sweepTimerLock)
            {
                Volatile.Write(ref _sweepTimerPeriodMs, Timeout.Infinite);
                Volatile.Write(ref _sweepTimerArmed, 0);
                try { if (_sweepTimer != null) _sweepTimer.Dispose(); } catch { }
            }
            foreach (var kv in _flows)
            {
                TcpTcb tcb = kv.Value;
                byte[] detachedRing = null;
                Action rxCb = null;
                Action txCb = null;
                lock (tcb.Lock)
                {
                    tcb.Aborted = true;
                    tcb.State = TcpTcbState.Closed;
                    tcb.ClearUnackedLocked();
                    tcb.ClearOooLocked();
                    detachedRing = tcb.DetachRxRingLocked();
                    SignalRxReadyLocked(tcb, ref rxCb);
                    SignalTxReadyLocked(tcb, ref txCb);
                }
                if (detachedRing != null) ReturnRxRing(detachedRing);
                if (rxCb != null) ScheduleCallback(rxCb);
                if (txCb != null) ScheduleCallback(txCb);
                tcb.ReleaseStackRef();
            }
            _flows.Clear();
            TrimIdleRxRingPool(2);
            TrimSegmentSlabPool(32);
        }
    }
}
