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
    /// Compact RFC 793 IPv4 userspace TCP endpoint for Wintun Split-Tunnel:
    /// - Instant TCP RST+ACK for stale pre-launch sockets (srcIp != tunIp)
    /// - Full SYN MSS + Window Scale parsing/negotiation, 512 KB Rx ring, 256 KB unacked Tx cap
    /// - 3-dup-ACK fast retransmit + single 150ms sweep RTO/FIN/TimeWait/zero-window-probe timer
    /// - Injectable packet sink and accept callback for deterministic in-memory self-tests.
    /// </summary>
    public sealed class UserspaceTcpStack : IDisposable
    {
        private const int MaxFlows = 1024;
        private const int RxRingCapacity = 524288;    // 512 KB per flow
        private const int MaxUnackedBytes = 262144;   // 256 KB in-flight per flow
        private const int MaxTxBurstBytes = 32768;    // 32 KB per burst (~24 segments) to prevent Wintun ring overflow
        private const int MaxOooSegments = 16;
        private const int DefaultMss = 1460;
        private const int ServerWindowShift = 6;      // 512 KB >> 6 = 8192
        private const int IdleTimeoutMinutes = 45;

        internal sealed class UnackedSegment
        {
            public uint Seq;
            public byte[] Payload; // null/empty if pure FIN
            public bool IsFin;
            public long SentTicks;
            public int RetransmitCount;
        }

        internal sealed class OutOfOrderSegment
        {
            public uint Seq;
            public byte[] Data;
        }

        private const int MaxPooledRxRings = 24;
        private static readonly ConcurrentStack<byte[]> _rxRingPool = new ConcurrentStack<byte[]>();
        private static long _leasedRxRings;

        public static long LeasedRxRingCount => Math.Max(0, Interlocked.Read(ref _leasedRxRings));

        private static byte[] RentRxRing()
        {
            byte[] ring;
            return _rxRingPool.TryPop(out ring) ? ring : new byte[RxRingCapacity];
        }

        private static void ReturnRxRing(byte[] ring)
        {
            if (ring != null && ring.Length == RxRingCapacity && _rxRingPool.Count < MaxPooledRxRings)
            {
                _rxRingPool.Push(ring);
            }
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
            public uint ClientWnd = 65535;
            public int DupAckCount;

            public byte[] RxRing;
            public int RxHead;
            public int RxTail;
            public int RxCount;
            public int LastAdvertisedFree = RxRingCapacity;
            public bool RemoteFinQueued;
            public uint RemoteFinSeq;
            public bool RemoteFinProcessed;
            public bool Aborted;
            public bool LocalFinSent;

            public readonly List<OutOfOrderSegment> OooList = new List<OutOfOrderSegment>(8);
            public readonly LinkedList<UnackedSegment> UnackedTx = new LinkedList<UnackedSegment>();
            public int UnackedBytes;

            public long CreatedTicks;
            public long LastActivityTicks;
            public long StateTimestampTicks;
            public long ZeroWndSinceTicks;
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
                StateTimestampTicks = nowTicks;
                RxRing = RentRxRing();
                Interlocked.Increment(ref _leasedRxRings);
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
                    Interlocked.Exchange(ref ResourcesDisposed, 1);
                    byte[] ring = Interlocked.Exchange(ref RxRing, null);
                    if (ring != null)
                    {
                        Interlocked.Decrement(ref _leasedRxRings);
                        ReturnRxRing(ring);
                    }
                    try { RxReady.Dispose(); } catch { }
                    try { TxReady.Dispose(); } catch { }
                }
            }
        }

        private readonly uint _tunIpHostOrder;
        private readonly Action<byte[], int> _writePacket;
        private readonly Action<TunTcpStream, uint, ushort> _onAccepted;
        private readonly Action<string> _log;
        private int _maxMtu = 1500;
        private readonly ConcurrentDictionary<TcpFlowKey, TcpTcb> _flows = new ConcurrentDictionary<TcpFlowKey, TcpTcb>();
        private readonly Timer _sweepTimer;
        private int _sweepTimerArmed;
        private int _sweepInFlight;
        private readonly byte[] _ctlScratch = new byte[80];
        private readonly object _ctlLock = new object();
        private int _isnSeed = Environment.TickCount ^ 0x4E505431;
        private int _disposed;

        private static void SafeSetEvent(ManualResetEventSlim evt)
        {
            if (evt == null) return;
            try { evt.Set(); } catch (ObjectDisposedException) { } catch { }
        }

        private static void SafeResetEvent(ManualResetEventSlim evt)
        {
            if (evt == null) return;
            try { evt.Reset(); } catch (ObjectDisposedException) { } catch { }
        }

        private static void TrimIdleRxRingPool(int maxRetain)
        {
            byte[] dropped;
            while (_rxRingPool.Count > maxRetain && _rxRingPool.TryPop(out dropped)) { }
        }

        public int ActiveFlowCount => _flows.Count;
        internal bool IsSweepTimerArmedForTest => Volatile.Read(ref _sweepTimerArmed) != 0;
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
            int interfaceMtu = 1500)
        {
            _tunIpHostOrder = tunIpHostOrder;
            _writePacket = writePacketToTun ?? throw new ArgumentNullException(nameof(writePacketToTun));
            _onAccepted = onConnectionAccepted ?? throw new ArgumentNullException(nameof(onConnectionAccepted));
            _log = logger;
            SetInterfaceMtu(interfaceMtu);
            EnsureThreadPoolHeadroom();
            // v6.4 idle-zero: stay parked (Timeout.Infinite) until the first active flow arrives!
            _sweepTimer = new Timer(_ => { try { SweepFlows(); } catch { } }, null, Timeout.Infinite, Timeout.Infinite);
        }

        private void EnsureSweepTimerArmed()
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            if (Interlocked.CompareExchange(ref _sweepTimerArmed, 1, 0) == 0)
            {
                try { _sweepTimer?.Change(150, 150); }
                catch { Interlocked.Exchange(ref _sweepTimerArmed, 0); }
            }
        }

        private static void EnsureThreadPoolHeadroom()
        {
            try
            {
                int targetMin = Math.Max(64, Math.Min(128, Environment.ProcessorCount * 16));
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
                        SendSynAck(oldTcb);
                        return;
                    }
                    RemoveAndAbortFlow(key, oldTcb, false);
                }

                if (_flows.Count >= MaxFlows)
                {
                    SendControlPacket(pkt.IPv4DstAddr, pkt.DstPort, pkt.IPv4SrcAddr, pkt.SrcPort,
                        0u, unchecked(pkt.TcpSeq + 1u),
                        (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
                    return;
                }

                int peerMss, clientWsShift;
                ParseSynOptions(buf, pkt.L4Offset, pkt.L4HeaderLength, out peerMss, out clientWsShift);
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
                // RFC 7323 §2.2: SYN window field itself is NEVER scaled (scaling starts on post-SYN ACK segments)
                tcb.ClientWnd = rawWnd;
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
            byte[] fastRetransmitPkt = null;
            bool sendAckNow = false;
            uint ackSeqToSend = 0, ackAckToSend = 0;
            ushort ackWndToSend = 0;
            bool removeFlowNow = false;

            lock (existing.Lock)
            {
                existing.LastActivityTicks = nowTicks;

                if (isRst)
                {
                    existing.Aborted = true;
                    existing.State = TcpTcbState.Closed;
                    existing.RxReady.Set();
                    existing.TxReady.Set();
                    removeFlowNow = true;
                }
                else
                {
                    if (isAck)
                    {
                        ushort rawWnd = ParsedPacket.ReadUInt16Be(buf, pkt.L4Offset + 14);
                        uint prevClientWnd = existing.ClientWnd;
                        uint newClientWnd = existing.ClientWsShift >= 0 ? ((uint)rawWnd << existing.ClientWsShift) : rawWnd;
                        existing.ClientWnd = newClientWnd;
                        if (newClientWnd > 0)
                        {
                            if (prevClientWnd == 0 && existing.UnackedTx.Count > 0)
                            {
                                // Refresh SentTicks on zero-window reopen so an old unpaused MSE stream does not fire a spurious RTO
                                existing.UnackedTx.First.Value.SentTicks = nowTicks;
                            }
                            existing.ZeroWndSinceTicks = 0;
                            existing.TxReady.Set();
                        }
                        else if (existing.ZeroWndSinceTicks == 0)
                        {
                            existing.ZeroWndSinceTicks = nowTicks;
                        }

                        if (existing.State == TcpTcbState.SynReceived)
                        {
                            if (pkt.TcpAck == existing.SndNxt)
                            {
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
                            PruneAckedSegmentsLocked(existing, pkt.TcpAck);
                            existing.TxReady.Set();

                            if (existing.State == TcpTcbState.FinWait1 && existing.LocalFinSent && existing.SndUna == existing.SndNxt)
                            {
                                existing.State = TcpTcbState.FinWait2;
                                existing.StateTimestampTicks = nowTicks;
                            }
                            else if (existing.State == TcpTcbState.LastAck && existing.SndUna == existing.SndNxt)
                            {
                                existing.State = TcpTcbState.Closed;
                                removeFlowNow = true;
                            }
                        }
                        else if (pkt.TcpAck == existing.SndUna && pkt.PayloadLength == 0 && !isFin && existing.UnackedTx.Count > 0)
                        {
                            // RFC 5681 §2: Pure Window-Update ACKs (newClientWnd != prevClientWnd) are NEVER duplicate ACKs!
                            if (newClientWnd == prevClientWnd)
                            {
                                existing.DupAckCount++;
                                if (existing.DupAckCount >= 3 && (existing.DupAckCount % 3 == 0))
                                {
                                    UnackedSegment headSeg = existing.UnackedTx.First.Value;
                                    // Never increment RTO RetransmitCount on FastRetransmit (peer is alive and ACKing!);
                                    // 100ms pacing avoids flooding the same segment during a high-BDP OOO dup-ACK train.
                                    if (existing.DupAckCount == 3 ||
                                        (nowTicks - headSeg.SentTicks) >= TimeSpan.FromMilliseconds(100).Ticks)
                                    {
                                        headSeg.SentTicks = nowTicks;
                                        fastRetransmitPkt = BuildDataPacketBytes(existing, headSeg);
                                    }
                                }
                            }
                            else
                            {
                                existing.DupAckCount = 0;
                            }
                        }
                    }

                    if (pkt.PayloadLength > 0 && existing.State != TcpTcbState.Closed && !existing.Aborted)
                    {
                        int accepted = IngestInboundDataLocked(existing, buf, pkt.PayloadOffset, pkt.PayloadLength, pkt.TcpSeq);
                        if (accepted > 0)
                        {
                            existing.RxReady.Set();
                        }
                        sendAckNow = true;
                    }

                    if (isFin && existing.State != TcpTcbState.Closed && !existing.Aborted)
                    {
                        uint finSeq = unchecked(pkt.TcpSeq + (uint)pkt.PayloadLength);
                        if (!existing.RemoteFinQueued)
                        {
                            existing.RemoteFinQueued = true;
                            existing.RemoteFinSeq = finSeq;
                        }
                        sendAckNow = true;
                    }

                    if (existing.RemoteFinQueued && !existing.RemoteFinProcessed && existing.RcvNxt == existing.RemoteFinSeq)
                    {
                        existing.RemoteFinProcessed = true;
                        existing.RcvNxt = unchecked(existing.RcvNxt + 1u);
                        existing.RxReady.Set();
                        sendAckNow = true;
                        if (existing.State == TcpTcbState.Established)
                        {
                            existing.State = TcpTcbState.CloseWait;
                            existing.StateTimestampTicks = nowTicks;
                        }
                        else if (existing.State == TcpTcbState.FinWait1 || existing.State == TcpTcbState.FinWait2)
                        {
                            existing.State = TcpTcbState.TimeWait;
                            existing.StateTimestampTicks = nowTicks;
                        }
                    }

                    if (sendAckNow)
                    {
                        ackSeqToSend = existing.SndNxt;
                        ackAckToSend = existing.RcvNxt;
                        ackWndToSend = ComputeAdvertisedWindowLocked(existing);
                    }
                }
            }

            if (removeFlowNow)
            {
                TcpTcb removed;
                if (_flows.TryRemove(key, out removed) && removed != null)
                {
                    removed.ReleaseStackRef();
                }
            }
            if (fastRetransmitPkt != null)
            {
                WriteSafe(fastRetransmitPkt, fastRetransmitPkt.Length);
            }
            if (sendAckNow)
            {
                SendControlPacket(key.ServerIp, key.ServerPort, key.ClientIp, key.ClientPort,
                    ackSeqToSend, ackAckToSend, PacketDesyncCodec.TcpFlagAck, ackWndToSend);
            }
            if (dispatchAccepted)
            {
                EnsureThreadPoolHeadroom();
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

        private int IngestInboundDataLocked(TcpTcb tcb, byte[] buf, int payloadOff, int payloadLen, uint seq)
        {
            int diff = unchecked((int)(seq - tcb.RcvNxt));
            int totalAccepted = 0;

            if (diff == 0)
            {
                int avail = RxRingCapacity - tcb.RxCount;
                int take = Math.Min(avail, payloadLen);
                if (take > 0)
                {
                    WriteToRingLocked(tcb, buf, payloadOff, take);
                    tcb.RcvNxt = unchecked(tcb.RcvNxt + (uint)take);
                    totalAccepted += take;
                    totalAccepted += DrainOooSegmentsLocked(tcb);
                }
            }
            else if (diff < 0)
            {
                int overlap = diff + payloadLen;
                if (overlap > 0)
                {
                    int skip = -diff;
                    int avail = RxRingCapacity - tcb.RxCount;
                    int take = Math.Min(avail, overlap);
                    if (take > 0)
                    {
                        WriteToRingLocked(tcb, buf, payloadOff + skip, take);
                        tcb.RcvNxt = unchecked(tcb.RcvNxt + (uint)take);
                        totalAccepted += take;
                        totalAccepted += DrainOooSegmentsLocked(tcb);
                    }
                }
            }
            else if (diff > 0 && diff < RxRingCapacity && tcb.OooList.Count < MaxOooSegments)
            {
                bool dup = false;
                for (int i = 0; i < tcb.OooList.Count; i++)
                {
                    if (tcb.OooList[i].Seq == seq) { dup = true; break; }
                }
                if (!dup)
                {
                    byte[] copy = new byte[payloadLen];
                    Buffer.BlockCopy(buf, payloadOff, copy, 0, payloadLen);
                    tcb.OooList.Add(new OutOfOrderSegment { Seq = seq, Data = copy });
                }
            }

            return totalAccepted;
        }

        private int DrainOooSegmentsLocked(TcpTcb tcb)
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
                        int rem = diff + seg.Data.Length;
                        if (rem > 0)
                        {
                            int avail = RxRingCapacity - tcb.RxCount;
                            int take = Math.Min(avail, rem);
                            if (take > 0)
                            {
                                WriteToRingLocked(tcb, seg.Data, -diff, take);
                                tcb.RcvNxt = unchecked(tcb.RcvNxt + (uint)take);
                                drained += take;
                                if (take == rem)
                                {
                                    tcb.OooList.RemoveAt(i);
                                    progressed = true;
                                }
                            }
                        }
                        else
                        {
                            tcb.OooList.RemoveAt(i);
                            progressed = true;
                        }
                    }
                }
            }
            return drained;
        }

        private static void WriteToRingLocked(TcpTcb tcb, byte[] src, int srcOff, int count)
        {
            byte[] ring = tcb.RxRing;
            if (ring == null || count <= 0) return;
            int first = Math.Min(count, RxRingCapacity - tcb.RxTail);
            Buffer.BlockCopy(src, srcOff, ring, tcb.RxTail, first);
            int second = count - first;
            if (second > 0)
            {
                Buffer.BlockCopy(src, srcOff + first, ring, 0, second);
            }
            tcb.RxTail = (tcb.RxTail + count) % RxRingCapacity;
            tcb.RxCount += count;
        }

        private static int ReadFromRingLocked(TcpTcb tcb, byte[] dst, int dstOff, int maxCount)
        {
            byte[] ring = tcb.RxRing;
            if (ring == null) return 0;
            int take = Math.Min(maxCount, tcb.RxCount);
            if (take <= 0) return 0;
            int first = Math.Min(take, RxRingCapacity - tcb.RxHead);
            Buffer.BlockCopy(ring, tcb.RxHead, dst, dstOff, first);
            int second = take - first;
            if (second > 0)
            {
                Buffer.BlockCopy(ring, 0, dst, dstOff + first, second);
            }
            tcb.RxHead = (tcb.RxHead + take) % RxRingCapacity;
            tcb.RxCount -= take;
            return take;
        }

        internal int ReadFromTcb(TcpTcb tcb, byte[] dst, int offset, int count, int timeoutMs)
        {
            long deadlineTicks = timeoutMs > 0 ? DateTime.UtcNow.AddMilliseconds(timeoutMs).Ticks : 0;
            while (true)
            {
                ushort sendAckWnd = 0;
                uint seq = 0, ack = 0;
                bool sendWindowUpdate = false;
                int read = 0;

                lock (tcb.Lock)
                {
                    if (tcb.RxCount > 0)
                    {
                        read = ReadFromRingLocked(tcb, dst, offset, count);
                        tcb.LastActivityTicks = DateTime.UtcNow.Ticks;
                        if (tcb.RxCount == 0 && !tcb.RemoteFinProcessed && !tcb.Aborted)
                        {
                            tcb.RxReady.Reset();
                        }
                        int freeNow = Math.Max(0, RxRingCapacity - tcb.RxCount);
                        int lastAdv = tcb.LastAdvertisedFree;
                        if ((lastAdv < 32768 && freeNow >= 65536) || (freeNow - lastAdv >= 65536))
                        {
                            sendWindowUpdate = true;
                            seq = tcb.SndNxt;
                            ack = tcb.RcvNxt;
                            sendAckWnd = ComputeAdvertisedWindowLocked(tcb);
                        }
                    }
                }

                if (sendWindowUpdate)
                {
                    SendControlPacket(tcb.Key.ServerIp, tcb.Key.ServerPort, tcb.Key.ClientIp, tcb.Key.ClientPort,
                        seq, ack, PacketDesyncCodec.TcpFlagAck, sendAckWnd);
                }
                if (read > 0) return read;

                lock (tcb.Lock)
                {
                    if (tcb.RxCount > 0) continue;

                    if (tcb.RemoteFinProcessed)
                        return 0;
                    if (tcb.Aborted || tcb.State == TcpTcbState.Closed || Volatile.Read(ref _disposed) != 0)
                        throw new IOException("Connection reset by peer");

                    tcb.RxReady.Reset();
                }

                int waitSlice = 500;
                if (deadlineTicks > 0)
                {
                    long remMs = (deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond;
                    if (remMs <= 0)
                        throw new IOException("Read timed out", new SocketException((int)SocketError.TimedOut));
                    waitSlice = (int)Math.Min(500, remMs);
                }

                try { tcb.RxReady.Wait(waitSlice); } catch { }
            }
        }

        internal void WriteToTcb(TcpTcb tcb, byte[] src, int offset, int count, int timeoutMs)
        {
            int written = 0;
            long deadlineTicks = timeoutMs > 0 ? DateTime.UtcNow.AddMilliseconds(timeoutMs).Ticks : 0;

            while (written < count)
            {
                List<byte[]> packetsToSend = null;
                lock (tcb.Lock)
                {
                    if (tcb.Aborted || tcb.LocalFinSent || tcb.State == TcpTcbState.Closed || Volatile.Read(ref _disposed) != 0)
                        throw new IOException("TCP connection closed");

                    int seqInFlight = Math.Max(0, unchecked((int)(tcb.SndNxt - tcb.SndUna)));
                    int inFlight = Math.Max(tcb.UnackedBytes, seqInFlight);
                    long winSpace = (long)tcb.ClientWnd - inFlight;
                    int canQueue = MaxUnackedBytes - inFlight;
                    int budget = (int)Math.Min(MaxTxBurstBytes, Math.Min(count - written, Math.Min(Math.Max(0, winSpace), Math.Max(0, canQueue))));

                    if (budget > 0)
                    {
                        tcb.ZeroWndSinceTicks = 0;
                        int mss = Math.Max(536, Math.Min(tcb.PeerMss, EffectiveMss));
                        packetsToSend = new List<byte[]>(Math.Max(1, (budget / mss) + 1));
                        long nowTicks = NowUtcTicks();
                        tcb.LastActivityTicks = nowTicks;

                        int end = written + budget;
                        while (written < end)
                        {
                            int chunkLen = Math.Min(mss, end - written);
                            byte[] copy = new byte[chunkLen];
                            Buffer.BlockCopy(src, offset + written, copy, 0, chunkLen);

                            var seg = new UnackedSegment
                            {
                                Seq = tcb.SndNxt,
                                Payload = copy,
                                IsFin = false,
                                SentTicks = nowTicks,
                                RetransmitCount = 0
                            };
                            tcb.SndNxt = unchecked(tcb.SndNxt + (uint)chunkLen);
                            tcb.UnackedTx.AddLast(seg);
                            tcb.UnackedBytes += chunkLen;
                            written += chunkLen;

                            bool isLast = (written >= count) || (written >= end);
                            packetsToSend.Add(BuildDataPacketBytes(tcb, seg, isLast));
                        }
                    }
                    else
                    {
                        if (tcb.ClientWnd == 0 && tcb.ZeroWndSinceTicks == 0)
                        {
                            tcb.ZeroWndSinceTicks = NowUtcTicks();
                        }
                        tcb.TxReady.Reset();
                    }
                }

                if (packetsToSend != null)
                {
                    for (int i = 0; i < packetsToSend.Count; i++)
                    {
                        WriteSafe(packetsToSend[i], packetsToSend[i].Length);
                    }
                    continue;
                }

                int waitSlice = 250;
                if (deadlineTicks > 0)
                {
                    long remMs = (deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond;
                    if (remMs <= 0)
                        throw new IOException("Write timed out", new SocketException((int)SocketError.TimedOut));
                    waitSlice = (int)Math.Min(250, remMs);
                }

                try { tcb.TxReady.Wait(waitSlice); } catch { }
            }
        }

        internal void CloseTcbGracefully(TcpTcb tcb)
        {
            byte[] finPkt = null;
            lock (tcb.Lock)
            {
                if (tcb.Aborted || tcb.LocalFinSent || tcb.State == TcpTcbState.Closed)
                    return;

                tcb.LocalFinSent = true;
                long nowTicks = DateTime.UtcNow.Ticks;
                tcb.LastActivityTicks = nowTicks;
                tcb.StateTimestampTicks = nowTicks;

                var finSeg = new UnackedSegment
                {
                    Seq = tcb.SndNxt,
                    Payload = null,
                    IsFin = true,
                    SentTicks = nowTicks,
                    RetransmitCount = 0
                };
                tcb.SndNxt = unchecked(tcb.SndNxt + 1u);
                tcb.UnackedTx.AddLast(finSeg);
                tcb.State = (tcb.State == TcpTcbState.CloseWait) ? TcpTcbState.LastAck : TcpTcbState.FinWait1;
                finPkt = BuildDataPacketBytes(tcb, finSeg, false);
                tcb.RxReady.Set();
                tcb.TxReady.Set();
            }

            if (finPkt != null)
            {
                WriteSafe(finPkt, finPkt.Length);
            }
        }

        internal void AbortTcb(TcpTcb tcb, bool sendRst)
        {
            RemoveAndAbortFlow(tcb.Key, tcb, sendRst);
        }

        private void RemoveAndAbortFlow(TcpFlowKey key, TcpTcb tcb, bool sendRst)
        {
            TcpTcb removed;
            _flows.TryRemove(key, out removed);

            uint seq = 0, ack = 0;
            bool shouldSend = false;
            lock (tcb.Lock)
            {
                if (!tcb.Aborted)
                {
                    tcb.Aborted = true;
                    tcb.State = TcpTcbState.Closed;
                    seq = tcb.SndNxt;
                    ack = tcb.RcvNxt;
                    shouldSend = sendRst;
                    tcb.RxReady.Set();
                    tcb.TxReady.Set();
                }
            }
            if (shouldSend)
            {
                SendControlPacket(key.ServerIp, key.ServerPort, key.ClientIp, key.ClientPort,
                    seq, ack, (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
            }
            tcb.ReleaseStackRef();
        }

        internal void ExpireSynReceivedForTest()
        {
            long staleTicks = DateTime.UtcNow.AddSeconds(-10).Ticks;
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
                if (_flows.IsEmpty)
                {
                    TrimIdleRxRingPool(4);
                    if (Interlocked.CompareExchange(ref _sweepTimerArmed, 0, 1) == 1)
                    {
                        try { _sweepTimer?.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                        if (!_flows.IsEmpty) EnsureSweepTimerArmed();
                    }
                    return;
                }
                long nowTicks = NowUtcTicks();
                long timeWaitCutoff = TimeSpan.FromSeconds(2).Ticks;
                long idleCutoff = TimeSpan.FromMinutes(IdleTimeoutMinutes).Ticks;
                long zeroWndCutoff = TimeSpan.FromMilliseconds(500).Ticks;

                foreach (var kv in _flows)
                {
                    TcpTcb tcb = kv.Value;
                    bool remove = false;
                    bool abortWithRst = false;
                    bool resendSynAck = false;
                    bool sendZeroWndAck = false;
                    uint ackSeq = 0, ackAck = 0, abortSeq = 0, abortAck = 0;
                    ushort ackWnd = 0;
                    List<byte[]> retransmits = null;

                    lock (tcb.Lock)
                    {
                        if (tcb.State == TcpTcbState.Closed)
                        {
                            remove = true;
                        }
                        else if (tcb.State == TcpTcbState.TimeWait && (nowTicks - tcb.StateTimestampTicks) >= timeWaitCutoff)
                        {
                            tcb.State = TcpTcbState.Closed;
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
                                    SafeSetEvent(tcb.RxReady);
                                    SafeSetEvent(tcb.TxReady);
                                    remove = true;
                                }
                                else
                                {
                                    tcb.StateTimestampTicks = nowTicks;
                                    resendSynAck = true;
                                }
                            }
                        }
                        else if ((nowTicks - tcb.LastActivityTicks) >= idleCutoff)
                        {
                            tcb.Aborted = true;
                            tcb.State = TcpTcbState.Closed;
                            abortSeq = tcb.SndNxt;
                            abortAck = tcb.RcvNxt;
                            SafeSetEvent(tcb.RxReady);
                            SafeSetEvent(tcb.TxReady);
                            remove = true;
                            abortWithRst = true;
                        }
                        else if (tcb.ClientWnd == 0)
                        {
                            // RFC 793 §3.7 Zero-Window Persist (MUST run BEFORE UnackedTx RTO!):
                            // When YouTube MSE buffer fills and Chrome advertises ClientWnd == 0 while unacked
                            // segments exist, NEVER increment RetransmitCount or RST the video flow — send a
                            // persist probe every 500ms so playback resumes instantly without F5 when window reopens!
                            if (tcb.ZeroWndSinceTicks == 0)
                            {
                                tcb.ZeroWndSinceTicks = nowTicks;
                            }
                            else if ((nowTicks - tcb.ZeroWndSinceTicks) >= zeroWndCutoff)
                            {
                                tcb.ZeroWndSinceTicks = nowTicks;
                                tcb.LastActivityTicks = nowTicks;
                                sendZeroWndAck = true;
                                // SndUna - 1 matches peer RCV.NXT - 1 even when unacked data exists
                                ackSeq = unchecked((tcb.UnackedTx.Count > 0 ? tcb.SndUna : tcb.SndNxt) - 1u);
                                ackAck = tcb.RcvNxt;
                                ackWnd = ComputeAdvertisedWindowLocked(tcb);
                            }
                        }
                        else if (tcb.UnackedTx.Count > 0)
                        {
                            UnackedSegment head = tcb.UnackedTx.First.Value;
                            long rtoTicks = TimeSpan.FromMilliseconds(250 * (1 << Math.Min(head.RetransmitCount, 4))).Ticks;
                            if ((nowTicks - head.SentTicks) >= rtoTicks)
                            {
                                if (head.RetransmitCount >= 12)
                                {
                                    tcb.Aborted = true;
                                    tcb.State = TcpTcbState.Closed;
                                    abortSeq = tcb.SndNxt;
                                    abortAck = tcb.RcvNxt;
                                    SafeSetEvent(tcb.RxReady);
                                    SafeSetEvent(tcb.TxReady);
                                    remove = true;
                                    abortWithRst = true;
                                }
                                else
                                {
                                    retransmits = new List<byte[]>(Math.Min(8, tcb.UnackedTx.Count));
                                    int maxResend = 8;
                                    foreach (var seg in tcb.UnackedTx)
                                    {
                                        if (maxResend-- <= 0) break;
                                        seg.SentTicks = nowTicks;
                                        seg.RetransmitCount++;
                                        retransmits.Add(BuildDataPacketBytes(tcb, seg, false));
                                    }
                                }
                            }
                        }
                    }

                    if (remove)
                    {
                        TcpTcb ignored;
                        _flows.TryRemove(kv.Key, out ignored);
                        if (abortWithRst)
                        {
                            SendControlPacket(kv.Key.ServerIp, kv.Key.ServerPort, kv.Key.ClientIp, kv.Key.ClientPort,
                                abortSeq, abortAck, (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 0);
                        }
                        tcb.ReleaseStackRef();
                        continue;
                    }

                    if (resendSynAck)
                    {
                        SendSynAck(tcb);
                    }
                    if (retransmits != null)
                    {
                        for (int i = 0; i < retransmits.Count; i++)
                        {
                            WriteSafe(retransmits[i], retransmits[i].Length);
                        }
                    }
                    if (sendZeroWndAck)
                    {
                        SendControlPacket(kv.Key.ServerIp, kv.Key.ServerPort, kv.Key.ClientIp, kv.Key.ClientPort,
                            ackSeq, ackAck, PacketDesyncCodec.TcpFlagAck, ackWnd);
                    }
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _sweepInFlight, 0);
            }
        }

        private static void PruneAckedSegmentsLocked(TcpTcb tcb, uint ack)
        {
            while (tcb.UnackedTx.Count > 0)
            {
                UnackedSegment head = tcb.UnackedTx.First.Value;
                uint segLen = head.IsFin ? 1u : (uint)(head.Payload != null ? head.Payload.Length : 0);
                uint segEnd = unchecked(head.Seq + segLen);
                if (SeqLessOrEqual(segEnd, ack))
                {
                    tcb.UnackedTx.RemoveFirst();
                    if (!head.IsFin && head.Payload != null)
                    {
                        tcb.UnackedBytes = Math.Max(0, tcb.UnackedBytes - head.Payload.Length);
                    }
                }
                else if (!head.IsFin && head.Payload != null && SeqLessThan(head.Seq, ack) && SeqLessThan(ack, segEnd))
                {
                    // Partial ACK inside head segment: trim acknowledged prefix so UnackedBytes & retransmits stay exact!
                    int ackedPrefix = unchecked((int)(ack - head.Seq));
                    int remaining = head.Payload.Length - ackedPrefix;
                    if (ackedPrefix > 0 && remaining > 0)
                    {
                        byte[] tail = new byte[remaining];
                        Buffer.BlockCopy(head.Payload, ackedPrefix, tail, 0, remaining);
                        head.Payload = tail;
                        head.Seq = ack;
                        head.RetransmitCount = 0;
                        tcb.UnackedBytes = Math.Max(0, tcb.UnackedBytes - ackedPrefix);
                    }
                    break;
                }
                else
                {
                    break;
                }
            }
            if (tcb.UnackedTx.Count == 0)
            {
                tcb.UnackedBytes = 0;
            }
        }

        private static ushort ComputeAdvertisedWindowLocked(TcpTcb tcb)
        {
            int free = Math.Max(0, RxRingCapacity - tcb.RxCount);
            tcb.LastAdvertisedFree = free;
            int scaled = free >> tcb.OurWsShift;
            if (scaled > 65535) scaled = 65535;
            return (ushort)scaled;
        }

        private void SendSynAck(TcpTcb tcb)
        {
            bool includeWs;
            uint seq, ack;
            ushort wnd;
            int advMss = EffectiveMss;
            lock (tcb.Lock)
            {
                includeWs = (tcb.ClientWsShift >= 0);
                seq = tcb.ServerIsn;
                ack = tcb.RcvNxt;
                int free = Math.Max(0, RxRingCapacity - tcb.RxCount);
                tcb.LastAdvertisedFree = free;
                // RFC 7323 §2.2: Window field in SYN-ACK itself is NEVER scaled
                wnd = (ushort)Math.Min(65535, free);
            }

            int optLen = includeWs ? 8 : 4;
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
            pkt[40] = 2; pkt[41] = 4;
            PacketDesyncCodec.WriteUInt16Be(pkt, 42, (ushort)advMss);
            if (includeWs)
            {
                // NOP + Window Scale = 6
                pkt[44] = 1;
                pkt[45] = 3; pkt[46] = 3; pkt[47] = ServerWindowShift;
            }

            PacketDesyncCodec.UpdateChecksums(pkt, totalLen);
            WriteSafe(pkt, totalLen);
        }

        private void SendControlPacket(uint srcIp, ushort srcPort, uint dstIp, ushort dstPort,
            uint seq, uint ack, byte flags, ushort window)
        {
            const int totalLen = 40;
            lock (_ctlLock)
            {
                Array.Clear(_ctlScratch, 0, totalLen);
                _ctlScratch[0] = 0x45;
                PacketDesyncCodec.WriteUInt16Be(_ctlScratch, 2, totalLen);
                PacketDesyncCodec.WriteUInt16Be(_ctlScratch, 4, (ushort)(dstPort ^ 0x4321));
                _ctlScratch[6] = 0x40;
                _ctlScratch[8] = 64;
                _ctlScratch[9] = 6;
                PacketDesyncCodec.WriteUInt32Be(_ctlScratch, 12, srcIp);
                PacketDesyncCodec.WriteUInt32Be(_ctlScratch, 16, dstIp);

                PacketDesyncCodec.WriteUInt16Be(_ctlScratch, 20, srcPort);
                PacketDesyncCodec.WriteUInt16Be(_ctlScratch, 22, dstPort);
                PacketDesyncCodec.WriteUInt32Be(_ctlScratch, 24, seq);
                PacketDesyncCodec.WriteUInt32Be(_ctlScratch, 28, ack);
                _ctlScratch[32] = 0x50;
                _ctlScratch[33] = flags;
                PacketDesyncCodec.WriteUInt16Be(_ctlScratch, 34, window);

                PacketDesyncCodec.UpdateChecksums(_ctlScratch, totalLen);
                WriteSafe(_ctlScratch, totalLen);
            }
        }

        private byte[] BuildDataPacketBytes(TcpTcb tcb, UnackedSegment seg, bool psh = false)
        {
            int payloadLen = seg.Payload != null ? seg.Payload.Length : 0;
            int totalLen = 40 + payloadLen;
            byte[] pkt = new byte[totalLen];
            pkt[0] = 0x45;
            PacketDesyncCodec.WriteUInt16Be(pkt, 2, (ushort)totalLen);
            PacketDesyncCodec.WriteUInt16Be(pkt, 4, (ushort)((seg.Seq ^ tcb.Key.ClientPort) & 0xFFFF));
            pkt[6] = 0x40;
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

            if (payloadLen > 0)
            {
                Buffer.BlockCopy(seg.Payload, 0, pkt, 40, payloadLen);
            }
            PacketDesyncCodec.UpdateChecksums(pkt, totalLen);
            return pkt;
        }

        private void WriteSafe(byte[] pkt, int len)
        {
            try { _writePacket(pkt, len); } catch { }
        }

        private static void ParseSynOptions(byte[] buf, int tcpOff, int tcpHdrLen, out int mss, out int wsShift)
        {
            mss = DefaultMss;
            wsShift = -1;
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
            try { _sweepTimer?.Dispose(); } catch { }
            foreach (var kv in _flows)
            {
                TcpTcb tcb = kv.Value;
                lock (tcb.Lock)
                {
                    tcb.Aborted = true;
                    tcb.State = TcpTcbState.Closed;
                    SafeSetEvent(tcb.RxReady);
                    SafeSetEvent(tcb.TxReady);
                }
                tcb.ReleaseStackRef();
            }
            _flows.Clear();
            TrimIdleRxRingPool(4);
        }
    }
}
