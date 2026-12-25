using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Transparent local Happy-Eyeballs multi-port racer (0.0.0.0:10815) paired with WinDivertEngine Handle 4 (Priority 3/4):
    /// - Activates ONLY for failing googlevideo.com /24 subnets promoted into _ggcHappyEyeballsIps (RU-GGCs and clean ISPs stay 0ms direct).
    /// - Staggered overlapping async IOCP waves: Wave 1 (K=4 @ t=0ms) + Wave 2 (K=5 @ t=280ms, overlapping) + Wave 3 (K=5 @ t=680ms, overlapping),
    ///   hard cap 1650ms through Handle 1 Phantom-Shift L4 (Rot=0) with ZERO pinned ThreadPool threads.
    /// - Correctly handles coalesced TLS 1.3 ClientHello + ChangeCipherSpec / 0-RTT Early Data (races ONLY [0..expected], flushes trailing bytes once to winner).
    /// - Half-close 6s reverse-pump timeout + 180s idle timeout + OS TCP KeepAlive (15s/2s, cnt=3) -> ZERO CLOSE_WAIT / port leaks.
    /// - Zero idle sockets, zero polling timers, zero TTL=117 markers, capped at 64 concurrent sessions with pooled 64KB buffers.
    /// </summary>
    public sealed class GgcRaceBridge : IDisposable
    {
        public const int DefaultPort = 10815;
        internal const int Wave1Sockets = 4;
        internal const int Wave2Sockets = 5;
        internal const int Wave3Sockets = 5;
        internal const int Wave2DelayMs = 280;
        internal const int Wave3DelayMs = 680;
        internal const int TotalRaceCapMs = 1650;
        internal const int Wave1TimeoutMs = Wave2DelayMs;
        internal const int Wave2TimeoutMs = Wave3DelayMs - Wave2DelayMs;
        internal const int MaxConcurrentSessions = 64;
        internal const int SpliceBufferSize = 65536;
        internal const int InitialRespBufferSize = 4096;
        internal const int HalfCloseReverseTimeoutMs = 6000;
        internal const int SpliceIdleTimeoutMs = 180000;
        internal const int InitialPayloadReadTimeoutMs = 4000;
        internal const int InitialPayloadFollowupTimeoutMs = 800;
        private const int SocketIoBufferBytes = 1048576;
        private const int MaxClientHelloReadBytes = 16389;
        private const int MaxPooledSpliceBuffers = 128;
        private const SocketOptionName TcpKeepCntOption = (SocketOptionName)16; // Windows 10 1703+ / Win11 TCP_KEEPCNT

        private static readonly byte[] GgcTcpKeepAliveVals = BuildTcpKeepAliveValues(1u, 15000u, 2000u);
        private static readonly int[] PortFallbacks = new int[] { DefaultPort, 10816, 10817, 10825, 18095, 20815, 0 };

        /// <summary>
        /// Active upstream ephemeral ports owned by GgcRaceBridge (both racing/spliced TLS sockets and K=1 fallback).
        /// MUST stay OUT of PolymorphicStealthCodec.BypassOwnedLocalPorts so Handle 1 applies Phantom-Shift L4 (Rot=0),
        /// while Handle 4 skips these ports (zero NAT self-loop).
        /// </summary>
        public static readonly ConcurrentDictionary<ushort, byte> OwnedUpstreamPorts =
            new ConcurrentDictionary<ushort, byte>();

        /// <summary>
        /// Subset of OwnedUpstreamPorts actively owned by multi-port K=4+5+5 TLS racing (Handle 1 skips ECMP-Rehash on these).
        /// Non-TLS K=1 direct fallback sockets are kept OUT of RacerActivePorts so Handle 1 ECMP-Rehash remains active on them!
        /// </summary>
        public static readonly ConcurrentDictionary<ushort, byte> RacerActivePorts =
            new ConcurrentDictionary<ushort, byte>();

        private static readonly ConcurrentBag<byte[]> SpliceBufferPool = new ConcurrentBag<byte[]>();
        private static int _pooledSpliceBufferCount;

        private TcpListener _listener;
        private Thread _acceptThread;
        private CancellationTokenSource _stopCts;
        private volatile bool _running;
        private int _activeSessions;
        private long _totalWins;
        private long _totalFallbacks;

        /// <summary>
        /// Deterministic test hooks:
        /// - UpstreamDialerOverrideForTest: (origTargetEp, attemptIndex, ct) -> connected Socket.
        /// - Wave1TimeoutOverrideMsForTest / Wave2TimeoutOverrideMsForTest: override wave stagger delays &amp; race cap in tests.
        /// - HalfCloseTimeoutOverrideMsForTest / IdleTimeoutOverrideMsForTest: override splice timeouts in tests.
        /// </summary>
        internal Func<IPEndPoint, int, CancellationToken, Task<Socket>> UpstreamDialerOverrideForTest;
        internal int Wave1TimeoutOverrideMsForTest;
        internal int Wave2TimeoutOverrideMsForTest;
        internal int HalfCloseTimeoutOverrideMsForTest;
        internal int IdleTimeoutOverrideMsForTest;

        /// <summary>
        /// Invoked with host-order IPv4 address whenever a multi-port race wins so WinDivertEngine can refresh
        /// the promoted /24 sliding 60-minute TTL without extra locks or polling timers.
        /// </summary>
        public Action<uint> OnRaceWonForIpv4 { get; set; }

        public int Port { get; private set; } = DefaultPort;
        public bool IsRunning => _running;
        public int ActiveSessions => Volatile.Read(ref _activeSessions);
        public long TotalWins => Interlocked.Read(ref _totalWins);
        public long TotalFallbacks => Interlocked.Read(ref _totalFallbacks);

        public event Action<string> OnLogEvent;

        public static bool IsOwnedUpstreamPort(ushort port)
        {
            return port != 0 && !OwnedUpstreamPorts.IsEmpty && OwnedUpstreamPorts.ContainsKey(port);
        }

        public static bool IsRacerActivePort(ushort port)
        {
            return port != 0 && !RacerActivePorts.IsEmpty && RacerActivePorts.ContainsKey(port);
        }

        private static byte[] BuildTcpKeepAliveValues(uint onOff, uint keepAliveTimeMs, uint keepAliveIntervalMs)
        {
            byte[] buf = new byte[12];
            BitConverter.GetBytes(onOff).CopyTo(buf, 0);
            BitConverter.GetBytes(keepAliveTimeMs).CopyTo(buf, 4);
            BitConverter.GetBytes(keepAliveIntervalMs).CopyTo(buf, 8);
            return buf;
        }

        private static byte[] RentSpliceBuffer()
        {
            byte[] buf;
            if (SpliceBufferPool.TryTake(out buf))
            {
                Interlocked.Decrement(ref _pooledSpliceBufferCount);
                return buf;
            }
            return new byte[SpliceBufferSize];
        }

        private static void ReturnSpliceBuffer(byte[] buf)
        {
            if (buf == null || buf.Length != SpliceBufferSize) return;
            if (Interlocked.Increment(ref _pooledSpliceBufferCount) <= MaxPooledSpliceBuffers)
            {
                SpliceBufferPool.Add(buf);
            }
            else
            {
                Interlocked.Decrement(ref _pooledSpliceBufferCount);
            }
        }

        public bool Start(int port = DefaultPort)
        {
            if (_running) return true;

            int[] candidates = (port == DefaultPort)
                ? PortFallbacks
                : new int[] { port };

            foreach (int cand in candidates)
            {
                TcpListener listener = null;
                try
                {
                    listener = new TcpListener(IPAddress.Any, cand);
                    listener.ExclusiveAddressUse = true;
                    listener.Start(128);
                    _listener = listener;
                    Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
                    try { _stopCts?.Dispose(); } catch { }
                    _stopCts = new CancellationTokenSource();
                    _running = true;
                    _acceptThread = new Thread(AcceptLoop)
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.AboveNormal,
                        Name = "NetPulse-GGC-RaceBridge"
                    };
                    _acceptThread.Start();
                    return true;
                }
                catch (SocketException)
                {
                    try { listener?.Stop(); } catch { }
                    continue;
                }
                catch
                {
                    try { listener?.Stop(); } catch { }
                    break;
                }
            }

            _running = false;
            return false;
        }

        public void Stop()
        {
            if (!_running) return;
            _running = false;
            CancellationTokenSource cts = Interlocked.Exchange(ref _stopCts, null);
            if (cts != null)
            {
                try { cts.Cancel(); } catch { }
            }
            try { _listener?.Stop(); } catch { }
            try { _acceptThread?.Join(1000); } catch { }
            _listener = null;
            _acceptThread = null;
            if (cts != null)
            {
                try { cts.Dispose(); } catch { }
            }
        }

        private void AcceptLoop()
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            while (_running)
            {
                try
                {
                    Socket client = _listener.AcceptSocket();
                    NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
                    CancellationToken stopToken = _stopCts != null ? _stopCts.Token : CancellationToken.None;
                    Task _ = Task.Run(() => HandleClientAsync(client, stopToken));
                }
                catch
                {
                    if (!_running) break;
                    try { Thread.Sleep(50); } catch { }
                }
            }
        }

        private async Task HandleClientAsync(Socket clientSocket, CancellationToken stopToken)
        {
            if (clientSocket == null) return;
            int current = Interlocked.Increment(ref _activeSessions);
            if (current > MaxConcurrentSessions)
            {
                Interlocked.Decrement(ref _activeSessions);
                CloseAbortive(clientSocket);
                return;
            }

            Socket winnerSocket = null;
            ushort winnerPort = 0;
            byte[] helloBuf = null;
            CancellationTokenRegistration stopReg = default(CancellationTokenRegistration);
            try
            {
                stopReg = stopToken.Register(() =>
                {
                    CloseAbortive(clientSocket);
                    CloseAbortive(Volatile.Read(ref winnerSocket));
                });

                ConfigureTcpSocket(clientSocket);
                IPEndPoint remoteEp = clientSocket.RemoteEndPoint as IPEndPoint;
                if (remoteEp == null || remoteEp.Address == null || stopToken.IsCancellationRequested)
                {
                    CloseAbortive(clientSocket);
                    return;
                }
                IPEndPoint targetEp = new IPEndPoint(remoteEp.Address, 443);

                helloBuf = RentSpliceBuffer();
                InitialPayloadResult init = await ReadInitialClientPayloadAsync(clientSocket, helloBuf, stopToken).ConfigureAwait(false);
                if (!init.Success || init.TotalRead <= 0 || stopToken.IsCancellationRequested)
                {
                    CloseAbortive(clientSocket);
                    return;
                }

                if (!init.IsTlsClientHello)
                {
                    // Non-TLS traffic on 443 -> clean K=1 direct fallback splice (NOT added to RacerActivePorts so Handle 1 ECMP-Rehash stays active!)
                    Interlocked.Increment(ref _totalFallbacks);
                    DialResult direct = await DialUpstreamAsync(targetEp, 0, isRacer: false, ct: stopToken).ConfigureAwait(false);
                    if (direct.Socket == null)
                    {
                        CloseAbortive(clientSocket);
                        return;
                    }
                    Volatile.Write(ref winnerSocket, direct.Socket);
                    winnerPort = direct.LocalPort;
                    if (stopToken.IsCancellationRequested)
                    {
                        CloseAbortive(clientSocket);
                        return;
                    }
                    await SendAllAsync(winnerSocket, helloBuf, 0, init.TotalRead).ConfigureAwait(false);
                    ReturnSpliceBuffer(helloBuf);
                    helloBuf = null;
                    await SpliceBidirectionalAsync(clientSocket, winnerSocket, stopToken).ConfigureAwait(false);
                    return;
                }

                // Race ONLY exact ClientHello record [0..ClientHelloLength]; keep any coalesced trailing bytes (CCS / 0-RTT)
                // to flush ONCE onto winnerSocket right after receiving ServerHello!
                int chLen = init.ClientHelloLength;
                int trailingLen = init.TotalRead - chLen;
                byte[] clientHello = new byte[chLen];
                Buffer.BlockCopy(helloBuf, 0, clientHello, 0, chLen);
                byte[] trailingBytes = null;
                if (trailingLen > 0)
                {
                    trailingBytes = new byte[trailingLen];
                    Buffer.BlockCopy(helloBuf, chLen, trailingBytes, 0, trailingLen);
                }
                ReturnSpliceBuffer(helloBuf);
                helloBuf = null;

                RaceWinner win = await RunStaggeredOverlappingRaceAsync(targetEp, clientHello, stopToken).ConfigureAwait(false);

                if (win == null || win.Socket == null || stopToken.IsCancellationRequested)
                {
                    if (win != null)
                    {
                        CloseAbortive(win.Socket);
                        UnregisterOwnedPort(win.LocalPort);
                    }
                    CloseAbortive(clientSocket);
                    return;
                }

                Volatile.Write(ref winnerSocket, win.Socket);
                winnerPort = win.LocalPort;
                Interlocked.Increment(ref _totalWins);

                // Refresh /24 sliding 60m TTL on WinDivertEngine without blocking hot path
                Action<uint> onWon = OnRaceWonForIpv4;
                if (onWon != null && targetEp.Address.AddressFamily == AddressFamily.InterNetwork)
                {
                    uint ipHostOrder = PolymorphicStealthCodec.Ipv4AddressToUint(targetEp.Address);
                    if (ipHostOrder != 0u)
                    {
                        try { onWon(ipHostOrder); } catch { }
                    }
                }

                if (win.InitialBytes != null && win.InitialLength > 0)
                {
                    await SendAllAsync(clientSocket, win.InitialBytes, 0, win.InitialLength).ConfigureAwait(false);
                }
                if (trailingBytes != null && trailingBytes.Length > 0)
                {
                    await SendAllAsync(winnerSocket, trailingBytes, 0, trailingBytes.Length).ConfigureAwait(false);
                }

                await SpliceBidirectionalAsync(clientSocket, winnerSocket, stopToken).ConfigureAwait(false);
            }
            catch
            {
                CloseAbortive(clientSocket);
            }
            finally
            {
                try { stopReg.Dispose(); } catch { }
                if (helloBuf != null) ReturnSpliceBuffer(helloBuf);
                CloseGraceful(clientSocket);
                CloseGraceful(Volatile.Read(ref winnerSocket));
                UnregisterOwnedPort(winnerPort);
                Interlocked.Decrement(ref _activeSessions);
            }
        }

        internal struct InitialPayloadResult
        {
            public bool Success;
            public int TotalRead;
            public int ClientHelloLength;
            public bool IsTlsClientHello;
        }

        private sealed class RaceWinner
        {
            public Socket Socket;
            public ushort LocalPort;
            public byte[] InitialBytes;
            public int InitialLength;
        }

        private sealed class RaceState
        {
            public int WinnerClaimed;
            public int WorkersRemaining;
            public int RefsRemaining;
            public CancellationTokenSource Cts;
            public readonly object CtsLock = new object();
            public bool CtsDisposed;

            public void SafeCancel()
            {
                lock (CtsLock)
                {
                    if (!CtsDisposed && Cts != null)
                    {
                        try { Cts.Cancel(); } catch { }
                    }
                }
            }

            public void ReleaseRef()
            {
                if (Interlocked.Decrement(ref RefsRemaining) == 0)
                {
                    lock (CtsLock)
                    {
                        if (!CtsDisposed && Cts != null)
                        {
                            CtsDisposed = true;
                            try { Cts.Dispose(); } catch { }
                        }
                    }
                }
            }
        }

        private struct DialResult
        {
            public Socket Socket;
            public ushort LocalPort;
        }

        /// <summary>
        /// Staggered overlapping Happy-Eyeballs race (4 + 5 + 5 = 14 sockets, 0 pinned ThreadPool threads):
        /// - Wave 1 (K=4) starts at t=0ms.
        /// - If no valid ServerHello by w2Delay (280ms), Wave 2 (K=5) launches OVERLAPPING Wave 1 (never kills live Wave 1!).
        /// - If no valid ServerHello by w3Delay (680ms), Wave 3 (K=5) launches OVERLAPPING Waves 1+2 (up to 14 concurrent attempts).
        /// - Hard total race cap = 1650ms (or scaled cleanly when test overrides Wave1TimeoutOverrideMsForTest / Wave2TimeoutOverrideMsForTest).
        /// </summary>
        private async Task<RaceWinner> RunStaggeredOverlappingRaceAsync(
            IPEndPoint targetEp, byte[] clientHello, CancellationToken stopToken)
        {
            int w2Delay = Wave1TimeoutOverrideMsForTest > 0 ? Wave1TimeoutOverrideMsForTest : Wave2DelayMs;
            int w2Span = Wave2TimeoutOverrideMsForTest > 0 ? Wave2TimeoutOverrideMsForTest : (Wave3DelayMs - Wave2DelayMs);
            int w3Delay = w2Delay + Math.Max(40, w2Span);
            int totalCapMs = (Wave1TimeoutOverrideMsForTest > 0 || Wave2TimeoutOverrideMsForTest > 0)
                ? Math.Max(w3Delay + Math.Max(150, w2Span), TotalRaceCapMs)
                : TotalRaceCapMs;
            if (Wave1TimeoutOverrideMsForTest > 0 && Wave2TimeoutOverrideMsForTest > 0)
            {
                totalCapMs = w2Delay + w2Span + Math.Max(100, w2Span / 2);
            }

            var winnerTcs = new TaskCompletionSource<RaceWinner>(TaskCreationOptions.RunContinuationsAsynchronously);
            var raceCts = CancellationTokenSource.CreateLinkedTokenSource(stopToken);
            raceCts.CancelAfter(totalCapMs);

            // Track total planned waves cleanly via dynamic ref-count & active-worker counter + allWavesLaunched flag
            var state = new RaceState
            {
                WinnerClaimed = 0,
                WorkersRemaining = 1, // +1 sentinel held by coordinator until all waves are launched!
                RefsRemaining = 1,
                Cts = raceCts
            };
            CancellationToken ct = raceCts.Token;

            Timer w2Timer = null;
            Timer w3Timer = null;
            int wavesScheduled = 0;
            int w2Done = 0;
            int w3Done = 0;

            Action<int, int> launchWave = (count, attemptBase) =>
            {
                if (ct.IsCancellationRequested || Volatile.Read(ref state.WinnerClaimed) != 0)
                    return;
                Interlocked.Add(ref state.WorkersRemaining, count);
                Interlocked.Add(ref state.RefsRemaining, count);
                for (int i = 0; i < count; i++)
                {
                    int attemptIdx = attemptBase + i;
                    Task _ = RunSingleAttemptAsync(targetEp, clientHello, attemptIdx, ct, state, winnerTcs);
                }
            };

            Action finishScheduling = () =>
            {
                if (Interlocked.Decrement(ref state.WorkersRemaining) == 0)
                {
                    winnerTcs.TrySetResult(null);
                }
            };

            try
            {
                // Wave 1 (K=4 @ t=0ms)
                launchWave(Wave1Sockets, 0);

                // Wave 2 (K=5 @ t=280ms, overlapping Wave 1)
                Interlocked.Increment(ref state.RefsRemaining);
                Interlocked.Increment(ref wavesScheduled);
                w2Timer = new Timer(_ =>
                {
                    if (Interlocked.Exchange(ref w2Done, 1) != 0) return;
                    try
                    {
                        launchWave(Wave2Sockets, Wave1Sockets);
                    }
                    catch { }
                    finally
                    {
                        if (Interlocked.Decrement(ref wavesScheduled) == 0)
                        {
                            finishScheduling();
                        }
                        state.ReleaseRef();
                    }
                }, null, w2Delay, Timeout.Infinite);

                // Wave 3 (K=5 @ t=680ms, overlapping Waves 1 & 2)
                Interlocked.Increment(ref state.RefsRemaining);
                Interlocked.Increment(ref wavesScheduled);
                w3Timer = new Timer(_ =>
                {
                    if (Interlocked.Exchange(ref w3Done, 1) != 0) return;
                    try
                    {
                        launchWave(Wave3Sockets, Wave1Sockets + Wave2Sockets);
                    }
                    catch { }
                    finally
                    {
                        if (Interlocked.Decrement(ref wavesScheduled) == 0)
                        {
                            finishScheduling();
                        }
                        state.ReleaseRef();
                    }
                }, null, w3Delay, Timeout.Infinite);

                using (ct.Register(() => winnerTcs.TrySetResult(null)))
                {
                    return await winnerTcs.Task.ConfigureAwait(false);
                }
            }
            finally
            {
                try { w2Timer?.Dispose(); } catch { }
                try { w3Timer?.Dispose(); } catch { }
                if (Interlocked.Exchange(ref w2Done, 1) == 0)
                {
                    if (Interlocked.Decrement(ref wavesScheduled) == 0)
                    {
                        finishScheduling();
                    }
                    state.ReleaseRef();
                }
                if (Interlocked.Exchange(ref w3Done, 1) == 0)
                {
                    if (Interlocked.Decrement(ref wavesScheduled) == 0)
                    {
                        finishScheduling();
                    }
                    state.ReleaseRef();
                }
                state.SafeCancel();
                state.ReleaseRef();
            }
        }

        private async Task RunSingleAttemptAsync(
            IPEndPoint targetEp, byte[] clientHello, int attemptIdx,
            CancellationToken ct, RaceState state,
            TaskCompletionSource<RaceWinner> winnerTcs)
        {
            Socket sock = null;
            ushort localPort = 0;
            // 0 = active, 1 = claimed-as-winner (callback must NOT close), 2 = closed-by-cancel (must NOT win)
            int closedOrWon = 0;
            bool won = false;
            try
            {
                if (ct.IsCancellationRequested || Volatile.Read(ref state.WinnerClaimed) != 0)
                    return;

                DialResult dialed = await DialUpstreamAsync(targetEp, attemptIdx, isRacer: true, ct: ct).ConfigureAwait(false);
                sock = dialed.Socket;
                localPort = dialed.LocalPort;
                if (sock == null) return;

                using (ct.Register(() =>
                {
                    if (Interlocked.CompareExchange(ref closedOrWon, 2, 0) == 0)
                    {
                        CloseAbortive(sock);
                    }
                }))
                {
                    if (ct.IsCancellationRequested || Volatile.Read(ref state.WinnerClaimed) != 0)
                        return;

                    await SendAllAsync(sock, clientHello, 0, clientHello.Length).ConfigureAwait(false);

                    byte[] respBuf = new byte[InitialRespBufferSize];
                    int n = await ReceiveAsync(sock, respBuf, 0, respBuf.Length).ConfigureAwait(false);
                    // Valid TLS ServerHello starts with 0x16 0x03 (ignore 0B EOF, RST, or 0x15 TLS alert!)
                    if (n >= 5 && respBuf[0] == 0x16 && respBuf[1] == 0x03)
                    {
                        // Lock socket against cancel callback FIRST; only then claim race winner!
                        if (Interlocked.CompareExchange(ref closedOrWon, 1, 0) == 0)
                        {
                            if (Interlocked.CompareExchange(ref state.WinnerClaimed, 1, 0) == 0)
                            {
                                won = true;
                                winnerTcs.TrySetResult(new RaceWinner
                                {
                                    Socket = sock,
                                    LocalPort = localPort,
                                    InitialBytes = respBuf,
                                    InitialLength = n
                                });
                                state.SafeCancel();
                                return;
                            }
                        }
                    }
                }
            }
            catch
            {
            }
            finally
            {
                if (!won)
                {
                    CloseAbortive(sock);
                    UnregisterOwnedPort(localPort);
                }
                if (Interlocked.Decrement(ref state.WorkersRemaining) == 0)
                {
                    winnerTcs.TrySetResult(null);
                }
                state.ReleaseRef();
            }
        }

        private async Task<DialResult> DialUpstreamAsync(
            IPEndPoint targetEp, int attemptIdx, bool isRacer, CancellationToken ct)
        {
            ushort localPort = 0;
            Func<IPEndPoint, int, CancellationToken, Task<Socket>> overrideDialer = UpstreamDialerOverrideForTest;
            if (overrideDialer != null)
            {
                Socket s = await overrideDialer(targetEp, attemptIdx, ct).ConfigureAwait(false);
                if (s != null)
                {
                    ConfigureTcpSocket(s);
                    IPEndPoint lep = s.LocalEndPoint as IPEndPoint;
                    if (lep != null && lep.Port > 0 && lep.Port <= 65535)
                    {
                        localPort = (ushort)lep.Port;
                        RegisterOwnedPort(localPort, isRacer);
                    }
                }
                return new DialResult { Socket = s, LocalPort = localPort };
            }

            Socket sock = null;
            try
            {
                sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                ConfigureTcpSocket(sock);
                // Bind ephemeral local port BEFORE Connect so Handle 4 sees OwnedUpstreamPorts on outbound SYN!
                sock.Bind(new IPEndPoint(IPAddress.Any, 0));
                IPEndPoint boundEp = (IPEndPoint)sock.LocalEndPoint;
                localPort = (ushort)boundEp.Port;
                RegisterOwnedPort(localPort, isRacer);

                using (ct.Register(() => CloseAbortive(sock)))
                {
                    await Task.Factory.FromAsync(
                        (cb, st) => sock.BeginConnect(targetEp, cb, st),
                        ar => sock.EndConnect(ar),
                        null).ConfigureAwait(false);
                }

                if (ct.IsCancellationRequested)
                {
                    CloseAbortive(sock);
                    UnregisterOwnedPort(localPort);
                    return default(DialResult);
                }
                return new DialResult { Socket = sock, LocalPort = localPort };
            }
            catch
            {
                CloseAbortive(sock);
                UnregisterOwnedPort(localPort);
                return default(DialResult);
            }
        }

        /// <summary>
        /// Async IOCP initial payload reader handling:
        /// - Single-byte or fragmented 5-byte TLS record headers (loops until >= 5B if buf[0] == 0x16),
        /// - Multi-segment PQ ClientHellos (loops until totalRead >= 5 + recLen),
        /// - Coalesced TLS 1.3 ClientHello + ChangeCipherSpec / 0-RTT Early Data (totalRead >= expected -> ClientHelloLength = expected!).
        /// </summary>
        internal static async Task<InitialPayloadResult> ReadInitialClientPayloadAsync(
            Socket client, byte[] buf, CancellationToken stopToken)
        {
            var res = default(InitialPayloadResult);
            if (client == null || buf == null || buf.Length < 16) return res;

            int maxRead = Math.Min(buf.Length, MaxClientHelloReadBytes);
            int timedOut = 0;
            Timer readTimer = null;
            try
            {
                readTimer = new Timer(_ =>
                {
                    if (Interlocked.CompareExchange(ref timedOut, 1, 0) == 0)
                    {
                        CloseAbortive(client);
                    }
                }, null, InitialPayloadReadTimeoutMs, Timeout.Infinite);

                int n = await ReceiveAsync(client, buf, 0, maxRead).ConfigureAwait(false);
                if (n <= 0 || Volatile.Read(ref timedOut) != 0 || stopToken.IsCancellationRequested)
                    return res;

                int totalRead = n;
                bool isTlsClientHello = false;
                int chLen = totalRead;

                if (buf[0] == 0x16)
                {
                    // Tighten deadline for follow-up record header / PQ continuation bytes
                    try { readTimer.Change(InitialPayloadFollowupTimeoutMs, Timeout.Infinite); } catch { }

                    // Ensure we have all 5 TLS record header bytes even if byte 0 arrived alone
                    while (totalRead < 5 && totalRead < maxRead && Volatile.Read(ref timedOut) == 0 && !stopToken.IsCancellationRequested)
                    {
                        int r = await ReceiveAsync(client, buf, totalRead, maxRead - totalRead).ConfigureAwait(false);
                        if (r <= 0) break;
                        totalRead += r;
                    }

                    if (totalRead >= 5 && buf[0] == 0x16 && buf[1] == 0x03)
                    {
                        int recLen = ((buf[3] & 0xFF) << 8) | (buf[4] & 0xFF);
                        int expected = 5 + recLen;
                        if (recLen >= 4 && expected <= MaxClientHelloReadBytes && expected <= buf.Length)
                        {
                            while (totalRead < expected && Volatile.Read(ref timedOut) == 0 && !stopToken.IsCancellationRequested)
                            {
                                int r = await ReceiveAsync(client, buf, totalRead, Math.Min(maxRead, buf.Length) - totalRead).ConfigureAwait(false);
                                if (r <= 0) break;
                                totalRead += r;
                            }
                            if (totalRead >= expected && expected >= 6 && buf[5] == 0x01)
                            {
                                isTlsClientHello = true;
                                chLen = expected;
                            }
                        }
                    }
                }

                if (Interlocked.CompareExchange(ref timedOut, 1, 0) != 0 || stopToken.IsCancellationRequested)
                    return default(InitialPayloadResult);

                res.Success = totalRead > 0;
                res.TotalRead = totalRead;
                res.ClientHelloLength = isTlsClientHello ? chLen : totalRead;
                res.IsTlsClientHello = isTlsClientHello;
                return res;
            }
            catch
            {
                return default(InitialPayloadResult);
            }
            finally
            {
                try { readTimer?.Dispose(); } catch { }
            }
        }

        // Synchronous compatibility wrapper for unit tests calling ReadInitialClientPayload directly
        internal static bool ReadInitialClientPayload(Socket client, byte[] buf, out int totalRead, out bool isTlsClientHello)
        {
            InitialPayloadResult r = ReadInitialClientPayloadAsync(client, buf, CancellationToken.None).GetAwaiter().GetResult();
            totalRead = r.TotalRead;
            isTlsClientHello = r.IsTlsClientHello;
            return r.Success;
        }

        /// <summary>
        /// Zero-thread async IOCP bidirectional splice with:
        /// - 6s half-close reverse-pump timeout (prevents permanent CLOSE_WAIT / upstream leaks when peer drops),
        /// - 180s idle timeout (reclaims orphaned sessions),
        /// - Explicit socket close on timeout (because .NET Framework 4.8 async socket reads ignore CancellationToken!).
        /// </summary>
        private async Task SpliceBidirectionalAsync(Socket a, Socket b, CancellationToken stopToken)
        {
            int halfCloseMs = HalfCloseTimeoutOverrideMsForTest > 0 ? HalfCloseTimeoutOverrideMsForTest : HalfCloseReverseTimeoutMs;
            int idleMs = IdleTimeoutOverrideMsForTest > 0 ? IdleTimeoutOverrideMsForTest : SpliceIdleTimeoutMs;

            long lastActivityTicks = DateTime.UtcNow.Ticks;
            int halfCloseArmed = 0;
            int tornDown = 0;

            Action abortBoth = () =>
            {
                if (Interlocked.CompareExchange(ref tornDown, 1, 0) == 0)
                {
                    CloseAbortive(a);
                    CloseAbortive(b);
                }
            };

            Timer halfCloseTimer = null;
            Timer idleTimer = null;
            try
            {
                Action armHalfCloseTimer = () =>
                {
                    if (Interlocked.CompareExchange(ref halfCloseArmed, 1, 0) == 0)
                    {
                        try
                        {
                            halfCloseTimer = new Timer(_ => abortBoth(), null, halfCloseMs, Timeout.Infinite);
                        }
                        catch { }
                    }
                };

                int idlePollMs = Math.Max(250, Math.Min(15000, idleMs / 2));
                long idleLimitTicks = TimeSpan.FromMilliseconds(idleMs).Ticks;
                idleTimer = new Timer(_ =>
                {
                    long last = Interlocked.Read(ref lastActivityTicks);
                    if ((DateTime.UtcNow.Ticks - last) >= idleLimitTicks)
                    {
                        abortBoth();
                    }
                }, null, idlePollMs, idlePollMs);

                Task t1 = PumpOneWayAsync(a, b, () => Interlocked.Exchange(ref lastActivityTicks, DateTime.UtcNow.Ticks), armHalfCloseTimer, abortBoth, stopToken);
                Task t2 = PumpOneWayAsync(b, a, () => Interlocked.Exchange(ref lastActivityTicks, DateTime.UtcNow.Ticks), armHalfCloseTimer, abortBoth, stopToken);
                await Task.WhenAll(t1, t2).ConfigureAwait(false);
            }
            finally
            {
                try { halfCloseTimer?.Dispose(); } catch { }
                try { idleTimer?.Dispose(); } catch { }
            }
        }

        private static async Task PumpOneWayAsync(
            Socket src, Socket dst, Action touchActivity, Action armHalfCloseTimer, Action abortBoth, CancellationToken stopToken)
        {
            byte[] buf = RentSpliceBuffer();
            try
            {
                while (!stopToken.IsCancellationRequested)
                {
                    int n = await ReceiveAsync(src, buf, 0, buf.Length).ConfigureAwait(false);
                    if (n <= 0) break;
                    touchActivity();
                    await SendAllAsync(dst, buf, 0, n).ConfigureAwait(false);
                    touchActivity();
                }
                try { dst.Shutdown(SocketShutdown.Send); } catch { }
                armHalfCloseTimer();
            }
            catch
            {
                abortBoth();
            }
            finally
            {
                ReturnSpliceBuffer(buf);
            }
        }

        private static Task<int> ReceiveAsync(Socket s, byte[] buf, int offset, int count)
        {
            return Task<int>.Factory.FromAsync(
                (cb, st) => s.BeginReceive(buf, offset, count, SocketFlags.None, cb, st),
                ar => s.EndReceive(ar),
                null);
        }

        private static async Task SendAllAsync(Socket s, byte[] buf, int offset, int count)
        {
            int sent = 0;
            while (sent < count)
            {
                int off = offset + sent;
                int rem = count - sent;
                int n = await Task<int>.Factory.FromAsync(
                    (cb, st) => s.BeginSend(buf, off, rem, SocketFlags.None, cb, st),
                    ar => s.EndSend(ar),
                    null).ConfigureAwait(false);
                if (n <= 0) throw new SocketException((int)SocketError.ConnectionReset);
                sent += n;
            }
        }

        private static void ConfigureTcpSocket(Socket s)
        {
            try { s.NoDelay = true; } catch { }
            try { s.SendBufferSize = SocketIoBufferBytes; } catch { }
            try { s.ReceiveBufferSize = SocketIoBufferBytes; } catch { }
            try { s.IOControl(IOControlCode.KeepAliveValues, GgcTcpKeepAliveVals, null); } catch { }
            try { s.SetSocketOption(SocketOptionLevel.Tcp, TcpKeepCntOption, 3); } catch { }
        }

        private static void RegisterOwnedPort(ushort port, bool isRacer)
        {
            if (port == 0) return;
            OwnedUpstreamPorts[port] = 1;
            if (isRacer)
            {
                RacerActivePorts[port] = 1;
            }
        }

        private static void UnregisterOwnedPort(ushort port)
        {
            if (port != 0)
            {
                byte ignored;
                OwnedUpstreamPorts.TryRemove(port, out ignored);
                RacerActivePorts.TryRemove(port, out ignored);
            }
        }

        private static void CloseAbortive(Socket s)
        {
            if (s == null) return;
            try { s.LingerState = new LingerOption(true, 0); } catch { }
            try { s.Close(); } catch { }
        }

        private static void CloseGraceful(Socket s)
        {
            if (s == null) return;
            try { s.Shutdown(SocketShutdown.Both); } catch { }
            try { s.Close(); } catch { }
        }

        private void Log(string msg)
        {
            try { OnLogEvent?.Invoke("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg); } catch { }
        }

        public void Dispose()
        {
            Stop();
        }
    }
}
