using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Transparent local Happy-Eyeballs multi-port racer &amp; silence-watchdog bridge (0.0.0.0:10815) paired with WinDivertEngine Handle 4 (Priority 3/4):
    /// - Activates ONLY for promoted Google-ASN EU-GGC googlevideo.com / c.youtube.com /24 subnets (local ISP-GGCs stay 0ms direct + HTTP/3).
    /// - Race Mode: lean surgical staggered overlapping async IOCP waves — Wave 1 (K=3 @ t=0ms) + Wave 2 (K=3 @ t=220ms),
    ///   hard cap 1100ms through Handle 1 Phantom-Shift V5.1 (Rot=0) with ZERO pinned ThreadPool threads.
    /// - Watchdog-Only Mode (K=1): retains 1500ms Post-Request Silence Watchdog when explicitly requested.
    /// - Post-Request Silence Watchdog inside SpliceBidirectionalAsync: arms only when >= 256B outbound request data is written (never on idle
    ///   keep-alives), guards against ~250B TLS 1.3 NewSessionTicket / ~40B H2 SETTINGS false-disarm (requires >= 512B reply when flight >= 1024B),
    ///   and abort-closes both sockets with RST at 1500ms (WatchdogOnly) / 1400ms (RaceMode) so YouTube switches to its healthy fallback quickly.
    /// - Client-abort rapid-swipe race cancellation (100ms non-consuming Poll(0, SelectRead) && Available == 0) kills zombie races within <= 100ms.
    /// - Half-close 1.2s reverse-pump timeout + 180s idle timeout + OS TCP KeepAlive (15s/2s, cnt=3) -> ZERO CLOSE_WAIT / port leaks.
    /// - Zero idle sockets, zero polling timers, zero TTL=117 markers, capped at 192 concurrent sessions with pooled 64KB buffers.
    /// </summary>
    public sealed class GgcRaceBridge : IDisposable
    {
        public const int DefaultPort = 10815;
        public const int PostRequestSilenceTimeoutMs = 1500;
        public const int RaceModePostRequestSilenceTimeoutMs = 1400;
        internal const int Wave1Sockets = 3;
        internal const int Wave2Sockets = 3;
        internal const int Wave3Sockets = 0;
        internal const int Wave2DelayMs = 220;
        internal const int Wave3DelayMs = 580;
        internal const int TotalRaceCapMs = 1100;
        internal const int Wave1TimeoutMs = Wave2DelayMs;
        internal const int Wave2TimeoutMs = TotalRaceCapMs - Wave2DelayMs;
        internal const int MaxConcurrentSessions = 192;
        internal const int SpliceBufferSize = 65536;
        internal const int InitialRespBufferSize = 4096;
        internal const int HalfCloseReverseTimeoutMs = 1200;
        internal const int RaceClientAbortPollIntervalMs = 100;
        internal const int SpliceIdleTimeoutMs = 180000;
        internal const int InitialPayloadReadTimeoutMs = 4000;
        internal const int InitialPayloadFollowupTimeoutMs = 800;
        private const int SilenceArmMinChunkBytes = 96;
        private const int SilenceArmMinFlightBytes = 256;
        private const int SilenceLargeFlightThresholdBytes = 1024;
        private const int SilenceLargeFlightDisarmBytes = 512;
        private const int HealthyReplyThresholdBytes = 16384;
        private const int WatchdogPollIntervalMs = 200;
        private const int SocketIoBufferBytes = 1048576;
        private const int MaxClientHelloReadBytes = 16389;
        private const int MaxPooledSpliceBuffers = 128;
        private const SocketOptionName TcpKeepCntOption = (SocketOptionName)16; // Windows 10 1703+ / Win11 TCP_KEEPCNT

        private static readonly byte[] GgcTcpKeepAliveVals = BuildTcpKeepAliveValues(1u, 15000u, 2000u);
        private static readonly int[] PortFallbacks = new int[] { DefaultPort, 10816, 10817, 10825, 18095, 20815, 0 };

        /// <summary>
        /// Active upstream ephemeral ports owned by GgcRaceBridge (both racing/spliced TLS sockets and K=1 direct/watchdog-only sockets).
        /// MUST stay OUT of PolymorphicStealthCodec.BypassOwnedLocalPorts so Handle 1 applies Phantom-Shift V5 (Rot=0),
        /// while Handle 4 skips these ports (zero NAT self-loop).
        /// </summary>
        public static readonly ConcurrentDictionary<ushort, byte> OwnedUpstreamPorts =
            new ConcurrentDictionary<ushort, byte>();

        /// <summary>
        /// Subset of OwnedUpstreamPorts actively owned by multi-port K=6+4+4 TLS racing (Handle 1 skips ECMP-Rehash on these).
        /// Watchdog-only K=1 and non-TLS K=1 direct fallback sockets are kept OUT of RacerActivePorts so Handle 1 ECMP-Rehash remains active on them!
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
        private long _totalSilenceAborts;

        /// <summary>
        /// Deterministic test hooks:
        /// - UpstreamDialerOverrideForTest: (origTargetEp, attemptIndex, ct) -> connected Socket.
        /// - Wave1TimeoutOverrideMsForTest / Wave2TimeoutOverrideMsForTest: override wave stagger delays &amp; race cap in tests.
        /// - HalfCloseTimeoutOverrideMsForTest / IdleTimeoutOverrideMsForTest / PostRequestSilenceTimeoutOverrideMsForTest: override splice timeouts in tests.
        /// </summary>
        internal Func<IPEndPoint, int, CancellationToken, Task<Socket>> UpstreamDialerOverrideForTest;
        internal int Wave1TimeoutOverrideMsForTest;
        internal int Wave2TimeoutOverrideMsForTest;
        internal int HalfCloseTimeoutOverrideMsForTest;
        internal int IdleTimeoutOverrideMsForTest;
        internal int PostRequestSilenceTimeoutOverrideMsForTest;

        /// <summary>
        /// Invoked with host-order IPv4 address whenever a race/watchdog upstream succeeds so WinDivertEngine can refresh
        /// the promoted /24 sliding 60-minute TTL without extra locks or polling timers.
        /// </summary>
        public Action<uint> OnRaceWonForIpv4 { get; set; }

        /// <summary>
        /// When returning true for host-order IPv4 target, runs Watchdog-Only K=1 direct dial + splice (no 6-socket wave race)
        /// while keeping the full 1500ms Post-Request Silence Watchdog active.
        /// </summary>
        public Func<uint, bool> IsWatchdogOnlyIpv4 { get; set; }

        /// <summary>
        /// When returning true for host-order IPv4 target, immediately abort-closes the accepted client socket (0ms RST)
        /// BEFORE dialing upstream so YouTube switches to its healthy fallback GGC in 1-10ms.
        /// </summary>
        public Func<uint, bool> IsDegradedFastRstIpv4 { get; set; }

        /// <summary>
        /// Invoked with host-order IPv4 address when the Post-Request Silence Watchdog aborts a stalled upstream socket.
        /// </summary>
        public Action<uint> OnSilenceAbortForIpv4 { get; set; }

        /// <summary>
        /// Invoked with host-order IPv4 address when upstream delivers >= 16384 bytes after a request (resets degraded silence streak).
        /// </summary>
        public Action<uint> OnHealthyReplyForIpv4 { get; set; }

        public int Port { get; private set; } = DefaultPort;
        public bool IsRunning => _running;
        public int ActiveSessions => Volatile.Read(ref _activeSessions);
        public long TotalWins => Interlocked.Read(ref _totalWins);
        public long TotalFallbacks => Interlocked.Read(ref _totalFallbacks);
        public long TotalSilenceAborts => Interlocked.Read(ref _totalSilenceAborts);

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
                uint targetIpHostOrder = 0u;
                if (targetEp.Address.AddressFamily == AddressFamily.InterNetwork)
                {
                    targetIpHostOrder = PolymorphicStealthCodec.Ipv4AddressToUint(targetEp.Address);
                }

                // Degraded local-GGC fast-RST: abort-close client socket (0ms RST) BEFORE dialing upstream
                // so YouTube immediately switches to its healthy fallback GGC in 1-10ms!
                Func<uint, bool> isDegradedFastRst = IsDegradedFastRstIpv4;
                if (targetIpHostOrder != 0u && isDegradedFastRst != null)
                {
                    bool fastRst = false;
                    try { fastRst = isDegradedFastRst(targetIpHostOrder); } catch { }
                    if (fastRst)
                    {
                        CloseAbortive(clientSocket);
                        return;
                    }
                }

                bool watchdogOnly = false;
                Func<uint, bool> isWatchdogOnly = IsWatchdogOnlyIpv4;
                if (targetIpHostOrder != 0u && isWatchdogOnly != null)
                {
                    try { watchdogOnly = isWatchdogOnly(targetIpHostOrder); } catch { }
                }

                helloBuf = RentSpliceBuffer();
                InitialPayloadResult init = await ReadInitialClientPayloadAsync(clientSocket, helloBuf, stopToken).ConfigureAwait(false);
                if (!init.Success || init.TotalRead <= 0 || stopToken.IsCancellationRequested)
                {
                    CloseAbortive(clientSocket);
                    return;
                }

                if (!init.IsTlsClientHello || watchdogOnly)
                {
                    // Watchdog-Only K=1 (for cold local GGCs) OR non-TLS traffic on 443:
                    // Clean K=1 direct upstream dial (registered in OwnedUpstreamPorts, NOT RacerActivePorts) + full Silence Watchdog splice!
                    if (!init.IsTlsClientHello)
                    {
                        Interlocked.Increment(ref _totalFallbacks);
                    }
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

                    if (watchdogOnly && targetIpHostOrder != 0u)
                    {
                        Action<uint> onWonWatchdog = OnRaceWonForIpv4;
                        if (onWonWatchdog != null)
                        {
                            try { onWonWatchdog(targetIpHostOrder); } catch { }
                        }
                    }

                    await SpliceBidirectionalAsync(clientSocket, winnerSocket, targetIpHostOrder, initialArmedFlightBytes: init.TotalRead, watchdogOnly: watchdogOnly, stopToken: stopToken).ConfigureAwait(false);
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

                RaceWinner win = await RunStaggeredOverlappingRaceAsync(clientSocket, targetEp, clientHello, stopToken).ConfigureAwait(false);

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
                if (onWon != null && targetIpHostOrder != 0u)
                {
                    try { onWon(targetIpHostOrder); } catch { }
                }

                if (win.InitialBytes != null && win.InitialLength > 0)
                {
                    await SendAllAsync(clientSocket, win.InitialBytes, 0, win.InitialLength).ConfigureAwait(false);
                }
                int initialTrailingFlight = 0;
                if (trailingBytes != null && trailingBytes.Length > 0)
                {
                    await SendAllAsync(winnerSocket, trailingBytes, 0, trailingBytes.Length).ConfigureAwait(false);
                    initialTrailingFlight = trailingBytes.Length;
                }

                await SpliceBidirectionalAsync(clientSocket, winnerSocket, targetIpHostOrder, initialArmedFlightBytes: initialTrailingFlight, watchdogOnly: false, stopToken: stopToken).ConfigureAwait(false);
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
        /// Lean surgical staggered overlapping Happy-Eyeballs race (3 + 3 = 6 sockets, 0 pinned ThreadPool threads):
        /// - Wave 1 (K=3) starts at t=0ms.
        /// - If no valid ServerHello by w2Delay (220ms), Wave 2 (K=3) launches OVERLAPPING Wave 1 (never kills live Wave 1!).
        /// - Optional Wave 3 only fires if Wave3Sockets &gt; 0 (0 in V5.1.0 for lean 6-socket EU-GGC fan-out).
        /// - Hard total race cap = 1100ms (or scaled cleanly when test overrides Wave1TimeoutOverrideMsForTest / Wave2TimeoutOverrideMsForTest).
        /// </summary>
        private async Task<RaceWinner> RunStaggeredOverlappingRaceAsync(
            Socket clientSocket, IPEndPoint targetEp, byte[] clientHello, CancellationToken stopToken)
        {
            int w2Delay = Wave1TimeoutOverrideMsForTest > 0 ? Wave1TimeoutOverrideMsForTest : Wave2DelayMs;
            int w2Span = Wave2TimeoutOverrideMsForTest > 0 ? Wave2TimeoutOverrideMsForTest : Wave2TimeoutMs;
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
            Timer clientAbortTimer = null;
            int wavesScheduled = 0;
            int w2Done = Wave2Sockets > 0 ? 0 : 1;
            int w3Done = Wave3Sockets > 0 ? 0 : 1;

            Action<int, int> launchWave = (count, attemptBase) =>
            {
                if (count <= 0 || ct.IsCancellationRequested || Volatile.Read(ref state.WinnerClaimed) != 0)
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
                // Wave 1 (K=3 @ t=0ms)
                launchWave(Wave1Sockets, 0);

                // Non-consuming client-abort monitor (100ms): detects rapid-swipe FIN/RST without touching buffered bytes
                if (clientSocket != null)
                {
                    clientAbortTimer = new Timer(_ =>
                    {
                        if (Volatile.Read(ref state.WinnerClaimed) != 0) return;
                        try
                        {
                            if (clientSocket.Poll(0, SelectMode.SelectRead) && clientSocket.Available == 0)
                            {
                                state.SafeCancel();
                            }
                        }
                        catch (ObjectDisposedException)
                        {
                            state.SafeCancel();
                        }
                        catch (SocketException)
                        {
                            state.SafeCancel();
                        }
                    }, null, RaceClientAbortPollIntervalMs, RaceClientAbortPollIntervalMs);
                }

                // Wave 2 (K=3 @ t=220ms, overlapping Wave 1)
                if (Wave2Sockets > 0)
                {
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
                }

                // Wave 3 (disabled when Wave3Sockets == 0)
                if (Wave3Sockets > 0)
                {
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
                }

                if (Volatile.Read(ref wavesScheduled) == 0)
                {
                    finishScheduling();
                }

                using (ct.Register(() => winnerTcs.TrySetResult(null)))
                {
                    return await winnerTcs.Task.ConfigureAwait(false);
                }
            }
            finally
            {
                try { clientAbortTimer?.Dispose(); } catch { }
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
        /// - Hardened 1500ms Post-Request Silence Watchdog (atomic wdLock around ~10ns counter updates, never across await;
        ///   ignores tiny < 96B H2 WINDOW_UPDATE/SETTINGS ACK/PING control frames; resets reqFlightBytes on any upstream data
        ///   while disarmed; arms only when >= 256B outbound request data is written, never on idle keep-alives;
        ///   anti-disarm threshold >= 512B when reqFlightBytes >= 1024B against ~250B TLS 1.3 NewSessionTicket / ~40B H2 SETTINGS,
        ///   >= 1B for small < 1024B OPTIONS/204/HEAD requests; polls inside existing idleTimer every <= 200ms -> zero extra timers!),
        /// - 6s half-close reverse-pump timeout (prevents permanent CLOSE_WAIT / upstream leaks when peer drops),
        /// - 180s idle timeout (reclaims orphaned sessions),
        /// - Explicit abortive socket close on timeout (because .NET Framework 4.8 async socket reads ignore CancellationToken!).
        /// </summary>
        private async Task SpliceBidirectionalAsync(
            Socket client, Socket upstream, uint targetIpHostOrder,
            int initialArmedFlightBytes, bool watchdogOnly, CancellationToken stopToken)
        {
            int halfCloseMs = HalfCloseTimeoutOverrideMsForTest > 0 ? HalfCloseTimeoutOverrideMsForTest : HalfCloseReverseTimeoutMs;
            int idleMs = IdleTimeoutOverrideMsForTest > 0 ? IdleTimeoutOverrideMsForTest : SpliceIdleTimeoutMs;
            int defaultSilenceMs = watchdogOnly ? PostRequestSilenceTimeoutMs : RaceModePostRequestSilenceTimeoutMs;
            int silenceMs = PostRequestSilenceTimeoutOverrideMsForTest > 0 ? PostRequestSilenceTimeoutOverrideMsForTest : defaultSilenceMs;

            object wdLock = new object();
            long initialNow = DateTime.UtcNow.Ticks;
            long lastActivityTicks = initialNow;
            long reqFlightBytes = initialArmedFlightBytes >= SilenceArmMinChunkBytes ? initialArmedFlightBytes : 0;
            long pendingReqTicks = (reqFlightBytes >= SilenceArmMinFlightBytes) ? initialNow : 0;
            long respBytesSinceReq = 0;
            long burstRxSinceReq = 0;
            bool healthyNotified = false;
            int halfCloseArmed = 0;
            int tornDown = 0;

            Action abortBoth = () =>
            {
                if (Interlocked.CompareExchange(ref tornDown, 1, 0) == 0)
                {
                    CloseAbortive(client);
                    CloseAbortive(upstream);
                }
            };

            Action<int> onClientSentToUpstream = n =>
            {
                if (n <= 0) return;
                long now = DateTime.UtcNow.Ticks;
                Interlocked.Exchange(ref lastActivityTicks, now);
                if (n < SilenceArmMinChunkBytes) return;
                lock (wdLock)
                {
                    reqFlightBytes += n;
                    if (pendingReqTicks == 0 && reqFlightBytes >= SilenceArmMinFlightBytes)
                    {
                        pendingReqTicks = now;
                        respBytesSinceReq = 0;
                        burstRxSinceReq = 0;
                        healthyNotified = false;
                    }
                }
            };

            Action<int> onUpstreamSentToClient = n =>
            {
                if (n <= 0) return;
                Interlocked.Exchange(ref lastActivityTicks, DateTime.UtcNow.Ticks);
                bool notifyHealthy = false;
                lock (wdLock)
                {
                    if (pendingReqTicks != 0)
                    {
                        respBytesSinceReq += n;
                        long disarmThreshold = (reqFlightBytes >= SilenceLargeFlightThresholdBytes)
                            ? SilenceLargeFlightDisarmBytes
                            : 1;
                        if (respBytesSinceReq >= disarmThreshold)
                        {
                            pendingReqTicks = 0;
                            reqFlightBytes = 0;
                            respBytesSinceReq = 0;
                        }
                    }
                    else
                    {
                        reqFlightBytes = 0;
                    }

                    burstRxSinceReq += n;
                    if (!healthyNotified && burstRxSinceReq >= HealthyReplyThresholdBytes && targetIpHostOrder != 0u)
                    {
                        healthyNotified = true;
                        notifyHealthy = true;
                    }
                }

                if (notifyHealthy)
                {
                    Action<uint> onHealthy = OnHealthyReplyForIpv4;
                    if (onHealthy != null)
                    {
                        try { onHealthy(targetIpHostOrder); } catch { }
                    }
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

                int pollMs = Math.Max(25, Math.Min(WatchdogPollIntervalMs, Math.Min(Math.Max(25, silenceMs / 3), Math.Max(25, idleMs / 2))));
                long idleLimitTicks = TimeSpan.FromMilliseconds(idleMs).Ticks;
                long silenceLimitTicks = TimeSpan.FromMilliseconds(silenceMs).Ticks;
                idleTimer = new Timer(_ =>
                {
                    long now = DateTime.UtcNow.Ticks;
                    long pTicks;
                    lock (wdLock)
                    {
                        pTicks = pendingReqTicks;
                    }
                    if (pTicks != 0 && (now - pTicks) >= silenceLimitTicks)
                    {
                        if (Interlocked.CompareExchange(ref tornDown, 1, 0) == 0)
                        {
                            Interlocked.Increment(ref _totalSilenceAborts);
                            if (targetIpHostOrder != 0u)
                            {
                                Action<uint> onAbort = OnSilenceAbortForIpv4;
                                if (onAbort != null)
                                {
                                    try { onAbort(targetIpHostOrder); } catch { }
                                }
                            }
                            CloseAbortive(client);
                            CloseAbortive(upstream);
                        }
                        return;
                    }

                    long last = Interlocked.Read(ref lastActivityTicks);
                    if ((now - last) >= idleLimitTicks)
                    {
                        abortBoth();
                    }
                }, null, pollMs, pollMs);

                Action<int> touchOnly = _ => Interlocked.Exchange(ref lastActivityTicks, DateTime.UtcNow.Ticks);
                // Arm silence watchdog BEFORE SendAllAsync so a sub-ms reply on loopback or fast local GGC
                // can NEVER disarm before pendingReqTicks is armed!
                Task t1 = PumpOneWayAsync(client, upstream, onClientSentToUpstream, touchOnly, armHalfCloseTimer, abortBoth, stopToken);
                Task t2 = PumpOneWayAsync(upstream, client, onUpstreamSentToClient, touchOnly, armHalfCloseTimer, abortBoth, stopToken);
                await Task.WhenAll(t1, t2).ConfigureAwait(false);
            }
            finally
            {
                try { halfCloseTimer?.Dispose(); } catch { }
                try { idleTimer?.Dispose(); } catch { }
            }
        }

        private static async Task PumpOneWayAsync(
            Socket src, Socket dst,
            Action<int> onReceived, Action<int> onSent,
            Action armHalfCloseTimer, Action abortBoth, CancellationToken stopToken)
        {
            byte[] buf = RentSpliceBuffer();
            try
            {
                while (!stopToken.IsCancellationRequested)
                {
                    int n = await ReceiveAsync(src, buf, 0, buf.Length).ConfigureAwait(false);
                    if (n <= 0) break;
                    onReceived?.Invoke(n);
                    await SendAllAsync(dst, buf, 0, n).ConfigureAwait(false);
                    onSent?.Invoke(n);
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
