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
    /// Zero-MITM, opaque-TCP multi-wave Happy-Eyeballs ECMP + L5 tlsrec racer for external GGC nodes
    /// (74.125.x.x, 173.194.x.x, 209.85.128.0/17, 87.245.192.0/18) and dynamically promoted/redirected edges.
    /// Colexit v10.0 HyperCore upgrades:
    /// - Wins ONLY on genuine TLS ServerHello (never TLS Fatal Alert 0x15).
    /// - L5 tlsrec ClientHello split raced alongside L4 TTL-marked disorder waves (2-2-2, 1800 ms final wait).
    /// - ListenBacklog=2048, MaxConcurrentDials=1024, per-IP cap=24.
    /// - Windows TCP auto-tuning preserved (no 2 MB manual socket buffers); SOH-pooled 64 KB splice buffers.
    /// - Post-ServerHello 16 KB / 2000 ms stall watchdog with RST abort (LingerState(true, 0)).
    /// </summary>
    public sealed class GgcPhantomRacer : IDisposable
    {
        private const int MinFallbackPort = 10811;
        private const int MaxFallbackPort = 10835;
        private const int ListenBacklog = 2048;
        private const int MaxInitialFlightBytes = 16384;
        private const int InitialReadTimeoutMs = 2500;
        private const int MaxConcurrentDials = 1024;
        private const int MaxConcurrentDialsPerIp = 36;
        private const int SpliceBufBytes = ByteBufferPool.Bucket64K;
        private const int StallWatchMinBytes = 12288;
        private const int StallWatchMaxBytes = 32768;
        private const int StallWatchTimeoutMs = 3500;
        private const int MinClientPostFlightBytes = 1200;
        private const int PostReplyAckMinBytes = 450;
        private const int LocalPostStallTimeoutMs = 500;
        private const int ExternalPostStallTimeoutMs = 0;
        private const int LocalGgcRttCutoffMs = 45;

        private static readonly short[] Wave1Ttls = { 118, 119, 120, 118 };
        private static readonly short[] Wave2Ttls = { 119, 120, 118 };
        private static readonly short[] Wave3Ttls = { 120, 118, 119 };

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
        }

        private sealed class SpliceWatchState
        {
            public bool EnableGgcPostFailover;
            public long ServerBytes;
            public long LastServerRxSw;
            public long ClientFlightBytes;
            public long LastClientTxSw;
            public long PostReplyBytes;
            public long PostArmedSw;
            public int PostWaiting;
        }

        private readonly NetPulseConfig _config;
        private readonly ConcurrentDictionary<ulong, NatTarget> _natByKey = new ConcurrentDictionary<ulong, NatTarget>();
        private readonly ConcurrentDictionary<uint, int> _inFlightByIp = new ConcurrentDictionary<uint, int>();
        private readonly SemaphoreSlim _dialGate = new SemaphoreSlim(MaxConcurrentDials, MaxConcurrentDials);
        private readonly object _lifecycleLock = new object();

        private TcpListener _listener;
        private CancellationTokenSource _cts;
        private volatile bool _running;
        private bool _disposed;
        private int _activeOps;
        private long _raceFlows;
        private long _raceWins;
        private long _activePipes;
        private long _stalledResets;

        public int ActiveNatPortCount { get { return _natByKey.Count; } }
        public bool IsRunning { get { return _running; } }
        public long RaceFlows { get { return Interlocked.Read(ref _raceFlows); } }
        public long RaceWins { get { return Interlocked.Read(ref _raceWins); } }
        public long ActivePipes { get { return Interlocked.Read(ref _activePipes); } }
        public long StalledResets { get { return Interlocked.Read(ref _stalledResets); } }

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
            lock (_lifecycleLock)
            {
                if (!_running) return;
                _running = false;
                cts = _cts;
                _cts = null;
                listener = _listener;
                _listener = null;
            }
            try { cts?.Cancel(); } catch { }
            try { listener?.Stop(); } catch { }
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
            public byte[] SplitCh;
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

                    Interlocked.Increment(ref _raceFlows);
                    ConfigureSocket(cliSock);

                    uint targetIp = dialDstIp != 0 ? dialDstIp : origDstIp;
                    IPAddress dstAddr = new IPAddress(new byte[]
                    {
                        (byte)(targetIp >> 24),
                        (byte)(targetIp >> 16),
                        (byte)(targetIp >> 8),
                        (byte)targetIp
                    });

                    // Overlap initial ClientHello read with Wave-1 upstream TCP pre-connect.
                    Task<byte[]> chTask = ReadInitialFlightAsync(cliSock, InitialReadTimeoutMs, ct);
                    WinResult win = await RaceUpstreamAsync(dstAddr, targetIp, origDstPort, chTask, ct).ConfigureAwait(false);
                    if (win == null || win.Sock == null) return;
                    winner = win.Sock;

                    byte[] firstFlight = await chTask.ConfigureAwait(false);
                    if (firstFlight == null || firstFlight.Length == 0) return;

                    Interlocked.Increment(ref _activePipes);
                    pipeCounted = true;

                    bool isTlsFlow = firstFlight.Length >= 2 && firstFlight[0] == 0x16 && firstFlight[1] == 0x03;
                    using (ct.Register(() =>
                    {
                        try { cliSock.Close(); } catch { }
                        try { winner.Close(); } catch { }
                    }))
                    {
                        await SendAllAsync(cliSock, win.FirstBuf, win.FirstLen, ct).ConfigureAwait(false);
                        Interlocked.Increment(ref _raceWins);
                        await SpliceBidirectionalAsync(cliSock, winner, win.FirstLen, isTlsFlow, isTlsFlow && isGgcFlow, win.TcpConnectRttMs, ct).ConfigureAwait(false);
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

        private static void ConfigureSocket(Socket s)
        {
            // Keep Windows TCP receive/send auto-tuning (do NOT pin 2 MB static socket buffers per flow!).
            try { s.NoDelay = true; } catch { }
        }

        private static void AbortWithRst(Socket s)
        {
            if (s == null) return;
            try { s.LingerState = new LingerOption(true, 0); } catch { }
            try { s.Close(); } catch { }
        }

        private static async Task<byte[]> ReadInitialFlightAsync(Socket sock, int timeoutMs, CancellationToken ct)
        {
            byte[] buf = ByteBufferPool.Rent(MaxInitialFlightBytes);
            int got = 0;
            bool timedOutOrCancelled = false;
            try
            {
                long deadlineTicks = DateTime.UtcNow.Ticks + timeoutMs * TimeSpan.TicksPerMillisecond;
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

        private async Task<WinResult> RaceUpstreamAsync(IPAddress dstAddr, uint targetIpBe, ushort dstPort, Task<byte[]> chTask, CancellationToken ct)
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
                byte[] splitCh = null;
                if (isTlsCh)
                    DesyncBuilder.TryBuildTlsRecordSplit(raw, out splitCh);
                return new ClientHelloFlight { Raw = raw, SplitCh = splitCh, IsTlsCh = isTlsCh };
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

            var tcs = new TaskCompletionSource<WinResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            var allTasks = new List<Task>(10);
            Socket winnerSock = null;
            int winnerClaimed = 0;

            Action<short[]> launchWave = ttls =>
            {
                for (int i = 0; i < ttls.Length; i++)
                {
                    if (tcs.Task.IsCompleted || loseCts.IsCancellationRequested) break;
                    short ttl = ttls[i];
                    bool preferSplit = (i & 1) == 1;
                    allTasks.Add(Task.Run(() => TryDialOneAsync(
                        dstAddr, targetIpBe, dstPort, chInfoTask, preferSplit, ttl, loseCts,
                        () => Volatile.Read(ref winnerSock),
                        (s, resp, n, tcpRttMs) =>
                        {
                            if (loseCts.IsCancellationRequested || ct.IsCancellationRequested)
                                return false;
                            if (Interlocked.CompareExchange(ref winnerClaimed, 1, 0) != 0)
                                return false;
                            Volatile.Write(ref winnerSock, s);
                            if (!tcs.TrySetResult(new WinResult { Sock = s, FirstBuf = resp, FirstLen = n, TcpConnectRttMs = tcpRttMs }))
                            {
                                Volatile.Write(ref winnerSock, null);
                                return false;
                            }
                            try { loseCts.Cancel(); } catch { }
                            return true;
                        })));
                }
            };

            try
            {
                // Wave 1 (t = 0 ms): 4 diverse pre-connecting dials overlapped with ClientHello read
                launchWave(Wave1Ttls);
                await WaitWaveAsync(tcs.Task, 120, loseCts.Token).ConfigureAwait(false);

                // Wave 2 (t = 120 ms): 3 more dials (TTL 119 raw, 120 tlsrec, 118 raw)
                if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                {
                    launchWave(Wave2Ttls);
                    await WaitWaveAsync(tcs.Task, 180, loseCts.Token).ConfigureAwait(false);
                }

                // Wave 3 (t = 300 ms): final 3 dials (TTL 120 raw, 118 tlsrec, 119 raw), 1500 ms final wait
                if (!tcs.Task.IsCompleted && !loseCts.IsCancellationRequested)
                {
                    launchWave(Wave3Ttls);
                    Task allDone = allTasks.Count > 0 ? Task.WhenAll(allTasks.ToArray()) : Task.FromResult(0);
                    using (var delayCts = CancellationTokenSource.CreateLinkedTokenSource(loseCts.Token))
                    {
                        Task timeout = Task.Delay(1500, delayCts.Token);
                        await Task.WhenAny(tcs.Task, allDone, timeout).ConfigureAwait(false);
                        try { delayCts.Cancel(); } catch { }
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
            bool preferSplit,
            short ttl,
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
                if (!TryAcquireIpPermit(targetIpBe)) return;
                ipAcquired = true;
                if (loseCts.IsCancellationRequested) return;

                s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                ConfigureSocket(s);
                try { s.Ttl = ttl; } catch { }

                Socket captured = s;
                using (loseCts.Token.Register(() =>
                {
                    if (!ReferenceEquals(captured, getWinner()))
                    {
                        try { captured.Close(); } catch { }
                    }
                }))
                {
                    if (loseCts.IsCancellationRequested) return;

                    long tConn0 = Stopwatch.GetTimestamp();
                    await ConnectAsync(s, dstAddr, dstPort).ConfigureAwait(false);
                    long tcpRttMs = Math.Max(1L, (Stopwatch.GetTimestamp() - tConn0) * 1000L / Stopwatch.Frequency);
                    if (loseCts.IsCancellationRequested) return;

                    ClientHelloFlight flight = await chInfoTask.ConfigureAwait(false);
                    if (flight == null || flight.Raw == null || flight.Raw.Length == 0)
                    {
                        try { loseCts.Cancel(); } catch { }
                        return;
                    }
                    if (loseCts.IsCancellationRequested) return;

                    byte[] clientHello = (preferSplit && flight.SplitCh != null) ? flight.SplitCh : flight.Raw;
                    bool isTlsCh = flight.IsTlsCh;

                    await SendAllAsync(s, clientHello, clientHello.Length, loseCts.Token).ConfigureAwait(false);
                    if (loseCts.IsCancellationRequested) return;

                    byte[] resp = ByteBufferPool.Rent(MaxInitialFlightBytes);
                    try
                    {
                        int total = 0;
                        while (total < MaxInitialFlightBytes && !loseCts.IsCancellationRequested)
                        {
                            int n = await ReceiveChunkAsync(s, resp, total, MaxInitialFlightBytes - total).ConfigureAwait(false);
                            if (n <= 0) break;
                            total += n;

                            if (!isTlsCh)
                            {
                                byte[] winBytes = new byte[total];
                                Buffer.BlockCopy(resp, 0, winBytes, 0, total);
                                won = tryClaimWin(s, winBytes, total, tcpRttMs);
                                break;
                            }

                            if (total >= 2 && resp[0] == 0x15 && resp[1] == 0x03)
                                break; // Reject TLS Alert immediately (never win a poisoned alert!).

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
            catch { }
            finally
            {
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

        private static async Task SendAllAsync(Socket s, byte[] buf, int len, CancellationToken ct)
        {
            int sent = 0;
            while (sent < len)
            {
                ct.ThrowIfCancellationRequested();
                int offset = sent;
                int remain = len - sent;
                int n = await Task.Factory.FromAsync(
                    (cb, st) => s.BeginSend(buf, offset, remain, SocketFlags.None, cb, st),
                    ar => s.EndSend(ar),
                    null).ConfigureAwait(false);
                if (n <= 0) throw new SocketException((int)SocketError.ConnectionReset);
                sent += n;
            }
        }

        internal async Task SpliceBidirectionalAsync(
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
            long localLimit = localPostTimeoutMsOverride > 0 ? localPostTimeoutMsOverride : LocalPostStallTimeoutMs;
            long extLimit = extPostTimeoutMsOverride > 0 ? extPostTimeoutMsOverride : ExternalPostStallTimeoutMs;
            long postLimitMs = (winTcpRttMs > 0 && winTcpRttMs <= LocalGgcRttCutoffMs) ? localLimit : extLimit;
            bool activePostFailover = enableGgcPostFailover && postLimitMs > 0;

            var watch = new SpliceWatchState
            {
                EnableGgcPostFailover = activePostFailover,
                ServerBytes = Math.Max(0, initialServerBytes),
                LastServerRxSw = Stopwatch.GetTimestamp()
            };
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
                if ((enableStallWatchdog && initialServerBytes <= StallWatchMaxBytes) || activePostFailover)
                {
                    stallTimer = new Timer(_ =>
                    {
                        try
                        {
                            long nowSw = Stopwatch.GetTimestamp();
                            if (watch.EnableGgcPostFailover && Volatile.Read(ref watch.PostWaiting) != 0)
                            {
                                long armedSw = Interlocked.Read(ref watch.PostArmedSw);
                                if (armedSw > 0 && ((nowSw - armedSw) * 1000L / Stopwatch.Frequency) >= postLimitMs &&
                                    Interlocked.CompareExchange(ref stalled, 1, 0) == 0)
                                {
                                    Interlocked.Increment(ref _stalledResets);
                                    AbortWithRst(server);
                                    AbortWithRst(client);
                                    try { pairCts.Cancel(); } catch { }
                                    return;
                                }
                            }

                            if (enableStallWatchdog)
                            {
                                long got = Interlocked.Read(ref watch.ServerBytes);
                                if (got >= StallWatchMinBytes && got <= StallWatchMaxBytes)
                                {
                                    long silenceMs = (nowSw - Interlocked.Read(ref watch.LastServerRxSw)) * 1000L / Stopwatch.Frequency;
                                    if (silenceMs >= StallWatchTimeoutMs && Interlocked.CompareExchange(ref stalled, 1, 0) == 0)
                                    {
                                        Interlocked.Increment(ref _stalledResets);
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
                    Task t1 = Task.Run(() => PumpAsync(client, server, true, watch, pairCts));
                    Task t2 = Task.Run(() => PumpAsync(server, client, false, watch, pairCts));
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

        private static async Task PumpAsync(Socket src, Socket dst, bool isClientToServer, SpliceWatchState watch, CancellationTokenSource pairCts)
        {
            byte[] buf = ByteBufferPool.Rent(SpliceBufBytes);
            int cap = Math.Min(SpliceBufBytes, buf.Length);
            bool failed = false;
            CancellationToken ct = pairCts.Token;
            try
            {
                using (var srcStream = new NetworkStream(src, false))
                using (var dstStream = new NetworkStream(dst, false))
                {
                    while (!ct.IsCancellationRequested)
                    {
                        int n = await srcStream.ReadAsync(buf, 0, cap, ct).ConfigureAwait(false);
                        if (n <= 0) break;
                        if (watch != null)
                        {
                            if (isClientToServer)
                            {
                                if (watch.EnableGgcPostFailover)
                                {
                                    long nowSw = Stopwatch.GetTimestamp();
                                    long prevTx = Interlocked.Exchange(ref watch.LastClientTxSw, nowSw);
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
                                }
                            }
                            else
                            {
                                Interlocked.Add(ref watch.ServerBytes, n);
                                Interlocked.Exchange(ref watch.LastServerRxSw, Stopwatch.GetTimestamp());
                                if (watch.EnableGgcPostFailover)
                                {
                                    if (Volatile.Read(ref watch.PostWaiting) != 0)
                                    {
                                        long rep = Interlocked.Add(ref watch.PostReplyBytes, n);
                                        if (rep >= PostReplyAckMinBytes)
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
                        await dstStream.WriteAsync(buf, 0, n, ct).ConfigureAwait(false);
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
                if (failed)
                {
                    try { pairCts.Cancel(); } catch { }
                }
                else
                {
                    try { dst.Shutdown(SocketShutdown.Send); } catch { }
                    try { pairCts.CancelAfter(15000); } catch { }
                }
            }
        }
    }
}
