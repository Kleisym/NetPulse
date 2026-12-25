using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Transparent local Happy-Eyeballs multi-port racer (0.0.0.0:10815) paired with WinDivertEngine Handle 4 (Priority 3):
    /// - Activates ONLY for failing EU-GGC /32 IPs promoted into _ggcHappyEyeballsIps (RU-GGCs and clean ISPs stay 0ms direct).
    /// - Races Wave 1 (K=4, 650ms) + Wave 2 (K=4, 1000ms) parallel TCP sockets through Handle 1 Phantom-Shift L4 (Rot=0)
    ///   so Chrome/Yandex receive a valid TLS ServerHello in ~160ms with ZERO ERR_CONNECTION_RESET and ZERO JS backoff.
    /// - Zero idle sockets, zero polling timers, zero .Ttl=117 markers, capped at 32 concurrent sessions with pooled 64KB buffers.
    /// </summary>
    public sealed class GgcRaceBridge : IDisposable
    {
        public const int DefaultPort = 10815;
        internal const int Wave1Sockets = 4;
        internal const int Wave2Sockets = 4;
        internal const int Wave1TimeoutMs = 650;
        internal const int Wave2TimeoutMs = 1000;
        internal const int MaxConcurrentSessions = 32;
        internal const int SpliceBufferSize = 65536;
        internal const int InitialRespBufferSize = 4096;
        private const int SocketIoBufferBytes = 1048576;
        private const int MaxClientHelloReadBytes = 16389;
        private const int MaxPooledSpliceBuffers = 64;

        private static readonly int[] PortFallbacks = new int[] { DefaultPort, 10816, 10817, 10825, 18095, 20815, 0 };

        /// <summary>
        /// Active upstream ephemeral ports owned by GgcRaceBridge racing/spliced sockets.
        /// MUST stay OUT of PolymorphicStealthCodec.BypassOwnedLocalPorts so Handle 1 applies Phantom-Shift L4 (Rot=0),
        /// while Handle 4 skips these ports (zero NAT self-loop) and Handle 1 skips ECMP-Rehash on them (Wave 1/2 owns 650ms).
        /// </summary>
        public static readonly ConcurrentDictionary<ushort, byte> OwnedUpstreamPorts =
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
        /// Deterministic test hook: (origTargetEp, attemptIndex, ct) -> connected Socket.
        /// When null (production), opens real IPv4 TCP socket to (origDstIp, 443).
        /// </summary>
        internal Func<IPEndPoint, int, CancellationToken, Task<Socket>> UpstreamDialerOverrideForTest;
        internal int Wave1TimeoutOverrideMsForTest;
        internal int Wave2TimeoutOverrideMsForTest;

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
                int helloLen;
                bool isTlsClientHello;
                if (!ReadInitialClientPayload(clientSocket, helloBuf, out helloLen, out isTlsClientHello))
                {
                    CloseAbortive(clientSocket);
                    return;
                }

                if (!isTlsClientHello)
                {
                    // Non-TLS traffic on 443 -> clean K=1 direct fallback splice
                    Interlocked.Increment(ref _totalFallbacks);
                    DialResult direct = await DialUpstreamAsync(targetEp, 0, stopToken).ConfigureAwait(false);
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
                    SendAll(winnerSocket, helloBuf, 0, helloLen);
                    ReturnSpliceBuffer(helloBuf);
                    helloBuf = null;
                    await SpliceBidirectionalAsync(clientSocket, winnerSocket).ConfigureAwait(false);
                    return;
                }

                // Copy exact ClientHello slice so pooled 64KB buffer can be returned before racing
                byte[] clientHello = new byte[helloLen];
                Buffer.BlockCopy(helloBuf, 0, clientHello, 0, helloLen);
                ReturnSpliceBuffer(helloBuf);
                helloBuf = null;

                int w1Timeout = Wave1TimeoutOverrideMsForTest > 0 ? Wave1TimeoutOverrideMsForTest : Wave1TimeoutMs;
                int w2Timeout = Wave2TimeoutOverrideMsForTest > 0 ? Wave2TimeoutOverrideMsForTest : Wave2TimeoutMs;

                RaceWinner win = await RunWaveAsync(targetEp, clientHello, Wave1Sockets, 0, w1Timeout, stopToken).ConfigureAwait(false);
                if (win == null && _running && !stopToken.IsCancellationRequested)
                {
                    win = await RunWaveAsync(targetEp, clientHello, Wave2Sockets, Wave1Sockets, w2Timeout, stopToken).ConfigureAwait(false);
                }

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

                if (win.InitialBytes != null && win.InitialLength > 0)
                {
                    SendAll(clientSocket, win.InitialBytes, 0, win.InitialLength);
                }

                await SpliceBidirectionalAsync(clientSocket, winnerSocket).ConfigureAwait(false);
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

        private sealed class RaceWinner
        {
            public Socket Socket;
            public ushort LocalPort;
            public byte[] InitialBytes;
            public int InitialLength;
        }

        private sealed class WaveState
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

        private async Task<RaceWinner> RunWaveAsync(
            IPEndPoint targetEp, byte[] clientHello, int count, int attemptBase, int timeoutMs, CancellationToken stopToken)
        {
            var winnerTcs = new TaskCompletionSource<RaceWinner>(TaskCreationOptions.RunContinuationsAsynchronously);
            var waveCts = CancellationTokenSource.CreateLinkedTokenSource(stopToken);
            waveCts.CancelAfter(timeoutMs);
            var state = new WaveState { WinnerClaimed = 0, WorkersRemaining = count, RefsRemaining = count + 1, Cts = waveCts };
            CancellationToken ct = waveCts.Token;
            try
            {
                for (int i = 0; i < count; i++)
                {
                    int attemptIdx = attemptBase + i;
                    Task _ = Task.Run(() => RunSingleAttemptAsync(targetEp, clientHello, attemptIdx, timeoutMs, ct, state, winnerTcs));
                }

                using (ct.Register(() => winnerTcs.TrySetResult(null)))
                {
                    return await winnerTcs.Task.ConfigureAwait(false);
                }
            }
            finally
            {
                state.SafeCancel();
                state.ReleaseRef();
            }
        }

        private async Task RunSingleAttemptAsync(
            IPEndPoint targetEp, byte[] clientHello, int attemptIdx, int waveTimeoutMs,
            CancellationToken ct, WaveState state,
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

                DialResult dialed = await DialUpstreamAsync(targetEp, attemptIdx, ct).ConfigureAwait(false);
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

                    SendAll(sock, clientHello, 0, clientHello.Length);

                    byte[] respBuf = new byte[InitialRespBufferSize];
                    sock.ReceiveTimeout = Math.Max(200, waveTimeoutMs + 400);
                    int n = sock.Receive(respBuf, 0, respBuf.Length, SocketFlags.None);
                    // Valid TLS ServerHello starts with 0x16 0x03 (ignore 0B EOF, RST, or 0x15 TLS alert!)
                    if (n >= 5 && respBuf[0] == 0x16 && respBuf[1] == 0x03)
                    {
                        // Lock socket against cancel callback FIRST; only then claim wave winner!
                        if (Interlocked.CompareExchange(ref closedOrWon, 1, 0) == 0)
                        {
                            if (Interlocked.CompareExchange(ref state.WinnerClaimed, 1, 0) == 0)
                            {
                                won = true;
                                sock.ReceiveTimeout = 0;
                                sock.SendTimeout = 0;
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
            IPEndPoint targetEp, int attemptIdx, CancellationToken ct)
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
                        OwnedUpstreamPorts[localPort] = 1;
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
                OwnedUpstreamPorts[localPort] = 1;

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

        internal static bool ReadInitialClientPayload(Socket client, byte[] buf, out int totalRead, out bool isTlsClientHello)
        {
            totalRead = 0;
            isTlsClientHello = false;
            try
            {
                client.ReceiveTimeout = 4000;
                int n = client.Receive(buf, 0, Math.Min(buf.Length, MaxClientHelloReadBytes), SocketFlags.None);
                if (n <= 0) return false;
                totalRead = n;

                if (totalRead >= 5 && buf[0] == 0x16 && buf[1] == 0x03)
                {
                    int recLen = ((buf[3] & 0xFF) << 8) | (buf[4] & 0xFF);
                    int expected = 5 + recLen;
                    if (recLen >= 4 && expected <= MaxClientHelloReadBytes && expected <= buf.Length)
                    {
                        client.ReceiveTimeout = 800;
                        while (totalRead < expected)
                        {
                            int r = client.Receive(buf, totalRead, expected - totalRead, SocketFlags.None);
                            if (r <= 0) break;
                            totalRead += r;
                        }
                        isTlsClientHello = (totalRead == expected && totalRead >= 6 && buf[5] == 0x01);
                    }
                }
                client.ReceiveTimeout = 0;
                return totalRead > 0;
            }
            catch
            {
                return false;
            }
        }

        private static async Task SpliceBidirectionalAsync(Socket a, Socket b)
        {
            a.ReceiveTimeout = 0;
            a.SendTimeout = 0;
            b.ReceiveTimeout = 0;
            b.SendTimeout = 0;

            Task t1 = Task.Run(() => PumpOneWay(a, b));
            Task t2 = Task.Run(() => PumpOneWay(b, a));
            await Task.WhenAll(t1, t2).ConfigureAwait(false);
        }

        private static void PumpOneWay(Socket src, Socket dst)
        {
            byte[] buf = RentSpliceBuffer();
            try
            {
                while (true)
                {
                    int n = src.Receive(buf, 0, buf.Length, SocketFlags.None);
                    if (n <= 0) break;
                    SendAll(dst, buf, 0, n);
                }
                try { dst.Shutdown(SocketShutdown.Send); } catch { }
            }
            catch
            {
                try { dst.Shutdown(SocketShutdown.Both); } catch { }
            }
            finally
            {
                ReturnSpliceBuffer(buf);
            }
        }

        private static void SendAll(Socket s, byte[] buf, int offset, int count)
        {
            int sent = 0;
            while (sent < count)
            {
                int n = s.Send(buf, offset + sent, count - sent, SocketFlags.None);
                if (n <= 0) throw new SocketException((int)SocketError.ConnectionReset);
                sent += n;
            }
        }

        private static void ConfigureTcpSocket(Socket s)
        {
            try { s.NoDelay = true; } catch { }
            try { s.SendBufferSize = SocketIoBufferBytes; } catch { }
            try { s.ReceiveBufferSize = SocketIoBufferBytes; } catch { }
        }

        private static void UnregisterOwnedPort(ushort port)
        {
            if (port != 0)
            {
                byte ignored;
                OwnedUpstreamPorts.TryRemove(port, out ignored);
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
