using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.V6
{
    public sealed class TelegramBridge : IDisposable
    {
        public const string PrimaryWssEdgeIp = "149.154.167.220";
        private static readonly IPAddress PrimaryWssEdgeAddr = IPAddress.Parse(PrimaryWssEdgeIp);
        private const int TargetWarmPerDc = 3;
        private const int TargetWarmMediaPerDc = 2;
        private const int MaxPoolSize = 16;
        private const int PoolMaxAgeMs = 45000;
        private const int PoolMaintIntervalMs = 5000;
        private const int PooledZeroReplyTimeoutMs = 450;
        private const int DirectZeroReplyTimeoutMs = 8000;
        private const int StreamBufBytes = 32768;
        private const int MaxConcurrentDials = 64;
        private const int MaxBgPoolConcurrentDials = 6;
        private const int DialTimeoutMs = 4000;
        private const short BypassOwnTtl = 117;
        private static readonly RNGCryptoServiceProvider _syncRng = new RNGCryptoServiceProvider();
        private static readonly object _syncRngLock = new object();

        internal static readonly string[] Dc2Hosts = { "kws2.web.telegram.org", "zws2.web.telegram.org", "venus.web.telegram.org" };
        internal static readonly string[] Dc2MediaHosts = { "kws2-1.web.telegram.org", "zws2-1.web.telegram.org", "venus-1.web.telegram.org" };
        internal static readonly string[] Dc4Hosts = { "kws4.web.telegram.org", "zws4.web.telegram.org", "vesta.web.telegram.org" };
        internal static readonly string[] Dc4MediaHosts = { "kws4-1.web.telegram.org", "zws4-1.web.telegram.org", "vesta-1.web.telegram.org" };

        private sealed class PooledWs
        {
            public SslStream Ssl;
            public Socket Sock;
            public long CreatedTicks;
            public int DcId;
            public bool FromPool;
        }

        private sealed class NatTarget
        {
            public uint OrigDstIp;
            public ushort OrigDstPort;
            public long CreatedTicks;
        }

        private sealed class RelaySpec
        {
            public bool IsSocks5;
            public string Host;
            public int Port;
            public string User;
            public string Pass;
        }

        private readonly NetPulseConfig _config;
        private readonly LocalAuthDns _dns;
        private readonly Func<EngineSnapshot> _snapshotProvider;
        private readonly Action _onFocusRequested;
        private readonly Action _onShutdownRequested;
        private readonly Action<int> _onTabRequested;

        private readonly ConcurrentStack<PooledWs>[] _dcPools = new ConcurrentStack<PooledWs>[6];
        private readonly ConcurrentStack<PooledWs>[] _dcMediaPools = new ConcurrentStack<PooledWs>[6];
        private readonly int[] _inFlightByDc = new int[6];
        private readonly int[] _inFlightMediaByDc = new int[6];
        private readonly int[] _poolFailStreak = new int[12];
        private readonly long[] _poolRetryAfterSw = new long[12];
        private readonly int[] _hostIdx = new int[12];
        private readonly long[] _dc302CooldownUntilSw = new long[6];
        private readonly ConcurrentDictionary<ulong, NatTarget> _natByKey = new ConcurrentDictionary<ulong, NatTarget>();
        private readonly RNGCryptoServiceProvider _rng = new RNGCryptoServiceProvider();
        private readonly SemaphoreSlim _dialGate = new SemaphoreSlim(MaxConcurrentDials, MaxConcurrentDials);
        private readonly SemaphoreSlim _bgPoolDialGate = new SemaphoreSlim(MaxBgPoolConcurrentDials, MaxBgPoolConcurrentDials);
        private bool _disposed;

        private TcpListener _socksListener;
        private TcpListener _httpListener;
        private TcpListener _tgListener;
        private CancellationTokenSource _cts;
        private Timer _poolTimer;
        private RelaySpec _relay;
        private long _failovers;
        private long _activePipes;
        private long _natFlows;
        private readonly Action _touchTrafficAction;
        private long _lastTrafficSw;
        private int _poolRrCursor = -1;
        private int _poolMaintRunning;
        private volatile bool _running;
        private volatile bool _proxyEnabled = true;
        private volatile bool _vpnSymbiosisPaused;

        private void TouchTraffic()
        {
            Volatile.Write(ref _lastTrafficSw, Stopwatch.GetTimestamp());
        }

        private bool IsTrafficIdle()
        {
            return IsTrafficIdle(600);
        }

        private bool IsTrafficIdle(int idleSec)
        {
            long lastTraffic = Volatile.Read(ref _lastTrafficSw);
            return lastTraffic > 0 && ((Stopwatch.GetTimestamp() - lastTraffic) > (long)idleSec * Stopwatch.Frequency);
        }

        public void SetVpnSymbiosisPaused(bool paused)
        {
            _vpnSymbiosisPaused = paused;
        }

        internal int GetHostIndexForTest(int dcId, bool isMedia)
        {
            return Volatile.Read(ref _hostIdx[BucketIndex(dcId, isMedia)]);
        }

        internal void SetHostIndexForTest(int dcId, bool isMedia, int idx)
        {
            Volatile.Write(ref _hostIdx[BucketIndex(dcId, isMedia)], idx);
        }

        public Action<uint> OnEdgeHealthy;
        public int PoolReady
        {
            get
            {
                int sum = 0;
                for (int dc = 1; dc <= 5; dc++)
                    sum += _dcPools[dc].Count + _dcMediaPools[dc].Count;
                return sum;
            }
        }
        public long Failovers { get { return Interlocked.Read(ref _failovers); } }
        public long ActivePipes { get { return Interlocked.Read(ref _activePipes); } }
        public long NatFlows { get { return Interlocked.Read(ref _natFlows); } }
        public int ActiveNatPortCount { get { return _natByKey.Count; } }
        public bool IsRunning { get { return _running; } }
        public bool ProxyEnabled { get { return _proxyEnabled; } }

        public TelegramBridge(
            NetPulseConfig config,
            LocalAuthDns dns,
            Func<EngineSnapshot> snapshotProvider,
            Action onFocusRequested = null,
            Action onShutdownRequested = null,
            Action<int> onTabRequested = null)
        {
            _config = config ?? new NetPulseConfig();
            _dns = dns;
            _snapshotProvider = snapshotProvider;
            _onFocusRequested = onFocusRequested;
            _onShutdownRequested = onShutdownRequested;
            _onTabRequested = onTabRequested;
            _touchTrafficAction = TouchTraffic;
            for (int dc = 1; dc <= 5; dc++)
            {
                _dcPools[dc] = new ConcurrentStack<PooledWs>();
                _dcMediaPools[dc] = new ConcurrentStack<PooledWs>();
            }

            Volatile.Write(ref _relay, ParseRelayUri(_config.RelayUri));
        }

        public void SetProxyEnabled(bool enabled)
        {
            _proxyEnabled = enabled;
            if (enabled && _running) MaintainPoolAsync();
        }

        public void UpdateRelayUri(string relayUri)
        {
            _config.RelayUri = relayUri ?? "";
            Volatile.Write(ref _relay, ParseRelayUri(_config.RelayUri));
        }

        private static ulong MakeNatKey(uint origDstIp, ushort clientPort)
        {
            return ((ulong)origDstIp << 16) | clientPort;
        }

        public void RegisterNatClientPort(ushort clientPort, uint origDstIp, ushort origDstPort)
        {
            if (clientPort == 0 || origDstIp == 0) return;
            _natByKey[MakeNatKey(origDstIp, clientPort)] = new NatTarget
            {
                OrigDstIp = origDstIp,
                OrigDstPort = origDstPort == 0 ? (ushort)443 : origDstPort,
                CreatedTicks = DateTime.UtcNow.Ticks
            };
        }

        public bool TryGetNatTarget(uint remoteIpBe, ushort clientPort, out uint origDstIp, out ushort origDstPort)
        {
            origDstIp = 0;
            origDstPort = 0;
            if (remoteIpBe == 0 || clientPort == 0) return false;
            NatTarget entry;
            if (!_natByKey.TryGetValue(MakeNatKey(remoteIpBe, clientPort), out entry) || entry == null) return false;
            origDstIp = entry.OrigDstIp;
            origDstPort = entry.OrigDstPort;
            return true;
        }

        public bool TryGetNatTarget(ushort clientPort, out uint origDstIp, out ushort origDstPort)
        {
            origDstIp = 0;
            origDstPort = 0;
            foreach (var kv in _natByKey)
            {
                if ((ushort)(kv.Key & 0xFFFFu) == clientPort && kv.Value != null)
                {
                    origDstIp = kv.Value.OrigDstIp;
                    origDstPort = kv.Value.OrigDstPort;
                    return true;
                }
            }
            return false;
        }

        public void RemoveNatClientPort(ushort clientPort, uint origDstIp)
        {
            NatTarget ignored;
            _natByKey.TryRemove(MakeNatKey(origDstIp, clientPort), out ignored);
        }

        public void RemoveNatClientPort(ushort clientPort)
        {
            foreach (var kv in _natByKey)
            {
                if ((ushort)(kv.Key & 0xFFFFu) == clientPort)
                {
                    NatTarget ignored;
                    _natByKey.TryRemove(kv.Key, out ignored);
                }
            }
        }

        public bool TryCheckLocalBridgeHealth(out string detail)
        {
            if (!_running)
            {
                detail = "stopped";
                return false;
            }
            bool httpOk = _httpListener != null;
            bool socksOk = _socksListener != null;
            bool tgOk = _tgListener != null;
            int pool = PoolReady;
            int natCount = _natByKey.Count;
            if (!httpOk || (_proxyEnabled && (!socksOk || !tgOk)))
            {
                detail = string.Format("listener down (http={0}, socks={1}, tg={2})", httpOk, socksOk, tgOk);
                return false;
            }
            detail = string.Format("ok (proxy={0}, pool={1}, nat={2})", _proxyEnabled ? "on" : "off", pool, natCount);
            return true;
        }

        public void Start()
        {
            if (_running) return;
            _cts = new CancellationTokenSource();
            _running = true;

            _socksListener = StartListenerResilient(IPAddress.Loopback, _config.SocksPort, AcceptSocksLoopAsync, p => _config.SocksPort = p);
            _httpListener = StartListenerResilient(IPAddress.Loopback, _config.HttpPort, AcceptHttpLoopAsync, p => _config.HttpPort = p);
            // Bind TgWssPort on IPAddress.Any so Plane 2 rewritten packets (dst = localNicIp, src = origDstIp)
            // are accepted by Windows tcpip.sys. Security enforced in HandleTgWssClientAsync.
            _tgListener = StartListenerResilient(IPAddress.Any, _config.TgWssPort, AcceptTgLoopAsync, p => _config.TgWssPort = p);

            _poolTimer = new Timer(_ => MaintainPoolAsync(), null, 350, PoolMaintIntervalMs);
        }

        public void Stop()
        {
            if (!_running) return;
            _running = false;
            try { _cts?.Cancel(); } catch { }
            try { _poolTimer?.Dispose(); } catch { }
            _poolTimer = null;
            SafeStop(_socksListener);
            SafeStop(_httpListener);
            SafeStop(_tgListener);
            for (int dc = 1; dc <= 5; dc++)
            {
                DrainPool(_dcPools[dc]);
                DrainPool(_dcMediaPools[dc]);
            }
            _natByKey.Clear();
            try { _cts?.Dispose(); } catch { }
            _cts = null;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            Stop();
            try { _rng.Dispose(); } catch { }
            try { _dialGate.Dispose(); } catch { }
            try { _bgPoolDialGate.Dispose(); } catch { }
        }

        private TcpListener StartListenerResilient(IPAddress bindIp, int preferredPort, Func<TcpListener, CancellationToken, Task> loop, Action<int> onBoundPort)
        {
            int basePort = preferredPort > 0 ? preferredPort : 10808;
            for (int delta = 0; delta <= 16; delta++)
            {
                int p = basePort + delta;
                if (p > 65000) p = p % 50000 + 20000;
                try
                {
                    var l = StartListener(bindIp, p, loop);
                    if (l != null)
                    {
                        int actual = ((IPEndPoint)l.LocalEndpoint).Port;
                        if (onBoundPort != null) onBoundPort(actual);
                        if (actual != preferredPort)
                            RingLog.Info("Proxy listener port " + preferredPort + " busy -> bound on " + actual);
                        return l;
                    }
                }
                catch (SocketException) { }
                catch { }
            }
            return null;
        }

        private TcpListener StartListener(IPAddress bindIp, int port, Func<TcpListener, CancellationToken, Task> loop)
        {
            if (port <= 0) return null;
            var l = new TcpListener(bindIp, port);
            l.Start(512);
            CancellationToken tok = _cts.Token;
            Task.Run(() => loop(l, tok));
            return l;
        }

        private static void SafeStop(TcpListener l)
        {
            if (l != null) { try { l.Stop(); } catch { } }
        }

        private async Task AcceptSocksLoopAsync(TcpListener listener, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient cli = null;
                try { cli = await listener.AcceptTcpClientAsync().ConfigureAwait(false); }
                catch { if (ct.IsCancellationRequested) break; continue; }
                var captured = cli;
                var _ = Task.Run(() => HandleSocksClientAsync(captured, ct));
            }
        }

        private async Task AcceptHttpLoopAsync(TcpListener listener, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient cli = null;
                try { cli = await listener.AcceptTcpClientAsync().ConfigureAwait(false); }
                catch { if (ct.IsCancellationRequested) break; continue; }
                var captured = cli;
                var _ = Task.Run(() => HandleHttpClientAsync(captured, ct));
            }
        }

        private async Task AcceptTgLoopAsync(TcpListener listener, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient cli = null;
                try { cli = await listener.AcceptTcpClientAsync().ConfigureAwait(false); }
                catch { if (ct.IsCancellationRequested) break; continue; }
                var captured = cli;
                var _ = Task.Run(() => HandleTgWssClientAsync(captured, ct));
            }
        }

        private RelaySpec GetActiveRelay()
        {
            return Volatile.Read(ref _relay);
        }

        private async Task HandleHttpClientAsync(TcpClient client, CancellationToken ct)
        {
            Interlocked.Increment(ref _activePipes);
            try
            {
                using (client)
                {
                    client.NoDelay = true;
                    NetworkStream ns = client.GetStream();
                    string header;
                    using (var hdrCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                    using (hdrCts.Token.Register(() => { try { client.Close(); } catch { } }))
                    {
                        hdrCts.CancelAfter(10000);
                        header = await ReadHeaderBlockAsync(ns, 8192, hdrCts.Token).ConfigureAwait(false);
                    }
                    if (string.IsNullOrEmpty(header)) return;

                    string[] lines = header.Split(new[] { "\r\n" }, StringSplitOptions.None);
                    if (lines.Length == 0) return;
                    string[] req = lines[0].Split(' ');
                    if (req.Length < 2) return;

                    string method = req[0].ToUpperInvariant();
                    string target = req[1];

                    // Control plane endpoints stay alive even when proxy/L4 protection is OFF.
                    if (method == "GET" && (target == "/status" || target.StartsWith("/status?", StringComparison.Ordinal)))
                    {
                        await SendJsonResponseAsync(ns, 200, "OK", BuildStatusJson(), ct).ConfigureAwait(false);
                        return;
                    }

                    if (method == "POST" && (target == "/focus" || target.StartsWith("/focus?", StringComparison.Ordinal)))
                    {
                        var cb = _onFocusRequested;
                        if (cb != null) ThreadPool.QueueUserWorkItem(_ => { try { cb(); } catch { } });
                        await SendJsonResponseAsync(ns, 200, "OK", "{\"ok\":true}", ct).ConfigureAwait(false);
                        return;
                    }

                    if (method == "POST" && (target == "/shutdown" || target.StartsWith("/shutdown?", StringComparison.Ordinal)))
                    {
                        var cb = _onShutdownRequested;
                        if (cb != null) ThreadPool.QueueUserWorkItem(_ => { try { cb(); } catch { } });
                        await SendJsonResponseAsync(ns, 200, "OK", "{\"ok\":true}", ct).ConfigureAwait(false);
                        return;
                    }

                    if (method == "POST" && (target.StartsWith("/tab?", StringComparison.Ordinal) || target.StartsWith("/tab/", StringComparison.Ordinal)))
                    {
                        int tabIdx = -1;
                        if (target.StartsWith("/tab/", StringComparison.Ordinal))
                        {
                            string seg = target.Substring(5);
                            int q = seg.IndexOf('?');
                            if (q >= 0) seg = seg.Substring(0, q);
                            int.TryParse(seg, out tabIdx);
                        }
                        else
                        {
                            int eq = target.IndexOf("i=", StringComparison.Ordinal);
                            if (eq >= 0)
                            {
                                string rest = target.Substring(eq + 2);
                                int amp = rest.IndexOf('&');
                                if (amp >= 0) rest = rest.Substring(0, amp);
                                int.TryParse(rest, out tabIdx);
                            }
                        }
                        if (tabIdx >= 0 && tabIdx <= 5)
                        {
                            var cb = _onTabRequested;
                            int capturedTab = tabIdx;
                            if (cb != null) ThreadPool.QueueUserWorkItem(_ => { try { cb(capturedTab); } catch { } });
                            await SendJsonResponseAsync(ns, 200, "OK", "{\"ok\":true,\"tab\":" + tabIdx + "}", ct).ConfigureAwait(false);
                            return;
                        }
                        await SendJsonResponseAsync(ns, 400, "Bad Request", "{\"ok\":false}", ct).ConfigureAwait(false);
                        return;
                    }

                    if (method == "CONNECT")
                    {
                        if (!_proxyEnabled)
                        {
                            byte[] off = Encoding.ASCII.GetBytes("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            await ns.WriteAsync(off, 0, off.Length, ct).ConfigureAwait(false);
                            return;
                        }

                        string host;
                        int port;
                        ParseHostPort(target, 443, out host, out port);
                        if (string.IsNullOrEmpty(host)) return;

                        RelaySpec relay = GetActiveRelay();
                        if (IsTelegramHostOrIp(host) && relay == null)
                        {
                            TouchTraffic();
                            int dc = DetectDc(host);
                            if (!IpUtil.IsTelegramWssSupportedDc(dc))
                            {
                                byte[] bad = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                                await ns.WriteAsync(bad, 0, bad.Length, ct).ConfigureAwait(false);
                                return;
                            }
                            byte[] okBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                            await ns.WriteAsync(okBytes, 0, okBytes.Length, ct).ConfigureAwait(false);
                            await BridgeRawOrWssAsync(ns, client.Client, dc, ct).ConfigureAwait(false);
                            return;
                        }

                        using (TcpClient upstream = await ConnectTargetAsync(host, port, ct).ConfigureAwait(false))
                        {
                            if (upstream == null)
                            {
                                byte[] bad = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                                await ns.WriteAsync(bad, 0, bad.Length, ct).ConfigureAwait(false);
                                return;
                            }
                            byte[] okBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                            await ns.WriteAsync(okBytes, 0, okBytes.Length, ct).ConfigureAwait(false);
                            await SpliceAsync(ns, upstream.GetStream(), ct).ConfigureAwait(false);
                        }
                        return;
                    }

                    byte[] nf = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    await ns.WriteAsync(nf, 0, nf.Length, ct).ConfigureAwait(false);
                }
            }
            catch { }
            finally { Interlocked.Decrement(ref _activePipes); }
        }

        private static async Task SendJsonResponseAsync(NetworkStream ns, int code, string reason, string body, CancellationToken ct)
        {
            byte[] json = Encoding.UTF8.GetBytes(body);
            string resp = string.Format(
                "HTTP/1.1 {0} {1}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {2}\r\n\r\n",
                code, reason, json.Length);
            byte[] hdrBytes = Encoding.ASCII.GetBytes(resp);
            await ns.WriteAsync(hdrBytes, 0, hdrBytes.Length, ct).ConfigureAwait(false);
            await ns.WriteAsync(json, 0, json.Length, ct).ConfigureAwait(false);
        }

        private async Task HandleSocksClientAsync(TcpClient client, CancellationToken ct)
        {
            Interlocked.Increment(ref _activePipes);
            try
            {
                using (client)
                {
                    if (!_proxyEnabled) return;
                    client.NoDelay = true;
                    NetworkStream ns = client.GetStream();
                    string host;
                    int port;
                    using (var hdrCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                    using (hdrCts.Token.Register(() => { try { client.Close(); } catch { } }))
                    {
                        hdrCts.CancelAfter(10000);
                        CancellationToken hct = hdrCts.Token;
                        byte[] greet = new byte[2];
                        if (!await ReadExactAsync(ns, greet, 0, 2, hct).ConfigureAwait(false) || greet[0] != 5) return;
                        byte[] methods = new byte[greet[1]];
                        if (greet[1] > 0 && !await ReadExactAsync(ns, methods, 0, greet[1], hct).ConfigureAwait(false)) return;
                        await ns.WriteAsync(new byte[] { 5, 0 }, 0, 2, hct).ConfigureAwait(false);

                        byte[] req = new byte[4];
                        if (!await ReadExactAsync(ns, req, 0, 4, hct).ConfigureAwait(false) || req[0] != 5 || req[1] != 1) return;

                        if (req[3] == 1)
                        {
                            byte[] ip4 = new byte[4];
                            if (!await ReadExactAsync(ns, ip4, 0, 4, hct).ConfigureAwait(false)) return;
                            host = new IPAddress(ip4).ToString();
                        }
                        else if (req[3] == 3)
                        {
                            byte[] l = new byte[1];
                            if (!await ReadExactAsync(ns, l, 0, 1, hct).ConfigureAwait(false)) return;
                            byte[] name = new byte[l[0]];
                            if (!await ReadExactAsync(ns, name, 0, l[0], hct).ConfigureAwait(false)) return;
                            host = Encoding.ASCII.GetString(name);
                        }
                        else if (req[3] == 4)
                        {
                            byte[] ip6 = new byte[16];
                            if (!await ReadExactAsync(ns, ip6, 0, 16, hct).ConfigureAwait(false)) return;
                            host = new IPAddress(ip6).ToString();
                        }
                        else return;

                        byte[] portBuf = new byte[2];
                        if (!await ReadExactAsync(ns, portBuf, 0, 2, hct).ConfigureAwait(false)) return;
                        port = IpUtil.ToUInt16Be(portBuf, 0);
                    }

                    RelaySpec relay = GetActiveRelay();
                    if (IsTelegramHostOrIp(host) && relay == null)
                    {
                        TouchTraffic();
                        int dc = DetectDc(host);
                        if (!IpUtil.IsTelegramWssSupportedDc(dc))
                        {
                            byte[] fail = new byte[] { 5, 5, 0, 1, 0, 0, 0, 0, 0, 0 };
                            await ns.WriteAsync(fail, 0, fail.Length, ct).ConfigureAwait(false);
                            return;
                        }
                        byte[] ok = new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
                        await ns.WriteAsync(ok, 0, ok.Length, ct).ConfigureAwait(false);
                        await BridgeRawOrWssAsync(ns, client.Client, dc, ct).ConfigureAwait(false);
                        return;
                    }

                    using (TcpClient upstream = await ConnectTargetAsync(host, port, ct).ConfigureAwait(false))
                    {
                        if (upstream == null)
                        {
                            byte[] fail = new byte[] { 5, 5, 0, 1, 0, 0, 0, 0, 0, 0 };
                            await ns.WriteAsync(fail, 0, fail.Length, ct).ConfigureAwait(false);
                            return;
                        }
                        byte[] ok = new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
                        await ns.WriteAsync(ok, 0, ok.Length, ct).ConfigureAwait(false);
                        await SpliceAsync(ns, upstream.GetStream(), ct).ConfigureAwait(false);
                    }
                }
            }
            catch { }
            finally { Interlocked.Decrement(ref _activePipes); }
        }

        private async Task HandleTgWssClientAsync(TcpClient client, CancellationToken ct)
        {
            Interlocked.Increment(ref _activePipes);
            try
            {
                using (client)
                {
                    if (!_proxyEnabled) return;

                    var remoteEp = client.Client.RemoteEndPoint as IPEndPoint;
                    if (remoteEp == null) return;
                    ushort clientPort = (ushort)remoteEp.Port;
                    bool isLoopback = IPAddress.IsLoopback(remoteEp.Address);

                    uint remoteIpBe = remoteEp.AddressFamily == AddressFamily.InterNetwork
                        ? IpUtil.ParseIpv4Be(remoteEp.Address.ToString())
                        : 0u;
                    uint origDstIp = 0;
                    ushort origDstPort = 0;
                    bool isNat = remoteIpBe != 0 && TryGetNatTarget(remoteIpBe, clientPort, out origDstIp, out origDstPort);

                    // Security gate: allow only loopback OR exact (OrigDstIp, ClientPort) Plane 2 NAT entries.
                    if (!isLoopback && !isNat) return;

                    client.NoDelay = true;
                    ConfigureSocketBuffersAndKeepAlive(client.Client);
                    TouchTraffic();
                    if (isNat) Interlocked.Increment(ref _natFlows);

                    RelaySpec relay = GetActiveRelay();
                    if (relay != null && isNat)
                    {
                        string dstHost = IpUtil.FormatIpv4Be(origDstIp);
                        using (TcpClient upstream = await ConnectViaRelayAsync(relay, dstHost, origDstPort, ct).ConfigureAwait(false))
                        {
                            if (upstream == null)
                            {
                                Interlocked.Increment(ref _failovers);
                                return;
                            }
                            await SpliceAsync(client.GetStream(), upstream.GetStream(), ct).ConfigureAwait(false);
                        }
                        return;
                    }

                    int dcId = isNat ? DetectDcFromIp(origDstIp) : 2;
                    await BridgeRawOrWssAsync(client.GetStream(), client.Client, dcId, ct).ConfigureAwait(false);
                }
            }
            catch { }
            finally { Interlocked.Decrement(ref _activePipes); }
        }

        private static void ConfigureSocketBuffersAndKeepAlive(Socket s)
        {
            if (s == null) return;
            try { s.NoDelay = true; } catch { }
            try { s.IOControl((IOControlCode)unchecked((int)0x98000017), BitConverter.GetBytes(1), null); } catch { }
            try
            {
                s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                byte[] ka = new byte[12];
                BitConverter.GetBytes((uint)1).CopyTo(ka, 0);      // on/off
                BitConverter.GetBytes((uint)45000).CopyTo(ka, 4);  // idle 45s
                BitConverter.GetBytes((uint)5000).CopyTo(ka, 8);   // interval 5s
                s.IOControl(IOControlCode.KeepAliveValues, ka, null);
            }
            catch { }
        }

        internal static bool TryParseMtProtoInit(byte[] buf, int len, out uint protoTag, out short rawDc, out byte[] encKey, out byte[] encIv)
        {
            protoTag = 0;
            rawDc = 0;
            encKey = null;
            encIv = null;
            if (buf == null || len < 64) return false;
            if (buf[0] == 0xEF) return false;
            if (buf[0] == 0x16 && buf[1] == 0x03) return false;
            if (buf[0] == (byte)'G' && buf[1] == (byte)'E' && buf[2] == (byte)'T' && buf[3] == (byte)' ') return false;
            if (buf[0] == (byte)'P' && buf[1] == (byte)'O' && buf[2] == (byte)'S' && buf[3] == (byte)'T') return false;
            if (buf[0] == (byte)'H' && buf[1] == (byte)'E' && buf[2] == (byte)'A' && buf[3] == (byte)'D') return false;
            if (buf[0] == (byte)'O' && buf[1] == (byte)'P' && buf[2] == (byte)'T' && buf[3] == (byte)'I') return false;

            try
            {
                byte[] key = new byte[32];
                byte[] iv = new byte[16];
                byte[] blk3Iv = new byte[16];
                Buffer.BlockCopy(buf, 8, key, 0, 32);
                Buffer.BlockCopy(buf, 40, iv, 0, 16);
                Buffer.BlockCopy(iv, 0, blk3Iv, 0, 16);
                // CTR block #3 (bytes 48..63): big-endian 128-bit increment by 3.
                int carry = 3;
                for (int i = 15; i >= 0 && carry > 0; i--)
                {
                    int sum = blk3Iv[i] + carry;
                    blk3Iv[i] = (byte)(sum & 0xFF);
                    carry = sum >> 8;
                }

                byte[] keystream = new byte[16];
                using (var aes = new RijndaelManaged())
                {
                    aes.KeySize = 256;
                    aes.BlockSize = 128;
                    aes.Mode = CipherMode.ECB;
                    aes.Padding = PaddingMode.None;
                    using (var enc = aes.CreateEncryptor(key, null))
                    {
                        enc.TransformBlock(blk3Iv, 0, 16, keystream, 0);
                    }
                }

                byte d0 = (byte)(buf[56] ^ keystream[8]);
                byte d1 = (byte)(buf[57] ^ keystream[9]);
                byte d2 = (byte)(buf[58] ^ keystream[10]);
                byte d3 = (byte)(buf[59] ^ keystream[11]);
                uint tag = ((uint)d0 << 24) | ((uint)d1 << 16) | ((uint)d2 << 8) | d3;
                if (tag != MtProtoStreamSplitter.ProtoAbridged &&
                    tag != MtProtoStreamSplitter.ProtoIntermediate &&
                    tag != MtProtoStreamSplitter.ProtoPadded)
                    return false;

                byte d4 = (byte)(buf[60] ^ keystream[12]);
                byte d5 = (byte)(buf[61] ^ keystream[13]);
                protoTag = tag;
                rawDc = (short)(d4 | (d5 << 8));
                encKey = key;
                encIv = iv;
                return true;
            }
            catch { }
            return false;
        }

        internal static bool TryExtractMtProtoInitDc(byte[] buf, int len, out int dcId, out bool isMedia)
        {
            dcId = 0;
            isMedia = false;
            uint protoTag;
            short rawDc;
            byte[] key;
            byte[] iv;
            if (!TryParseMtProtoInit(buf, len, out protoTag, out rawDc, out key, out iv))
                return false;
            int absDc = Math.Abs((int)rawDc);
            if (absDc >= 1 && absDc <= 5)
            {
                dcId = absDc;
                isMedia = rawDc < 0;
                return true;
            }
            return false;
        }

        internal sealed class MtProtoStreamSplitter : IDisposable
        {
            public const uint ProtoAbridged = 0xEFEFEFEFu;
            public const uint ProtoIntermediate = 0xEEEEEEEEu;
            public const uint ProtoPadded = 0xDDDDDDDDu;
            private const int MaxPacketBytes = 4 * 1024 * 1024;
            private const int CompactThreshold = 16384;

            private readonly uint _protoTag;
            private readonly RijndaelManaged _aes;
            private readonly ICryptoTransform _ecb;
            private readonly byte[] _ctr = new byte[16];
            private readonly byte[] _ks = new byte[16];
            private int _ksPos = 16;

            private byte[] _cipherBuf = new byte[4096];
            private readonly byte[] _hdr = new byte[4];
            private int _hdrDecodedLen;
            private int _pendingPktLen;
            private int _head;
            private int _tail;
            private bool _disabled;
            private bool _disposed;

            internal int BufferCapacityForTest => _cipherBuf.Length;

            public MtProtoStreamSplitter(uint protoTag, byte[] encKey, byte[] encIv)
            {
                _protoTag = protoTag;
                Buffer.BlockCopy(encIv, 0, _ctr, 0, 16);
                // Fast-forward CTR by 4 blocks (64 bytes of obfuscated2 init already sent in Frame #1).
                IncrementCounter(4);
                _aes = new RijndaelManaged
                {
                    KeySize = 256,
                    BlockSize = 128,
                    Mode = CipherMode.ECB,
                    Padding = PaddingMode.None
                };
                _ecb = _aes.CreateEncryptor(encKey, null);
            }

            private void IncrementCounter(int delta)
            {
                int carry = delta;
                for (int i = 15; i >= 0 && carry > 0; i--)
                {
                    int sum = _ctr[i] + carry;
                    _ctr[i] = (byte)(sum & 0xFF);
                    carry = sum >> 8;
                }
            }

            private byte DecryptNextByte(byte cipherByte)
            {
                if (_ksPos >= 16)
                {
                    _ecb.TransformBlock(_ctr, 0, 16, _ks, 0);
                    IncrementCounter(1);
                    _ksPos = 0;
                }
                return (byte)(cipherByte ^ _ks[_ksPos++]);
            }

            private void SkipKeystream(int count)
            {
                if (count <= 0) return;
                int remInBlock = 16 - _ksPos;
                if (count < remInBlock)
                {
                    _ksPos += count;
                    return;
                }
                int after = count - remInBlock;
                int fullBlocks = after >> 4;
                int tailBytes = after & 15;
                if (fullBlocks > 0) IncrementCounter(fullBlocks);
                if (tailBytes > 0)
                {
                    _ecb.TransformBlock(_ctr, 0, 16, _ks, 0);
                    IncrementCounter(1);
                    _ksPos = tailBytes;
                }
                else
                {
                    _ksPos = 16;
                }
            }

            private void EnsureCapacity(int addLen)
            {
                if (_tail + addLen <= _cipherBuf.Length) return;
                int avail = _tail - _head;
                if (_head > 0 && avail + addLen <= _cipherBuf.Length)
                {
                    if (avail > 0)
                        Buffer.BlockCopy(_cipherBuf, _head, _cipherBuf, 0, avail);
                    _head = 0;
                    _tail = avail;
                    return;
                }
                int needed = avail + addLen;
                int nextCap = _cipherBuf.Length;
                while (nextCap < needed) nextCap = nextCap < 65536 ? nextCap * 2 : nextCap + 65536;
                byte[] nextC = new byte[nextCap];
                if (avail > 0)
                    Buffer.BlockCopy(_cipherBuf, _head, nextC, 0, avail);
                _cipherBuf = nextC;
                _head = 0;
                _tail = avail;
            }

            public List<byte[]> Feed(byte[] cipher, int off, int len)
            {
                var parts = new List<byte[]>(4);
                if (cipher == null || len <= 0) return parts;
                if (_disabled || _disposed)
                {
                    byte[] passthrough = new byte[len];
                    Buffer.BlockCopy(cipher, off, passthrough, 0, len);
                    parts.Add(passthrough);
                    return parts;
                }

                EnsureCapacity(len);
                Buffer.BlockCopy(cipher, off, _cipherBuf, _tail, len);
                _tail += len;

                while (_head < _tail)
                {
                    int avail = _tail - _head;
                    if (_pendingPktLen == 0)
                    {
                        int hdrLen;
                        int payloadLen;

                        if (_protoTag == ProtoAbridged)
                        {
                            if (_hdrDecodedLen == 0)
                            {
                                _hdr[0] = DecryptNextByte(_cipherBuf[_head]);
                                _hdrDecodedLen = 1;
                            }
                            int tag = _hdr[0] & 0x7F;
                            if (tag == 0x7F)
                            {
                                while (_hdrDecodedLen < 4 && _hdrDecodedLen < avail)
                                {
                                    _hdr[_hdrDecodedLen] = DecryptNextByte(_cipherBuf[_head + _hdrDecodedLen]);
                                    _hdrDecodedLen++;
                                }
                                if (_hdrDecodedLen < 4) break;
                                int words = _hdr[1] | (_hdr[2] << 8) | (_hdr[3] << 16);
                                payloadLen = words * 4;
                                hdrLen = 4;
                            }
                            else
                            {
                                payloadLen = tag * 4;
                                hdrLen = 1;
                            }
                        }
                        else if (_protoTag == ProtoIntermediate || _protoTag == ProtoPadded)
                        {
                            while (_hdrDecodedLen < 4 && _hdrDecodedLen < avail)
                            {
                                _hdr[_hdrDecodedLen] = DecryptNextByte(_cipherBuf[_head + _hdrDecodedLen]);
                                _hdrDecodedLen++;
                            }
                            if (_hdrDecodedLen < 4) break;
                            uint rawLen = ((uint)_hdr[0] |
                                          ((uint)_hdr[1] << 8) |
                                          ((uint)_hdr[2] << 16) |
                                          ((uint)_hdr[3] << 24)) & 0x7FFFFFFFu;
                            if (rawLen == 0 || rawLen > MaxPacketBytes)
                            {
                                payloadLen = -1;
                                hdrLen = 4;
                            }
                            else
                            {
                                payloadLen = (int)rawLen;
                                hdrLen = 4;
                            }
                        }
                        else
                        {
                            payloadLen = -1;
                            hdrLen = 0;
                        }

                        if (payloadLen <= 0 || payloadLen > MaxPacketBytes)
                        {
                            byte[] rem = new byte[avail];
                            Buffer.BlockCopy(_cipherBuf, _head, rem, 0, avail);
                            parts.Add(rem);
                            _head = 0;
                            _tail = 0;
                            _hdrDecodedLen = 0;
                            _pendingPktLen = 0;
                            _disabled = true;
                            break;
                        }

                        // O(1) CTR fast-forward across ciphertext payload without AES-ECB software decryption.
                        SkipKeystream(payloadLen);
                        _pendingPktLen = hdrLen + payloadLen;
                        _hdrDecodedLen = 0;
                    }

                    if (avail < _pendingPktLen) break;

                    byte[] pkt = new byte[_pendingPktLen];
                    Buffer.BlockCopy(_cipherBuf, _head, pkt, 0, _pendingPktLen);
                    parts.Add(pkt);
                    _head += _pendingPktLen;
                    _pendingPktLen = 0;
                }

                if (_head == _tail)
                {
                    _head = 0;
                    _tail = 0;
                    if (_cipherBuf.Length > 65536)
                        _cipherBuf = new byte[4096];
                }
                else if (_head >= CompactThreshold)
                {
                    int rem = _tail - _head;
                    Buffer.BlockCopy(_cipherBuf, _head, _cipherBuf, 0, rem);
                    _head = 0;
                    _tail = rem;
                }

                return parts;
            }

            public byte[] FlushRemaining()
            {
                int rem = _tail - _head;
                if (rem <= 0) return null;
                byte[] tail = new byte[rem];
                Buffer.BlockCopy(_cipherBuf, _head, tail, 0, rem);
                _head = 0;
                _tail = 0;
                _hdrDecodedLen = 0;
                _pendingPktLen = 0;
                return tail;
            }

            public void Dispose()
            {
                if (_disposed) return;
                _disposed = true;
                try { _ecb?.Dispose(); } catch { }
                try { _aes?.Dispose(); } catch { }
            }
        }

        internal static bool IsIncompatibleWssPayload(byte[] buf, int len)
        {
            if (buf == null || len < 4) return false;
            if (buf[0] == 0x16 && buf[1] == 0x03) return true; // TLS inside raw WSS bridge
            if (buf[0] == (byte)'P' && buf[1] == (byte)'O' && buf[2] == (byte)'S' && buf[3] == (byte)'T') return true;
            if (buf[0] == (byte)'G' && buf[1] == (byte)'E' && buf[2] == (byte)'T' && buf[3] == (byte)' ') return true;
            if (buf[0] == (byte)'H' && buf[1] == (byte)'E' && buf[2] == (byte)'A' && buf[3] == (byte)'D') return true;
            if (buf[0] == (byte)'O' && buf[1] == (byte)'P' && buf[2] == (byte)'T' && buf[3] == (byte)'I') return true;
            return false;
        }

        internal sealed class ClientReplayBuffer
        {
            private const int MaxReplayBytes = 16384;
            private readonly object _lock = new object();
            private readonly MemoryStream _ms = new MemoryStream(2048);
            private bool _overflow;

            public void Append(byte[] data, int off, int len)
            {
                if (data == null || len <= 0) return;
                lock (_lock)
                {
                    if (_overflow) return;
                    if (_ms.Length + len > MaxReplayBytes) { _overflow = true; return; }
                    _ms.Write(data, off, len);
                }
            }

            public bool TrySnapshot(out byte[] bytes)
            {
                lock (_lock)
                {
                    if (_overflow) { bytes = null; return false; }
                    bytes = _ms.ToArray();
                    return true;
                }
            }
        }

        internal sealed class PendingClientRead
        {
            public byte[] Buf;
            public int BufOff;
            public bool BufPooled;
            public Task<int> Task;

            public void ReleaseOrphanedBuffer()
            {
                byte[] b = Buf;
                bool pooled = BufPooled;
                Task<int> t = Task;
                Buf = null;
                BufOff = 0;
                BufPooled = false;
                Task = null;
                if (!pooled || b == null) return;
                if (t == null || t.IsCompleted)
                {
                    if (t != null) { var ig = t.Exception; }
                    ByteBufferPool.Return(b);
                }
                else
                {
                    t.ContinueWith(done =>
                    {
                        var ig = done.Exception;
                        ByteBufferPool.Return(b);
                    }, TaskContinuationOptions.ExecuteSynchronously);
                }
            }
        }

        internal sealed class WsSessionState
        {
            public long LastClientWriteSw;
            public long LastServerReadSw;
            public int ClientClosed;
            public Action OnTraffic;

            public void RecordClientWrite()
            {
                Action cb = OnTraffic;
                if (cb != null) cb();
                long now = Stopwatch.GetTimestamp();
                long curWrite = Interlocked.Read(ref LastClientWriteSw);
                long curRead = Interlocked.Read(ref LastServerReadSw);
                if (curWrite == 0 || curWrite <= curRead)
                    Interlocked.Exchange(ref LastClientWriteSw, now);
            }

            public void RecordServerRead()
            {
                Action cb = OnTraffic;
                if (cb != null) cb();
                Interlocked.Exchange(ref LastServerReadSw, Stopwatch.GetTimestamp());
            }
        }

        private async Task BridgeRawOrWssAsync(NetworkStream clientNs, Socket clientSock, int fallbackDcId, CancellationToken ct)
        {
            byte[] firstBuf = new byte[4096];
            int firstLen = 0;
            bool clientClosedEarly = false;
            Task<int> pendingReadTask = null;
            int pendingReadOff = 0;

            try
            {
                // Pure-async accumulation (zero ThreadPool Poll!) up to 3000ms budget until the complete
                // 64-byte MTProto obfuscated2 init arrives so Frame 1 sent to 149.154.167.220 is never split < 64B.
                long deadlineSw = Stopwatch.GetTimestamp() + (long)(3000 * (Stopwatch.Frequency / 1000.0));
                while (firstLen < 64)
                {
                    long remTicks = deadlineSw - Stopwatch.GetTimestamp();
                    int remMs = remTicks > 0 ? (int)(remTicks * 1000L / Stopwatch.Frequency) : 0;
                    if (remMs <= 0) break;

                    pendingReadOff = firstLen;
                    pendingReadTask = clientNs.ReadAsync(firstBuf, pendingReadOff, firstBuf.Length - pendingReadOff, CancellationToken.None);
                    if (!pendingReadTask.IsCompleted)
                    {
                        using (var dCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                        {
                            await Task.WhenAny(pendingReadTask, Task.Delay(remMs, dCts.Token)).ConfigureAwait(false);
                            dCts.Cancel();
                        }
                    }

                    if (!pendingReadTask.IsCompleted)
                        break;

                    int got = await pendingReadTask.ConfigureAwait(false);
                    pendingReadTask = null;
                    if (got <= 0)
                    {
                        clientClosedEarly = true;
                        break;
                    }
                    firstLen += got;
                    if (firstLen >= 1 && firstBuf[0] == 0xEF)
                        break;
                    if (firstLen >= 4 && IsIncompatibleWssPayload(firstBuf, firstLen))
                        break;
                }
            }
            catch
            {
                pendingReadTask = null;
                clientClosedEarly = true;
            }

            var pendingRead = new PendingClientRead
            {
                Buf = pendingReadTask != null ? firstBuf : null,
                BufOff = pendingReadTask != null ? pendingReadOff : 0,
                BufPooled = false,
                Task = pendingReadTask
            };

            try
            {
                if (clientClosedEarly || ct.IsCancellationRequested) return;
                if (firstLen >= 4 && IsIncompatibleWssPayload(firstBuf, firstLen)) return;
                if (firstLen < 64) return;

                uint protoTag;
                short rawDc;
                byte[] encKey;
                byte[] encIv;
                bool isMedia = false;
                int targetDc = fallbackDcId;
                bool hasMtProtoInit = TryParseMtProtoInit(firstBuf, firstLen, out protoTag, out rawDc, out encKey, out encIv);
                if (hasMtProtoInit && rawDc != 0)
                {
                    int absDc = Math.Abs((int)rawDc);
                    // Never misroute unsupported DCs (DC1/3/5) onto DC2 WSS (causes -404 auth key destruction!).
                    if (!IpUtil.IsTelegramWssSupportedDc(absDc))
                        return;
                    targetDc = absDc;
                    isMedia = rawDc < 0;
                }

                byte[] initialSnapshot = firstBuf;
                if (firstLen > 0 && pendingRead.Task != null)
                {
                    initialSnapshot = new byte[firstLen];
                    Buffer.BlockCopy(firstBuf, 0, initialSnapshot, 0, firstLen);
                }

                var replay = new ClientReplayBuffer();
                if (firstLen > 0) replay.Append(initialSnapshot, 0, firstLen);

                // Up to 3 attempts: warm pool failover OR cold backup-host rotation if primary WSS dial returns null.
                bool coldRetryUsed = false;
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    PooledWs ws;
                    byte[] initData;
                    int initLen;
                    if (attempt == 0)
                    {
                        ws = await CheckoutOrDialWssAsync(targetDc, isMedia, ct).ConfigureAwait(false);
                        initData = initialSnapshot;
                        initLen = firstLen;
                    }
                    else
                    {
                        if (!replay.TrySnapshot(out initData) || (initData.Length == 0 && pendingRead.Task == null))
                            return;
                        initLen = initData.Length;
                        ws = await DialWssAsync(targetDc, DialTimeoutMs, ct, isMedia).ConfigureAwait(false);
                    }

                    bool fromPool = ws != null && ws.FromPool;
                    if (ws == null)
                    {
                        if (!coldRetryUsed && !ct.IsCancellationRequested && attempt < 2)
                        {
                            coldRetryUsed = true;
                            continue;
                        }
                        Interlocked.Increment(ref _failovers);
                        return;
                    }

                    ClientReplayBuffer activeReplay = (attempt == 0 && fromPool) ? replay : null;
                    uint maskSeed = NextMaskSeed();
                    long[] serverDataBytes = new long[1];
                    var sessionState = new WsSessionState { OnTraffic = _touchTrafficAction };
                    using (var splitter = hasMtProtoInit ? new MtProtoStreamSplitter(protoTag, encKey, encIv) : null)
                    {
                        try
                        {
                            bool ok = await RunSingleWsSessionAsync(
                                clientNs, clientSock, ws.Ssl, initData, initLen, maskSeed, serverDataBytes,
                                activeReplay, pendingRead, sessionState, fromPool, ct, splitter).ConfigureAwait(false);
                            DisposeWs(ws);

                            if (Volatile.Read(ref sessionState.ClientClosed) != 0)
                                return;

                            if (!ok)
                            {
                                if (fromPool && attempt == 0 && !ct.IsCancellationRequested)
                                {
                                    byte[] checkSnap;
                                    if (replay.TrySnapshot(out checkSnap) && (checkSnap.Length > 0 || pendingRead.Task != null))
                                        continue;
                                }
                                Interlocked.Increment(ref _failovers);
                                return;
                            }

                            byte[] retrySnap;
                            if (fromPool && attempt == 0 && Interlocked.Read(ref serverDataBytes[0]) == 0 &&
                                replay.TrySnapshot(out retrySnap) && (retrySnap.Length > 0 || pendingRead.Task != null) &&
                                !ct.IsCancellationRequested)
                                continue;
                            return;
                        }
                        finally
                        {
                            DisposeWs(ws);
                        }
                    }
                }
            }
            finally
            {
                try { if (clientSock != null) clientSock.Close(); } catch { }
                pendingRead.ReleaseOrphanedBuffer();
            }
        }

        internal static Task<bool> RunSingleWsSessionAsync(
            Stream clientStream,
            Socket clientSock,
            Stream wsStream,
            byte[] initBuf,
            int initLen,
            uint maskSeed,
            long[] serverDataBytes,
            ClientReplayBuffer replay,
            CancellationToken ct)
        {
            return RunSingleWsSessionAsync(
                clientStream, clientSock, wsStream, initBuf, initLen, maskSeed, serverDataBytes,
                replay, null, new WsSessionState(), false, ct);
        }

        internal static Task<bool> RunSingleWsSessionAsync(
            Stream clientStream,
            Socket clientSock,
            Stream wsStream,
            byte[] initBuf,
            int initLen,
            uint maskSeed,
            long[] serverDataBytes,
            ClientReplayBuffer replay,
            PendingClientRead pendingRead,
            WsSessionState state,
            bool fromPool,
            CancellationToken ct)
        {
            return RunSingleWsSessionAsync(
                clientStream, clientSock, wsStream, initBuf, initLen, maskSeed, serverDataBytes,
                replay, pendingRead, state, fromPool, ct, null);
        }

        private static async Task<uint> WriteWsFramesBatchAsync(Stream wsStream, List<byte[]> parts, uint maskSeed, CancellationToken ct)
        {
            long totalCap = 0;
            for (int i = 0; i < parts.Count; i++)
                totalCap += 14L + parts[i].Length;

            bool pooled = totalCap <= 65536;
            byte[] batch = pooled ? ByteBufferPool.Rent(65536) : new byte[totalCap];
            try
            {
                int off = 0;
                for (int i = 0; i < parts.Count; i++)
                {
                    byte[] part = parts[i];
                    off += BuildMaskedWsFrameAt(batch, off, 0x82, part, 0, part.Length, ref maskSeed);
                }
                if (off > 0)
                {
                    await wsStream.WriteAsync(batch, 0, off, ct).ConfigureAwait(false);
                }
                return maskSeed;
            }
            finally
            {
                if (pooled) ByteBufferPool.Return(batch);
            }
        }

        internal static async Task<bool> RunSingleWsSessionAsync(
            Stream clientStream,
            Socket clientSock,
            Stream wsStream,
            byte[] initBuf,
            int initLen,
            uint maskSeed,
            long[] serverDataBytes,
            ClientReplayBuffer replay,
            PendingClientRead pendingRead,
            WsSessionState state,
            bool fromPool,
            CancellationToken ct,
            MtProtoStreamSplitter splitter)
        {
            if (state == null) state = new WsSessionState();

            if (initLen > 0)
            {
                try
                {
                    if (splitter != null && initLen >= 64)
                    {
                        var initParts = new List<byte[]>(4);
                        byte[] init64 = new byte[64];
                        Buffer.BlockCopy(initBuf, 0, init64, 0, 64);
                        initParts.Add(init64);
                        if (initLen > 64)
                        {
                            List<byte[]> extra = splitter.Feed(initBuf, 64, initLen - 64);
                            for (int i = 0; i < extra.Count; i++) initParts.Add(extra[i]);
                        }
                        maskSeed = await WriteWsFramesBatchAsync(wsStream, initParts, maskSeed, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        bool pooledInit = 14 + initLen <= 65536;
                        byte[] initFrame = pooledInit ? ByteBufferPool.Rent(65536) : new byte[14 + initLen];
                        try
                        {
                            int fLen = BuildMaskedWsFrame(initFrame, 0x82, initBuf, 0, initLen, ref maskSeed);
                            await wsStream.WriteAsync(initFrame, 0, fLen, ct).ConfigureAwait(false);
                        }
                        finally
                        {
                            if (pooledInit) ByteBufferPool.Return(initFrame);
                        }
                    }
                    state.RecordClientWrite();
                }
                catch { return false; }
            }

            // Do NOT send client-initiated 0x89 WebSocket PING frames: Telegram's WSS gateway closes
            // the connection with FIN on 0x89. Use TCP SO_KEEPALIVE + Silent-Stall Watchdog instead.
            using (var pipeCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            using (var writeLock = new SemaphoreSlim(1, 1))
            {
                Timer watchdog = null;
                int switchedToSteady = 0;
                watchdog = new Timer(_ =>
                {
                    try
                    {
                        long srvBytes = Interlocked.Read(ref serverDataBytes[0]);
                        if (srvBytes > 0)
                        {
                            if (Interlocked.CompareExchange(ref switchedToSteady, 1, 0) == 0)
                            {
                                try { watchdog?.Change(2000, 2000); } catch { }
                                return;
                            }
                            long steadyCw = Interlocked.Read(ref state.LastClientWriteSw);
                            long steadySr = Interlocked.Read(ref state.LastServerReadSw);
                            if (steadyCw > 0 && steadyCw > steadySr &&
                                ((Stopwatch.GetTimestamp() - steadyCw) * 1000L / Stopwatch.Frequency) >= 25000L)
                            {
                                try { wsStream.Close(); } catch { }
                                try { if (clientSock != null) clientSock.Close(); } catch { }
                            }
                            return;
                        }
                        long cw = Interlocked.Read(ref state.LastClientWriteSw);
                        if (cw <= 0) return;
                        long elapsedMs = (Stopwatch.GetTimestamp() - cw) * 1000L / Stopwatch.Frequency;

                        if (fromPool && elapsedMs >= PooledZeroReplyTimeoutMs)
                        {
                            try { wsStream.Close(); } catch { }
                        }
                        else if (!fromPool && elapsedMs >= DirectZeroReplyTimeoutMs)
                        {
                            try { wsStream.Close(); } catch { }
                            try { if (clientSock != null) clientSock.Close(); } catch { }
                        }
                    }
                    catch { }
                }, null, 100, 100);

                Task c2s = null;
                Task s2c = null;
                try
                {
                    c2s = PumpClientToWsAsync(clientStream, wsStream, writeLock, maskSeed, serverDataBytes, replay, pendingRead, state, splitter, pipeCts.Token);
                    s2c = PumpWsToClientAsync(wsStream, clientStream, writeLock, unchecked(maskSeed ^ 0x9E3779B9u), serverDataBytes, state, pipeCts.Token);
                    await Task.WhenAny(c2s, s2c).ConfigureAwait(false);
                }
                finally
                {
                    try { watchdog.Dispose(); } catch { }
                }

                pipeCts.Cancel();
                try { wsStream.Close(); } catch { }

                bool clientClosed = Volatile.Read(ref state.ClientClosed) != 0;
                bool canRetryOnFreshWs = !clientClosed &&
                                         replay != null &&
                                         Interlocked.Read(ref serverDataBytes[0]) == 0;
                if (!canRetryOnFreshWs)
                {
                    try { if (clientSock != null) clientSock.Close(); } catch { }
                }

                if (c2s != null && s2c != null)
                {
                    try { await Task.WhenAll(c2s, s2c).ConfigureAwait(false); } catch { }
                }
            }
            return true;
        }

        private static async Task PumpClientToWsAsync(
            Stream client,
            Stream ws,
            SemaphoreSlim writeLock,
            uint maskState,
            long[] serverDataBytes,
            ClientReplayBuffer replay,
            PendingClientRead pendingRead,
            WsSessionState state,
            MtProtoStreamSplitter splitter,
            CancellationToken ct)
        {
            byte[] buf = ByteBufferPool.Rent(StreamBufBytes);
            bool bufOwnershipTransferred = false;
            byte[] frameBuf = ByteBufferPool.Rent(65536);
            int readCap = Math.Min(StreamBufBytes, buf.Length);
            var cancelTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (ct.Register(() => cancelTcs.TrySetResult(true)))
            {
                try
                {
                    while (!ct.IsCancellationRequested)
                    {
                        byte[] srcBuf;
                        int srcOff;
                        bool srcPooled;
                        Task<int> readTask;

                        if (pendingRead != null && pendingRead.Task != null)
                        {
                            srcBuf = pendingRead.Buf;
                            srcOff = pendingRead.BufOff;
                            srcPooled = pendingRead.BufPooled;
                            readTask = pendingRead.Task;
                            pendingRead.Buf = null;
                            pendingRead.BufOff = 0;
                            pendingRead.BufPooled = false;
                            pendingRead.Task = null;
                        }
                        else
                        {
                            srcBuf = buf;
                            srcOff = 0;
                            srcPooled = false;
                            readTask = client.ReadAsync(buf, 0, readCap, CancellationToken.None);
                        }

                        if (!readTask.IsCompleted && replay != null && Volatile.Read(ref serverDataBytes[0]) == 0)
                        {
                            Task done = await Task.WhenAny(readTask, cancelTcs.Task).ConfigureAwait(false);
                            if (done != readTask && !readTask.IsCompleted)
                            {
                                if (pendingRead != null)
                                {
                                    pendingRead.Buf = srcBuf;
                                    pendingRead.BufOff = srcOff;
                                    pendingRead.BufPooled = ReferenceEquals(srcBuf, buf) || srcPooled;
                                    pendingRead.Task = readTask;
                                    if (ReferenceEquals(srcBuf, buf))
                                        bufOwnershipTransferred = true;
                                }
                                else
                                {
                                    if (ReferenceEquals(srcBuf, buf))
                                    {
                                        bufOwnershipTransferred = true;
                                        byte[] orphan = buf;
                                        var _ = readTask.ContinueWith(t =>
                                        {
                                            var ig = t.Exception;
                                            ByteBufferPool.Return(orphan);
                                        }, TaskContinuationOptions.ExecuteSynchronously);
                                    }
                                    else if (srcPooled && srcBuf != null)
                                    {
                                        byte[] orphan = srcBuf;
                                        var _ = readTask.ContinueWith(t =>
                                        {
                                            var ig = t.Exception;
                                            ByteBufferPool.Return(orphan);
                                        }, TaskContinuationOptions.ExecuteSynchronously);
                                    }
                                }
                                break;
                            }
                        }

                        int n;
                        try
                        {
                            n = await readTask.ConfigureAwait(false);
                        }
                        catch
                        {
                            if (!ct.IsCancellationRequested && state != null)
                                Volatile.Write(ref state.ClientClosed, 1);
                            break;
                        }
                        finally
                        {
                            if (srcPooled && srcBuf != null && !ReferenceEquals(srcBuf, buf))
                                ByteBufferPool.Return(srcBuf);
                        }

                        if (n <= 0)
                        {
                            if (splitter != null)
                            {
                                byte[] remTail = splitter.FlushRemaining();
                                if (remTail != null && remTail.Length > 0)
                                {
                                    await writeLock.WaitAsync(ct).ConfigureAwait(false);
                                    try
                                    {
                                        maskState = await WriteWsFramesBatchAsync(ws, new List<byte[]>(1) { remTail }, maskState, ct).ConfigureAwait(false);
                                    }
                                    finally { writeLock.Release(); }
                                }
                            }
                            if (state != null) Volatile.Write(ref state.ClientClosed, 1);
                            break;
                        }
                        if (replay != null && Interlocked.Read(ref serverDataBytes[0]) == 0)
                            replay.Append(srcBuf, srcOff, n);
                        if (splitter != null)
                        {
                            List<byte[]> parts = splitter.Feed(srcBuf, srcOff, n);
                            if (parts.Count == 0) continue;
                            await writeLock.WaitAsync(ct).ConfigureAwait(false);
                            try
                            {
                                maskState = await WriteWsFramesBatchAsync(ws, parts, maskState, ct).ConfigureAwait(false);
                                if (state != null) state.RecordClientWrite();
                            }
                            finally { writeLock.Release(); }
                        }
                        else
                        {
                            int totalLen = BuildMaskedWsFrame(frameBuf, 0x82, srcBuf, srcOff, n, ref maskState);
                            await writeLock.WaitAsync(ct).ConfigureAwait(false);
                            try
                            {
                                await ws.WriteAsync(frameBuf, 0, totalLen, ct).ConfigureAwait(false);
                                if (state != null) state.RecordClientWrite();
                            }
                            finally { writeLock.Release(); }
                        }
                    }
                }
                catch { }
                finally
                {
                    if (!bufOwnershipTransferred && buf != null)
                        ByteBufferPool.Return(buf);
                    ByteBufferPool.Return(frameBuf);
                }
            }
        }

        private static async Task<int> ReadBufferedExactAsync(Stream s, byte[] rb, int[] rState, byte[] dst, int dstOff, int count, CancellationToken ct)
        {
            int pos = 0;
            while (pos < count)
            {
                int avail = rState[1] - rState[0];
                if (avail > 0)
                {
                    int take = Math.Min(avail, count - pos);
                    Buffer.BlockCopy(rb, rState[0], dst, dstOff + pos, take);
                    rState[0] += take;
                    pos += take;
                    continue;
                }
                int n = await s.ReadAsync(rb, 0, rb.Length, ct).ConfigureAwait(false);
                if (n <= 0) return -1;
                rState[0] = 0;
                rState[1] = n;
            }
            return pos;
        }

        private static async Task PumpWsToClientAsync(
            Stream ws,
            Stream client,
            SemaphoreSlim writeLock,
            uint pongMaskState,
            long[] serverDataBytes,
            WsSessionState state,
            CancellationToken ct)
        {
            byte[] hdr = new byte[14];
            byte[] mask = new byte[4];
            byte[] rb = ByteBufferPool.Rent(StreamBufBytes);
            int[] rState = new int[2]; // [0]=pos, [1]=end
            byte[] pingBuf = new byte[125];
            byte[] pongFrame = new byte[14 + 125];
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    if (await ReadBufferedExactAsync(ws, rb, rState, hdr, 0, 2, ct).ConfigureAwait(false) < 0) break;
                    int op = hdr[0] & 0x0F;
                    bool masked = (hdr[1] & 0x80) != 0;
                    long len = hdr[1] & 0x7F;
                    if (len == 126)
                    {
                        if (await ReadBufferedExactAsync(ws, rb, rState, hdr, 2, 2, ct).ConfigureAwait(false) < 0) break;
                        len = IpUtil.ToUInt16Be(hdr, 2);
                    }
                    else if (len == 127)
                    {
                        if (await ReadBufferedExactAsync(ws, rb, rState, hdr, 2, 8, ct).ConfigureAwait(false) < 0) break;
                        len = 0;
                        for (int i = 0; i < 8; i++) len = (len << 8) | hdr[2 + i];
                        if (len < 0) break;
                    }
                    if (masked)
                    {
                        if (await ReadBufferedExactAsync(ws, rb, rState, mask, 0, 4, ct).ConfigureAwait(false) < 0) break;
                    }
                    if (op == 8) break;

                    if (op == 9)
                    {
                        if (len > 125) break;
                        int pLen = (int)len;
                        if (pLen > 0)
                        {
                            if (await ReadBufferedExactAsync(ws, rb, rState, pingBuf, 0, pLen, ct).ConfigureAwait(false) < 0) break;
                            if (masked)
                            {
                                for (int i = 0; i < pLen; i++) pingBuf[i] ^= mask[i & 3];
                            }
                        }
                        int pongLen = BuildMaskedWsFrame(pongFrame, 0x8A, pingBuf, 0, pLen, ref pongMaskState);
                        await writeLock.WaitAsync(ct).ConfigureAwait(false);
                        try
                        {
                            await ws.WriteAsync(pongFrame, 0, pongLen, ct).ConfigureAwait(false);
                        }
                        finally { writeLock.Release(); }
                        continue;
                    }

                    long rem = len;
                    int maskIdx = 0;
                    while (rem > 0)
                    {
                        int avail = rState[1] - rState[0];
                        if (avail <= 0)
                        {
                            int n = await ws.ReadAsync(rb, 0, rb.Length, ct).ConfigureAwait(false);
                            if (n <= 0) return;
                            rState[0] = 0;
                            rState[1] = n;
                            avail = n;
                        }
                        int chunk = (int)Math.Min(rem, avail);
                        int off = rState[0];
                        if (masked)
                        {
                            for (int i = 0; i < chunk; i++) rb[off + i] ^= mask[(maskIdx + i) & 3];
                            maskIdx = (maskIdx + chunk) & 3;
                        }
                        if (op == 2 || op == 1 || op == 0)
                        {
                            Interlocked.Add(ref serverDataBytes[0], chunk);
                            if (state != null) state.RecordServerRead();
                            await client.WriteAsync(rb, off, chunk, ct).ConfigureAwait(false);
                        }
                        rState[0] = off + chunk;
                        rem -= chunk;
                    }
                }
            }
            catch { }
            finally
            {
                ByteBufferPool.Return(rb);
            }
        }

        private static int BuildMaskedWsFrame(byte[] frame, byte firstByte, byte[] data, int len, ref uint maskState)
        {
            return BuildMaskedWsFrame(frame, firstByte, data, 0, len, ref maskState);
        }

        private static int BuildMaskedWsFrame(byte[] frame, byte firstByte, byte[] data, int dataOff, int len, ref uint maskState)
        {
            return BuildMaskedWsFrameAt(frame, 0, firstByte, data, dataOff, len, ref maskState);
        }

        private static int BuildMaskedWsFrameAt(byte[] frame, int frameOff, byte firstByte, byte[] data, int dataOff, int len, ref uint maskState)
        {
            // Fast per-connection XorShift32 seeded from RNGCryptoServiceProvider; zero allocations & zero lock contention.
            uint x = maskState;
            if (x == 0) x = 0x6D2B79F5u;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            maskState = x;

            byte m0 = (byte)(x & 0xFF);
            byte m1 = (byte)((x >> 8) & 0xFF);
            byte m2 = (byte)((x >> 16) & 0xFF);
            byte m3 = (byte)((x >> 24) & 0xFF);

            frame[frameOff] = firstByte;
            int p = frameOff + 2;
            if (len < 126)
            {
                frame[frameOff + 1] = (byte)(0x80 | len);
            }
            else if (len <= 65535)
            {
                frame[frameOff + 1] = 0x80 | 126;
                IpUtil.WriteUInt16Be(frame, frameOff + 2, (ushort)len);
                p = frameOff + 4;
            }
            else
            {
                frame[frameOff + 1] = 0x80 | 127;
                for (int i = 0; i < 8; i++) frame[frameOff + 2 + i] = (byte)((long)len >> ((7 - i) * 8));
                p = frameOff + 10;
            }
            frame[p] = m0;
            frame[p + 1] = m1;
            frame[p + 2] = m2;
            frame[p + 3] = m3;
            p += 4;

            int idx = 0;
            int len4 = len & ~3;
            for (; idx < len4; idx += 4)
            {
                frame[p + idx] = (byte)(data[dataOff + idx] ^ m0);
                frame[p + idx + 1] = (byte)(data[dataOff + idx + 1] ^ m1);
                frame[p + idx + 2] = (byte)(data[dataOff + idx + 2] ^ m2);
                frame[p + idx + 3] = (byte)(data[dataOff + idx + 3] ^ m3);
            }
            if (idx < len) { frame[p + idx] = (byte)(data[dataOff + idx] ^ m0); idx++; }
            if (idx < len) { frame[p + idx] = (byte)(data[dataOff + idx] ^ m1); idx++; }
            if (idx < len) { frame[p + idx] = (byte)(data[dataOff + idx] ^ m2); }
            return (p + len) - frameOff;
        }

        private uint NextMaskSeed()
        {
            byte[] b = new byte[4];
            lock (_rng) _rng.GetBytes(b);
            uint v = IpUtil.ToUInt32Be(b, 0);
            return v == 0 ? 0xA5A5F0F1u : v;
        }

        private async Task<TcpClient> ConnectTargetAsync(string host, int port, CancellationToken ct)
        {
            RelaySpec relay = GetActiveRelay();
            if (relay != null)
            {
                return await ConnectViaRelayAsync(relay, host, port, ct).ConfigureAwait(false);
            }

            IPAddress targetIp;
            if (!IPAddress.TryParse(host, out targetIp))
            {
                try
                {
                    IPAddress[] resolved = await Dns.GetHostAddressesAsync(host).ConfigureAwait(false);
                    if (resolved != null && resolved.Length > 0) targetIp = resolved[0];
                }
                catch { }
                if (targetIp == null && _dns != null)
                {
                    IPAddress[] rescued = _dns.ResolveAuthoritative(host, 2000);
                    if (rescued.Length > 0) targetIp = rescued[0];
                }
            }
            if (targetIp == null) return null;

            var cli = new TcpClient(targetIp.AddressFamily);
            cli.NoDelay = true;
            try
            {
                var conn = cli.ConnectAsync(targetIp, port);
                Task done;
                using (var dCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    done = await Task.WhenAny(conn, Task.Delay(3500, dCts.Token)).ConfigureAwait(false);
                    dCts.Cancel();
                }
                if (done != conn)
                {
                    var _ = conn.ContinueWith(t => { var ig = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                    cli.Close();
                    return null;
                }
                await conn.ConfigureAwait(false);
                return cli;
            }
            catch { cli.Close(); return null; }
        }

        private static async Task<TcpClient> ConnectViaRelayAsync(RelaySpec relay, string host, int port, CancellationToken ct)
        {
            var cli = new TcpClient();
            cli.NoDelay = true;
            try
            {
                var conn = cli.ConnectAsync(relay.Host, relay.Port);
                Task done;
                using (var dCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    done = await Task.WhenAny(conn, Task.Delay(3500, dCts.Token)).ConfigureAwait(false);
                    dCts.Cancel();
                }
                if (done != conn)
                {
                    var _ = conn.ContinueWith(t => { var ig = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                    cli.Close();
                    return null;
                }
                await conn.ConfigureAwait(false);
                NetworkStream ns = cli.GetStream();

                if (relay.IsSocks5)
                {
                    bool hasAuth = !string.IsNullOrEmpty(relay.User);
                    await ns.WriteAsync(hasAuth ? new byte[] { 5, 2, 0, 2 } : new byte[] { 5, 1, 0 }, 0, hasAuth ? 4 : 3, ct).ConfigureAwait(false);
                    byte[] sel = new byte[2];
                    if (!await ReadExactAsync(ns, sel, 0, 2, ct).ConfigureAwait(false) || sel[0] != 5) { cli.Close(); return null; }
                    if (sel[1] == 2)
                    {
                        byte[] u = Encoding.UTF8.GetBytes(relay.User ?? "");
                        byte[] p = Encoding.UTF8.GetBytes(relay.Pass ?? "");
                        byte[] auth = new byte[3 + u.Length + p.Length];
                        auth[0] = 1; auth[1] = (byte)u.Length;
                        Buffer.BlockCopy(u, 0, auth, 2, u.Length);
                        auth[2 + u.Length] = (byte)p.Length;
                        Buffer.BlockCopy(p, 0, auth, 3 + u.Length, p.Length);
                        await ns.WriteAsync(auth, 0, auth.Length, ct).ConfigureAwait(false);
                        byte[] ar = new byte[2];
                        if (!await ReadExactAsync(ns, ar, 0, 2, ct).ConfigureAwait(false) || ar[1] != 0) { cli.Close(); return null; }
                    }
                    else if (sel[1] != 0) { cli.Close(); return null; }

                    byte[] hb = Encoding.ASCII.GetBytes(host);
                    byte[] req = new byte[7 + hb.Length];
                    req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = (byte)hb.Length;
                    Buffer.BlockCopy(hb, 0, req, 5, hb.Length);
                    IpUtil.WriteUInt16Be(req, 5 + hb.Length, (ushort)port);
                    await ns.WriteAsync(req, 0, req.Length, ct).ConfigureAwait(false);
                    byte[] resp = new byte[4];
                    if (!await ReadExactAsync(ns, resp, 0, 4, ct).ConfigureAwait(false) || resp[1] != 0) { cli.Close(); return null; }
                    int skip = resp[3] == 1 ? 6 : (resp[3] == 4 ? 18 : 0);
                    if (resp[3] == 3)
                    {
                        byte[] dl = new byte[1];
                        if (!await ReadExactAsync(ns, dl, 0, 1, ct).ConfigureAwait(false)) { cli.Close(); return null; }
                        skip = dl[0] + 2;
                    }
                    if (skip > 0 && !await ReadExactAsync(ns, new byte[skip], 0, skip, ct).ConfigureAwait(false)) { cli.Close(); return null; }
                    return cli;
                }

                string authHdr = "";
                if (!string.IsNullOrEmpty(relay.User))
                {
                    string tok = Convert.ToBase64String(Encoding.UTF8.GetBytes(relay.User + ":" + (relay.Pass ?? "")));
                    authHdr = "Proxy-Authorization: Basic " + tok + "\r\n";
                }
                byte[] connectReq = Encoding.ASCII.GetBytes("CONNECT " + host + ":" + port + " HTTP/1.1\r\nHost: " + host + ":" + port + "\r\n" + authHdr + "\r\n");
                await ns.WriteAsync(connectReq, 0, connectReq.Length, ct).ConfigureAwait(false);
                string hdr = await ReadHeaderBlockAsync(ns, 4096, ct).ConfigureAwait(false);
                if (hdr == null || !hdr.Contains(" 200 ")) { cli.Close(); return null; }
                return cli;
            }
            catch { cli.Close(); return null; }
        }

        private int TotalInFlight()
        {
            int sum = 0;
            for (int dc = 1; dc <= 5; dc++)
                sum += Volatile.Read(ref _inFlightByDc[dc]) + Volatile.Read(ref _inFlightMediaByDc[dc]);
            return sum;
        }

        private static int BucketIndex(int dcId, bool isMedia)
        {
            int d = (dcId >= 1 && dcId <= 5) ? dcId : 2;
            return d + (isMedia ? 6 : 0);
        }

        private void MaintainPoolAsync()
        {
            if (!_running || !_proxyEnabled || _cts == null || _cts.IsCancellationRequested) return;
            if (Interlocked.CompareExchange(ref _poolMaintRunning, 1, 0) != 0) return;
            try
            {
                if (!_natByKey.IsEmpty)
                {
                    long staleCutoff = DateTime.UtcNow.Ticks - TimeSpan.FromMinutes(60).Ticks;
                    foreach (var kv in _natByKey)
                    {
                        if (kv.Value != null && kv.Value.CreatedTicks < staleCutoff)
                        { NatTarget ig; _natByKey.TryRemove(kv.Key, out ig); }
                    }
                }
                if (_vpnSymbiosisPaused) return;
                CancellationToken ct = _cts.Token;
                for (int dc = 1; dc <= 5; dc++)
                {
                    PrunePool(_dcPools[dc]);
                    PrunePool(_dcMediaPools[dc]);
                }

                bool idleScaled = IsTrafficIdle(600) || (GameActivityMonitor.IsGameActive && IsTrafficIdle(60));
                int chatTarget = idleScaled ? 1 : TargetWarmPerDc;
                int mediaTarget = idleScaled ? 0 : TargetWarmMediaPerDc;

                // Round-robin starting bucket so DC2/DC4 chat & media share refill permits fairly under congestion.
                int[] dcs = { 2, 4, 2, 4 };
                bool[] medias = { false, false, true, true };
                int[] targets = { chatTarget, chatTarget, mediaTarget, mediaTarget };
                int start = (Interlocked.Increment(ref _poolRrCursor) & 0x7FFFFFFF) % 4;
                bool progressed = true;
                while (progressed && (PoolReady + TotalInFlight()) < MaxPoolSize && !ct.IsCancellationRequested && !_vpnSymbiosisPaused)
                {
                    progressed = false;
                    for (int i = 0; i < 4; i++)
                    {
                        if ((PoolReady + TotalInFlight()) >= MaxPoolSize) break;
                        int slot = (start + i) % 4;
                        int dc = dcs[slot];
                        bool isMed = medias[slot];
                        int cur = isMed
                            ? (_dcMediaPools[dc].Count + Volatile.Read(ref _inFlightMediaByDc[dc]))
                            : (_dcPools[dc].Count + Volatile.Read(ref _inFlightByDc[dc]));
                        if (cur < targets[slot] && TryReplenishOne(dc, isMed, ct))
                            progressed = true;
                    }
                }
            }
            finally
            {
                Interlocked.Exchange(ref _poolMaintRunning, 0);
            }
        }

        private bool TryReplenishOne(int dcId, bool isMedia, CancellationToken ct)
        {
            if (_vpnSymbiosisPaused) return false;
            if (dcId < 1 || dcId > 5) return false;
            int bIdx = BucketIndex(dcId, isMedia);
            if (Volatile.Read(ref _poolRetryAfterSw[bIdx]) > Stopwatch.GetTimestamp()) return false;
            if ((PoolReady + TotalInFlight()) >= MaxPoolSize) return false;
            if (!_bgPoolDialGate.Wait(0)) return false;
            if (!_dialGate.Wait(0))
            {
                try { _bgPoolDialGate.Release(); } catch { }
                return false;
            }
            int[] flightArr = isMedia ? _inFlightMediaByDc : _inFlightByDc;
            ConcurrentStack<PooledWs> targetPool = isMedia ? _dcMediaPools[dcId] : _dcPools[dcId];
            Interlocked.Increment(ref flightArr[dcId]);
            Task.Run(async () =>
            {
                bool dialedOk = false;
                try
                {
                    PooledWs ws = await DialWssAsync(dcId, DialTimeoutMs, ct, isMedia).ConfigureAwait(false);
                    if (ws == null)
                    {
                        int streak = Interlocked.Increment(ref _poolFailStreak[bIdx]);
                        int shift = Math.Min(streak - 1, 6);
                        long delaySec = Math.Min(60L, 1L << shift);
                        Interlocked.Exchange(ref _poolRetryAfterSw[bIdx], Stopwatch.GetTimestamp() + delaySec * Stopwatch.Frequency);
                        return;
                    }
                    dialedOk = true;
                    Interlocked.Exchange(ref _poolFailStreak[bIdx], 0);
                    Interlocked.Exchange(ref _poolRetryAfterSw[bIdx], 0);
                    if (!_running || !_proxyEnabled || _vpnSymbiosisPaused || ct.IsCancellationRequested || PoolReady >= MaxPoolSize)
                    {
                        DisposeWs(ws);
                        return;
                    }
                    targetPool.Push(ws);
                }
                finally
                {
                    Interlocked.Decrement(ref flightArr[dcId]);
                    try { _dialGate.Release(); } catch { }
                    try { _bgPoolDialGate.Release(); } catch { }
                    bool idleScaled = IsTrafficIdle(600) || (GameActivityMonitor.IsGameActive && IsTrafficIdle(60));
                    int bucketTarget = isMedia ? (idleScaled ? 0 : TargetWarmMediaPerDc) : (idleScaled ? 1 : TargetWarmPerDc);
                    if (dialedOk && _running && _proxyEnabled && !_vpnSymbiosisPaused && !ct.IsCancellationRequested &&
                        (dcId == 2 || dcId == 4) &&
                        (targetPool.Count + Volatile.Read(ref flightArr[dcId])) < bucketTarget)
                    {
                        TryReplenishOne(dcId, isMedia, ct);
                    }
                }
            });
            return true;
        }

        private async Task<PooledWs> CheckoutOrDialWssAsync(int dcId, bool isMedia, CancellationToken ct)
        {
            if (dcId < 1 || dcId > 5) dcId = 2;
            long cutoff = DateTime.UtcNow.Ticks - TimeSpan.FromMilliseconds(PoolMaxAgeMs).Ticks;
            // Media pools MUST NEVER fall back to main chat hosts (causes -404 temp auth key destruction!).
            PooledWs picked = TryPopFresh(isMedia ? _dcMediaPools[dcId] : _dcPools[dcId], cutoff);

            // Trigger async refill ONLY for the checked-out bucket so we never create refill storms.
            if ((dcId == 2 || dcId == 4) && _running && _proxyEnabled)
            {
                if (isMedia)
                {
                    if (_dcMediaPools[dcId].Count + Volatile.Read(ref _inFlightMediaByDc[dcId]) < TargetWarmMediaPerDc)
                        TryReplenishOne(dcId, true, ct);
                }
                else
                {
                    if (_dcPools[dcId].Count + Volatile.Read(ref _inFlightByDc[dcId]) < TargetWarmPerDc)
                        TryReplenishOne(dcId, false, ct);
                }
            }

            if (picked != null) return picked;
            // Live direct dials NEVER block on _bgPoolDialGate or _dialGate (reserved for background pool refills only).
            return await DialWssAsync(dcId, DialTimeoutMs, ct, isMedia).ConfigureAwait(false);
        }

        private static PooledWs TryPopFresh(ConcurrentStack<PooledWs> stack, long cutoffTicks)
        {
            PooledWs entry;
            while (stack.TryPop(out entry))
            {
                if (entry != null && entry.CreatedTicks >= cutoffTicks && IsAlive(entry.Sock))
                {
                    entry.FromPool = true;
                    return entry;
                }
                DisposeWs(entry);
            }
            return null;
        }

        internal Socket TryPopFreshSocketForTest(int dcId, bool isMedia, long cutoffTicks)
        {
            PooledWs ws = TryPopFresh(isMedia ? _dcMediaPools[dcId] : _dcPools[dcId], cutoffTicks);
            return ws != null ? ws.Sock : null;
        }

        internal void PushPoolForTest(int dcId, bool isMedia, Socket sock, long createdTicks)
        {
            (isMedia ? _dcMediaPools[dcId] : _dcPools[dcId]).Push(new PooledWs { Sock = sock, CreatedTicks = createdTicks, DcId = dcId });
        }

        public static bool ProbeWssHandshake(int timeoutMs, out int latencyMs, out string detail)
        {
            int tcpMs;
            return ProbeWssHandshake(timeoutMs, out tcpMs, out latencyMs, out detail);
        }

        public static bool ProbeWssHandshake(int timeoutMs, out int tcpMs, out int totalMs, out string detail)
        {
            int perAttemptMs = Math.Max(1200, Math.Min(1800, timeoutMs));
            if (ProbeWssHandshakeOnce("kws2.web.telegram.org", perAttemptMs, out tcpMs, out totalMs, out detail))
                return true;
            return ProbeWssHandshakeOnce("zws2.web.telegram.org", perAttemptMs, out tcpMs, out totalMs, out detail);
        }

        private static bool ProbeWssHandshakeOnce(string host, int timeoutMs, out int tcpMs, out int totalMs, out string detail)
        {
            tcpMs = -1;
            totalMs = -1;
            detail = "WSS timeout";
            Stopwatch sw = null;
            Socket sock = null;
            SslStream ssl = null;
            try
            {
                sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                sock.Ttl = BypassOwnTtl;
                ConfigureSocketBuffersAndKeepAlive(sock);
                sw = Stopwatch.StartNew();
                var ar = sock.BeginConnect(PrimaryWssEdgeAddr, 443, null, null);
                try
                {
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false)) return false;
                    sock.EndConnect(ar);
                }
                finally { try { ar.AsyncWaitHandle.Close(); } catch { } }
                tcpMs = Math.Max(1, (int)sw.ElapsedMilliseconds);
                int remMs = Math.Max(300, timeoutMs - tcpMs);
                sock.ReceiveTimeout = remMs;
                sock.SendTimeout = remMs;

                ssl = new SslStream(new NetworkStream(sock, true), false, ValidateTelegramCert);
                // Force TLS 1.2 (or 1.3 via OS default): standalone single-file exe lacks .config sku=v4.8!
                ssl.AuthenticateAsClient(
                    host,
                    null,
                    System.Security.Authentication.SslProtocols.Tls12 | (System.Security.Authentication.SslProtocols)12288,
                    false);
                if (!PerformWsUpgradeSync(ssl, host))
                {
                    detail = "No 101 Switching Protocols";
                    return false;
                }
                sw.Stop();
                totalMs = Math.Max(tcpMs, (int)sw.ElapsedMilliseconds);
                detail = string.Format("101 WSS ({0} мс, TCP {1} мс)", totalMs, tcpMs);
                return true;
            }
            catch (Exception ex) { detail = ex.Message; return false; }
            finally
            {
                try { ssl?.Dispose(); } catch { }
                try { sock?.Close(); } catch { }
            }
        }

        private async Task<PooledWs> DialWssAsync(int dcId, int timeoutMs, CancellationToken ct, bool isMedia = false)
        {
            if (dcId < 1 || dcId > 5) dcId = 2;
            if (!IpUtil.IsTelegramWssSupportedDc(dcId) &&
                Volatile.Read(ref _dc302CooldownUntilSw[dcId]) > Stopwatch.GetTimestamp())
                return null;
            Socket sock = null;
            SslStream ssl = null;
            using (var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeoutCts.CancelAfter(timeoutMs);
                CancellationToken linked = timeoutCts.Token;
                try
                {
                    sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    sock.Ttl = BypassOwnTtl;
                    ConfigureSocketBuffersAndKeepAlive(sock);
                    sock.ReceiveTimeout = timeoutMs;
                    sock.SendTimeout = timeoutMs;

                    var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    using (linked.Register(() =>
                    {
                        try { sock.Close(); } catch { }
                        tcs.TrySetResult(false);
                    }))
                    {
                        sock.BeginConnect(PrimaryWssEdgeAddr, 443, ar =>
                        {
                            try { sock.EndConnect(ar); tcs.TrySetResult(sock.Connected); }
                            catch { tcs.TrySetResult(false); }
                        }, null);
                        if (!await tcs.Task.ConfigureAwait(false))
                        {
                            try { sock.Close(); } catch { }
                            return null;
                        }

                        string wsHost = PickWssHost(dcId, isMedia);
                        ssl = new SslStream(new NetworkStream(sock, true), false, ValidateTelegramCert);
                        await ssl.AuthenticateAsClientAsync(
                            wsHost,
                            null,
                            System.Security.Authentication.SslProtocols.Tls12 | (System.Security.Authentication.SslProtocols)12288,
                            false).ConfigureAwait(false);
                        if (linked.IsCancellationRequested || !await PerformWsUpgradeAsync(ssl, wsHost, dcId, linked).ConfigureAwait(false))
                        {
                            Interlocked.Increment(ref _hostIdx[BucketIndex(dcId, isMedia)]);
                            ssl.Dispose();
                            return null;
                        }
                    }

                    sock.ReceiveTimeout = 0;
                    sock.SendTimeout = 0;
                    // Keep working backup host sticky instead of flapping back to a failing primary; clear pool backoff.
                    int bIdxOk = BucketIndex(dcId, isMedia);
                    Interlocked.Exchange(ref _poolFailStreak[bIdxOk], 0);
                    Interlocked.Exchange(ref _poolRetryAfterSw[bIdxOk], 0);
                    var onOk = OnEdgeHealthy;
                    if (onOk != null) { try { onOk(IpUtil.ParseIpv4Be(PrimaryWssEdgeIp)); } catch { } }
                    return new PooledWs { Ssl = ssl, Sock = sock, CreatedTicks = DateTime.UtcNow.Ticks, DcId = dcId };
                }
                catch
                {
                    Interlocked.Increment(ref _hostIdx[BucketIndex(dcId, isMedia)]);
                    try { ssl?.Dispose(); } catch { }
                    try { sock?.Close(); } catch { }
                    return null;
                }
            }
        }

        private static bool PerformWsUpgradeSync(Stream ssl, string host)
        {
            byte[] keyBytes = new byte[16];
            lock (_syncRngLock) _syncRng.GetBytes(keyBytes);
            string req = "GET /apiws HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " +
                         Convert.ToBase64String(keyBytes) + "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n";
            byte[] b = Encoding.ASCII.GetBytes(req);
            ssl.Write(b, 0, b.Length);
            ssl.Flush();
            byte[] resp = new byte[1024];
            int n = ssl.Read(resp, 0, resp.Length);
            return n > 12 && Encoding.ASCII.GetString(resp, 0, n).Contains(" 101 ");
        }

        private async Task<bool> PerformWsUpgradeAsync(Stream ssl, string host, int dcId, CancellationToken ct)
        {
            byte[] keyBytes = new byte[16];
            lock (_rng) _rng.GetBytes(keyBytes);
            string req = "GET /apiws HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " +
                         Convert.ToBase64String(keyBytes) + "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n";
            byte[] b = Encoding.ASCII.GetBytes(req);
            await ssl.WriteAsync(b, 0, b.Length, ct).ConfigureAwait(false);
            string hdr = await ReadHeaderBlockAsync(ssl, 2048, ct).ConfigureAwait(false);
            if (hdr != null && hdr.Contains(" 101 ")) return true;
            if (hdr != null && hdr.Contains(" 302 ") && dcId >= 1 && dcId <= 5 && !IpUtil.IsTelegramWssSupportedDc(dcId))
                Interlocked.Exchange(ref _dc302CooldownUntilSw[dcId], Stopwatch.GetTimestamp() + 60L * Stopwatch.Frequency);
            return false;
        }

        internal static bool IsAllowedTelegramHost(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return false;
            string clean = name.Trim().TrimEnd('.').ToLowerInvariant();
            if (clean.StartsWith("*.", StringComparison.Ordinal)) clean = clean.Substring(2);
            return IpUtil.IsAsciiHostSuffix(clean, "telegram.org") || IpUtil.IsAsciiHostSuffix(clean, "telesco.pe");
        }

        private static bool ValidateTelegramCert(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
        {
            if (cert == null) return false;
            if ((errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) != SslPolicyErrors.None) return false;
            X509Certificate2 owned = null;
            var c2 = cert as X509Certificate2;
            if (c2 == null)
            {
                owned = new X509Certificate2(cert);
                c2 = owned;
            }
            try
            {
                try
                {
                    string dnsName = c2.GetNameInfo(X509NameType.DnsName, false);
                    if (IsAllowedTelegramHost(dnsName)) return true;
                }
                catch { }

                foreach (X509Extension ext in c2.Extensions)
                {
                    if (ext.Oid != null && ext.Oid.Value == "2.5.29.17" && ext.RawData != null)
                    {
                        byte[] raw = ext.RawData;
                        for (int i = 0; i + 2 <= raw.Length; i++)
                        {
                            // ASN.1 GeneralName dNSName [2] IMPLICIT IA5String (tag 0x82)
                            if (raw[i] == 0x82)
                            {
                                int len = raw[i + 1];
                                if (len > 0 && len < 128 && i + 2 + len <= raw.Length)
                                {
                                    string san = Encoding.ASCII.GetString(raw, i + 2, len);
                                    if (IsAllowedTelegramHost(san)) return true;
                                    i += 1 + len;
                                }
                            }
                        }
                    }
                }
                return false;
            }
            finally
            {
                if (owned != null) { try { owned.Dispose(); } catch { } }
            }
        }

        private static async Task SpliceAsync(Stream a, Stream b, CancellationToken ct)
        {
            var ab = CopyLoopAsync(a, b, ct);
            var ba = CopyLoopAsync(b, a, ct);
            try
            {
                await Task.WhenAny(ab, ba).ConfigureAwait(false);
            }
            finally
            {
                try { a.Close(); } catch { }
                try { b.Close(); } catch { }
                try { await Task.WhenAll(ab, ba).ConfigureAwait(false); } catch { }
            }
        }

        private static async Task CopyLoopAsync(Stream src, Stream dst, CancellationToken ct)
        {
            byte[] buf = ByteBufferPool.Rent(StreamBufBytes);
            int cap = Math.Min(StreamBufBytes, buf.Length);
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    int n = await src.ReadAsync(buf, 0, cap, ct).ConfigureAwait(false);
                    if (n <= 0) break;
                    await dst.WriteAsync(buf, 0, n, ct).ConfigureAwait(false);
                }
            }
            catch { }
            finally
            {
                ByteBufferPool.Return(buf);
            }
        }

        private static async Task<string> ReadHeaderBlockAsync(Stream s, int maxBytes, CancellationToken ct)
        {
            byte[] buf = new byte[maxBytes];
            int total = 0;
            while (total < maxBytes)
            {
                int n = await s.ReadAsync(buf, total, Math.Min(512, maxBytes - total), ct).ConfigureAwait(false);
                if (n <= 0) break;
                int start = Math.Max(0, total - 3);
                total += n;
                for (int i = start; i + 3 < total; i++)
                {
                    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                        return Encoding.ASCII.GetString(buf, 0, i + 4);
                }
            }
            return null;
        }

        private static async Task<bool> ReadExactAsync(Stream s, byte[] buf, int off, int count, CancellationToken ct)
        {
            int pos = 0;
            while (pos < count)
            {
                int n = await s.ReadAsync(buf, off + pos, count - pos, ct).ConfigureAwait(false);
                if (n <= 0) return false;
                pos += n;
            }
            return true;
        }

        private static void PrunePool(ConcurrentStack<PooledWs> stack)
        {
            long cutoff = DateTime.UtcNow.Ticks - TimeSpan.FromMilliseconds(PoolMaxAgeMs).Ticks;
            var keep = new List<PooledWs>(stack.Count);
            PooledWs ws;
            while (stack.TryPop(out ws))
            {
                if (ws != null && ws.CreatedTicks >= cutoff && IsAlive(ws.Sock)) keep.Add(ws);
                else DisposeWs(ws);
            }
            for (int i = keep.Count - 1; i >= 0; i--)
                stack.Push(keep[i]);
        }

        private static void DrainPool(ConcurrentStack<PooledWs> stack)
        {
            PooledWs ws;
            while (stack.TryPop(out ws)) DisposeWs(ws);
        }

        internal static bool IsSocketAliveForTest(Socket s)
        {
            return IsAlive(s);
        }

        private static bool IsAlive(Socket s)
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

        private static void DisposeWs(PooledWs ws)
        {
            if (ws == null) return;
            try { ws.Ssl?.Dispose(); } catch { }
            try { ws.Sock?.Close(); } catch { }
        }

        private static RelaySpec ParseRelayUri(string uriStr)
        {
            if (string.IsNullOrWhiteSpace(uriStr)) return null;
            Uri uri;
            if (!Uri.TryCreate(uriStr.Trim(), UriKind.Absolute, out uri)) return null;
            string sch = uri.Scheme.ToLowerInvariant();
            if (sch != "socks5" && sch != "http") return null;
            string user = "", pass = "";
            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                int colon = uri.UserInfo.IndexOf(':');
                user = colon >= 0 ? Uri.UnescapeDataString(uri.UserInfo.Substring(0, colon)) : Uri.UnescapeDataString(uri.UserInfo);
                pass = colon >= 0 ? Uri.UnescapeDataString(uri.UserInfo.Substring(colon + 1)) : "";
            }
            return new RelaySpec { IsSocks5 = sch == "socks5", Host = uri.Host, Port = uri.Port > 0 ? uri.Port : (sch == "socks5" ? 1080 : 8080), User = user, Pass = pass };
        }

        private static bool IsTelegramHostOrIp(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            uint ip = IpUtil.ParseIpv4Be(host);
            if (ip != 0 && IpUtil.IsTelegramDcIpv4(ip)) return true;
            return IpUtil.IsAsciiHostSuffix(host, "web.telegram.org");
        }

        private string PickWssHost(int dcId, bool isMedia)
        {
            string[] candidates;
            if (dcId == 4) candidates = isMedia ? Dc4MediaHosts : Dc4Hosts;
            else if (dcId == 2) candidates = isMedia ? Dc2MediaHosts : Dc2Hosts;
            else return GetWssHost(dcId);
            int idx = Math.Abs(Volatile.Read(ref _hostIdx[BucketIndex(dcId, isMedia)])) % candidates.Length;
            return candidates[idx];
        }

        private static string GetWssHost(int dcId)
        {
            switch (dcId)
            {
                case 1: return "kws1.web.telegram.org";
                case 3: return "kws3.web.telegram.org";
                case 4: return "kws4.web.telegram.org";
                case 5: return "kws5.web.telegram.org";
                default: return "kws2.web.telegram.org";
            }
        }

        private static int DetectDcFromIp(uint ipBe)
        {
            return IpUtil.DetectTelegramDcFromIpv4(ipBe);
        }

        private static int DetectDc(string host)
        {
            if (string.IsNullOrEmpty(host)) return 2;
            if (host.StartsWith("kws1", StringComparison.OrdinalIgnoreCase) || host.StartsWith("zws1", StringComparison.OrdinalIgnoreCase) || host.StartsWith("pluto", StringComparison.OrdinalIgnoreCase)) return 1;
            if (host.StartsWith("kws2", StringComparison.OrdinalIgnoreCase) || host.StartsWith("zws2", StringComparison.OrdinalIgnoreCase) || host.StartsWith("venus", StringComparison.OrdinalIgnoreCase)) return 2;
            if (host.StartsWith("kws3", StringComparison.OrdinalIgnoreCase) || host.StartsWith("zws3", StringComparison.OrdinalIgnoreCase) || host.StartsWith("aurora", StringComparison.OrdinalIgnoreCase)) return 3;
            if (host.StartsWith("kws4", StringComparison.OrdinalIgnoreCase) || host.StartsWith("zws4", StringComparison.OrdinalIgnoreCase) || host.StartsWith("vesta", StringComparison.OrdinalIgnoreCase)) return 4;
            if (host.StartsWith("kws5", StringComparison.OrdinalIgnoreCase) || host.StartsWith("zws5", StringComparison.OrdinalIgnoreCase) || host.StartsWith("flora", StringComparison.OrdinalIgnoreCase)) return 5;
            uint ip = IpUtil.ParseIpv4Be(host);
            if (ip != 0) return DetectDcFromIp(ip);
            return 2;
        }

        private static void ParseHostPort(string target, int defaultPort, out string host, out int port)
        {
            host = "";
            port = defaultPort;
            int idx = target.LastIndexOf(':');
            if (idx > 0 && int.TryParse(target.Substring(idx + 1), out port))
                host = target.Substring(0, idx).Trim('[', ']');
            else
                host = target.Trim('[', ']');
        }

        private string BuildStatusJson()
        {
            EngineSnapshot s = null;
            try { if (_snapshotProvider != null) s = _snapshotProvider(); } catch { }
            if (s == null) s = new EngineSnapshot();
            IspTopology t = s.Topology ?? new IspTopology();
            CoexistenceReport c = s.Coexistence ?? new CoexistenceReport();

            var sb = new StringBuilder(2560);
            sb.Append('{');
            sb.Append("\"running\":").Append(s.Running ? "true" : "false");
            sb.Append(",\"l4PausedByConflict\":").Append(s.L4SuspendedByConflict ? "true" : "false");
            sb.Append(",\"vpnSymbiosisActive\":").Append(s.VpnSymbiosisActive ? "true" : "false");
            sb.Append(",\"vpnSymbiosisName\":\"").Append(JsonLite.Escape(s.VpnSymbiosisName)).Append('"');
            sb.Append(",\"activeDefaultInterface\":\"").Append(JsonLite.Escape(s.ActiveDefaultInterface)).Append('"');
            sb.Append(",\"version\":\"").Append(JsonLite.Escape(s.Version)).Append('"');
            sb.Append(",\"engineModeTag\":\"").Append(JsonLite.Escape(s.EngineModeTag)).Append('"');
            sb.Append(",\"netBoostActive\":").Append(s.NetBoostActive ? "true" : "false");
            sb.Append(",\"browserGuardActive\":").Append(s.BrowserGuardActive ? "true" : "false");
            sb.Append(",\"browserRestartHint\":").Append(s.BrowserRestartHint ? "true" : "false");
            sb.Append(",\"edgeRedirects\":[");
            if (s.EdgeRedirects != null)
            {
                for (int i = 0; i < s.EdgeRedirects.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append('"').Append(JsonLite.Escape(s.EdgeRedirects[i])).Append('"');
                }
            }
            sb.Append(']');
            sb.Append(",\"mode\":\"").Append(JsonLite.Escape(s.Mode.ToString())).Append('"');
            sb.Append(",\"socksPort\":").Append(s.SocksPort);
            sb.Append(",\"httpPort\":").Append(s.HttpPort);
            sb.Append(",\"tgWssPort\":").Append(s.TgWssPort);
            sb.Append(",\"proxyEnabled\":").Append(_proxyEnabled ? "true" : "false");
            sb.Append(",\"ispCoreMaxHop\":").Append(t.CoreMaxHop);
            sb.Append(",\"estimatedTspuHop\":").Append(t.EstimatedTspuHop);
            sb.Append(",\"activeMtu\":").Append(t.ActiveMtu);
            sb.Append(",\"wins\":").Append(s.TotalWins);
            sb.Append(",\"verifiedWins\":").Append(s.VerifiedBidirectionalWins);
            sb.Append(",\"shSeen\":").Append(s.ServerHellosSeen);
            sb.Append(",\"rot\":").Append(s.Rotations);
            sb.Append(",\"quicAlive\":").Append(s.QuicAliveCount);
            sb.Append(",\"quicInOk\":").Append(s.QuicInboundOk);
            sb.Append(",\"qTtl\":").Append(s.ActiveQuicCutoffTtl);
            sb.Append(",\"quicTcpFallbacks\":").Append(s.QuicTcpFallbacks);
            sb.Append(",\"dnsRescued\":").Append(s.DnsRescued);
            sb.Append(",\"nsdiRescuedV4\":").Append(s.NsdiRescuedV4);
            sb.Append(",\"nsdiRescuedV6\":").Append(s.NsdiRescuedV6);
            sb.Append(",\"tgPoolReady\":").Append(PoolReady);
            sb.Append(",\"tgFailovers\":").Append(s.TgFailovers);
            sb.Append(",\"tgNatFlows\":").Append(s.TgNatFlows);
            sb.Append(",\"ggcRaceFlows\":").Append(s.GgcRaceFlows);
            sb.Append(",\"ggcRaceWins\":").Append(s.GgcRaceWins);
            sb.Append(",\"stalledGgcResets\":").Append(s.StalledGgcResets);
            sb.Append(",\"rstShielded\":").Append(s.RstShielded);
            sb.Append(",\"retransRotations\":").Append(s.RetransRotations);
            sb.Append(",\"ecmpRehashes\":").Append(s.EcmpRehashes);
            sb.Append(",\"pqSeg2Desyncs\":").Append(s.PqSeg2Desyncs);
            sb.Append(",\"escalatedDomains\":").Append(s.EscalatedDomains);
            sb.Append(",\"trackedFlows\":").Append(s.TrackedFlows);
            sb.Append(",\"avgKernelProcessUs\":").Append(s.AvgKernelProcessUs.ToString("0.00", CultureInfo.InvariantCulture));
            sb.Append(",\"probesInFlight\":").Append(s.ProbesInFlight ? "true" : "false");
            sb.Append(",\"workingSetMb\":").Append(s.WorkingSetMb);
            sb.Append(",\"privateMb\":").Append(s.PrivateMb);
            sb.Append(",\"uptimeSeconds\":").Append(s.UptimeSeconds);
            sb.Append(",\"gameName\":\"").Append(JsonLite.Escape(s.GameName)).Append('"');
            sb.Append(",\"gamePingMs\":").Append(s.GamePingMs);
            sb.Append(",\"strategySummary\":\"").Append(JsonLite.Escape(s.StrategySummary)).Append('"');
            sb.Append(",\"stealthStats\":\"").Append(JsonLite.Escape(s.StealthStats)).Append('"');

            sb.Append(",\"learnedBlockedDomains\":[");
            if (s.LearnedBlockedDomains != null)
            {
                for (int i = 0; i < s.LearnedBlockedDomains.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append('"').Append(JsonLite.Escape(s.LearnedBlockedDomains[i])).Append('"');
                }
            }
            sb.Append(']');

            sb.Append(",\"coexistenceHints\":[");
            for (int i = 0; i < c.ActiveHints.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append('"').Append(JsonLite.Escape(c.ActiveHints[i])).Append('"');
            }
            sb.Append(']');

            sb.Append(",\"browserVpnExtensions\":[");
            for (int i = 0; i < c.BrowserVpnExtensions.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append('"').Append(JsonLite.Escape(c.BrowserVpnExtensions[i])).Append('"');
            }
            sb.Append(']');

            sb.Append(",\"lastServiceProbes\":{");
            bool firstProbe = true;
            if (s.ServiceProbes != null)
            {
                foreach (var kv in s.ServiceProbes)
                {
                    if (!firstProbe) sb.Append(',');
                    firstProbe = false;
                    ProbeResult p = kv.Value ?? new ProbeResult();
                    sb.Append('"').Append(JsonLite.Escape(kv.Key)).Append("\":{\"ok\":").Append(p.Ok ? "true" : "false")
                      .Append(",\"latencyMs\":").Append(p.LatencyMs)
                      .Append(",\"coldTotalMs\":").Append(p.ColdTotalMs)
                      .Append(",\"tcpRttMs\":").Append(p.TcpRttMs)
                      .Append(",\"detail\":\"").Append(JsonLite.Escape(p.Detail)).Append("\"}");
                }
            }
            sb.Append('}');

            sb.Append(",\"recentLogs\":[");
            List<string> logs = s.RecentLogs ?? new List<string>();
            int start = Math.Max(0, logs.Count - 40);
            for (int i = start; i < logs.Count; i++)
            {
                if (i > start) sb.Append(',');
                sb.Append('"').Append(JsonLite.Escape(logs[i])).Append('"');
            }
            sb.Append("]}");
            return sb.ToString();
        }
    }
}
