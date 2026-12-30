using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.V6
{
    internal sealed class GgcCleanPortRadar : IDisposable
    {
        private const string IosUserAgent = "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)";
        private const string PlayerHost = "www.youtube.com";
        private const string PlayerPath = "/youtubei/v1/player?prettyPrint=false";
        internal const int OracleRedirectMinBytes = 1450;
        private const int TargetCleanPortsPerIp = 3;
        private const int StartupBatchPorts = 12;
        private const int OnDemandBatchPorts = 24;
        private const int OnDemandGameBatchPorts = 12;
        private const int MaxStartupBatches = 4;
        private const int MaxOnDemandBatches = 3;
        private const int StartupDelayMs = 4000;
        private const int PeriodicIntervalMinutes = 30;
        private const int StartupSeedCount = 36;
        private const int MaxStartupClusters = 24;
        private const int MaxStartupIpsPerPass = 120;
        private const int SynHealthTimeoutMs = 750;
        private const int ProbeConnectTimeoutMs = 1400;
        private const int ProbeReadTimeoutMs = 1500;
        private const int ProbeMaxReadBytes = 36864;
        private const int PlayerConnectTimeoutMs = 4000;
        private const int PlayerReadTimeoutMs = 5000;
        private const int PlayerMaxResponseBytes = 524288;
        private const int ClusterUrlTtlMinutes = 240;
        private const int OnDemandIpCooldownSec = 30;
        private const int OnDemandClusterFetchCooldownSec = 60;
        private const int MinProbePort = 16000;
        private const int MaxProbePort = 61000;
        private const SslProtocols TlsProtocols = SslProtocols.Tls12 | (SslProtocols)12288;

        private static readonly string[] SeedVideoIds =
        {
            "jNQXAC9IVRw", "dQw4w9WgXcQ", "tBmsy3T56Qk", "e-hijiDjcwI",
            "7_MdMwi_ZSQ", "nacGqzgHI64", "7-dAfAFY_tI", "VRD40L-vkww",
            "tu1M8UN17TU", "FmoM6ufA7xU", "3PMHgWlu7Ss", "RB0tbZwWGlM",
            "QSaR1oXJ-hU", "TwAEysy_wXY", "gMrN6orika8", "JsiQNr6JP6U",
            "kJQP7kiw5Fk", "9bZkp7q19f0", "OPf0YbXqDm0", "RgKAFK5djSk",
            "JGwWNGJdvx8", "CevxZvSJLk8", "hT_nvWreIhg", "YQHsXMglC9A",
            "09R8_2nJtjg", "60ItHLz5WEA", "SlPhMPnQ58k", "kffacxfA7G4",
            "XqZsoesa55w", "J_ub7Etch2U", "e-ORhEE9VVg", "pRpeEdMmmQ0",
            "mOOPJG4NO-0", "mQDFcfYPVZc", "_FFmkWDshsQ", "C27i7uppVS0",
            "INdBb4tNs9M", "yT3uNfUcGus", "8ciYvZnp_kE", "topkcvSpgEE",
            "WAaj3bgdeQc", "jOgf81zLwXQ", "fJ9rUzIMcZQ", "L_jWHffIx5E",
            "uelHwf8o7_U", "ktvTqknDobU", "2Vv-BfVoq4g", "pXRviuL6vMY"
        };

        private sealed class SignedClusterUrl
        {
            public string Cluster;
            public string PathAndQuery;
            public long ExpiresTicks;
        }

        private sealed class ActiveIpScan
        {
            public readonly TaskCompletionSource<bool> FirstFound = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            public Task FullTask;
            public int TargetTotalCount;
        }

        private enum ProbeOutcome
        {
            Clean,
            PostDrop,
            TlsDrop,
            BindConflict,
            Other
        }

        private readonly GgcPhantomRacer _racer;
        private readonly object _lifecycleLock = new object();
        private readonly ConcurrentDictionary<string, SignedClusterUrl> _clusterUrls = new ConcurrentDictionary<string, SignedClusterUrl>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<uint, Tuple<string, string>> _ipToHostCluster = new ConcurrentDictionary<uint, Tuple<string, string>>();
        private readonly ConcurrentDictionary<uint, ActiveIpScan> _activeIpScans = new ConcurrentDictionary<uint, ActiveIpScan>();
        private readonly ConcurrentDictionary<uint, long> _lastFailedScanTicks = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<string, long> _lastClusterHuntTicks = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, byte> _activeClusterHunts = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim _bgScanGate = new SemaphoreSlim(2, 2);
        private readonly SemaphoreSlim _onDemandScanGate = new SemaphoreSlim(3, 3);
        private readonly object _rngLock = new object();
        private readonly Random _rng = new Random();

        private CancellationTokenSource _cts;
        private Task _bgTask;
        private volatile bool _running;
        private bool _disposed;
        private long _portsFound;
        private int _seedCursor;

        public int CachedClusterCount { get { return _clusterUrls.Count; } }
        public long PortsFound { get { return Interlocked.Read(ref _portsFound); } }

        public GgcCleanPortRadar(GgcPhantomRacer racer)
        {
            _racer = racer;
        }

        public void Start()
        {
            CancellationToken tok;
            lock (_lifecycleLock)
            {
                if (_disposed || _running) return;
                _running = true;
                _cts = new CancellationTokenSource();
                tok = _cts.Token;
                _bgTask = Task.Run(() => RunBackgroundLoopAsync(tok));
            }
        }

        public void Stop()
        {
            CancellationTokenSource cts;
            lock (_lifecycleLock)
            {
                if (!_running) return;
                _running = false;
                cts = _cts;
                _cts = null;
            }
            if (cts != null)
            {
                try { cts.Cancel(); } catch { }
                try { cts.Dispose(); } catch { }
            }
        }

        public void Dispose()
        {
            lock (_lifecycleLock)
            {
                if (_disposed) return;
                _disposed = true;
            }
            Stop();
            try { _bgScanGate.Dispose(); } catch { }
            try { _onDemandScanGate.Dispose(); } catch { }
        }

        internal static bool TryExtractGgcCluster(string host, out string cluster)
        {
            cluster = null;
            if (string.IsNullOrEmpty(host)) return false;
            string h = host.Trim().ToLowerInvariant();
            if (!h.EndsWith(".googlevideo.com", StringComparison.Ordinal)) return false;
            int sep = h.IndexOf("---sn-", StringComparison.Ordinal);
            if (sep < 3 || sep > 4) return false;
            if (h[0] != 'r' || h[1] != 'r') return false;
            for (int i = 2; i < sep; i++)
            {
                char c = h[i];
                if (c < '0' || c > '9') return false;
            }
            int start = sep + 3;
            int end = h.Length - ".googlevideo.com".Length;
            int len = end - start;
            if (len < 4 || len > 40) return false;
            for (int i = start; i < end; i++)
            {
                char c = h[i];
                bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                if (!ok) return false;
            }
            cluster = h.Substring(start, len);
            return true;
        }

        internal static bool IsOracleCleanResponse(int statusCode, int totalBytes)
        {
            if (statusCode == 200) return totalBytes >= GgcPhantomRacer.CleanPortConfirmBytes;
            if (statusCode == 302) return totalBytes >= OracleRedirectMinBytes;
            return false;
        }

        internal static bool TryParseIosPlayerResponse(string json, out string extCluster, out string pathAndQuery)
        {
            extCluster = null;
            pathAndQuery = null;
            if (string.IsNullOrEmpty(json)) return false;

            const string marker = "\"url\":\"";
            int pos = 0;
            while (pos < json.Length)
            {
                int idx = json.IndexOf(marker, pos, StringComparison.Ordinal);
                if (idx < 0) break;
                int valStart = idx + marker.Length;
                int valEnd = valStart;
                while (valEnd < json.Length)
                {
                    char ch = json[valEnd];
                    if (ch == '\\') { valEnd += 2; continue; }
                    if (ch == '"') break;
                    valEnd++;
                }
                if (valEnd >= json.Length) break;
                pos = valEnd + 1;

                string rawUrl = json.Substring(valStart, valEnd - valStart);
                if (rawUrl.IndexOf("googlevideo.com", StringComparison.OrdinalIgnoreCase) < 0 ||
                    rawUrl.IndexOf("/videoplayback?", StringComparison.OrdinalIgnoreCase) < 0)
                    continue;

                string unescaped = rawUrl
                    .Replace("\\u0026", "&")
                    .Replace("\\u003d", "=")
                    .Replace("\\u003D", "=")
                    .Replace("\\/", "/");

                Uri uri;
                if (!Uri.TryCreate(unescaped, UriKind.Absolute, out uri)) continue;
                if (uri.Host.IndexOf("googlevideo.com", StringComparison.OrdinalIgnoreCase) < 0) continue;

                string mnVal = ExtractQueryParam(uri.Query, "mn");
                if (string.IsNullOrEmpty(mnVal)) continue;
                string decodedMn;
                try { decodedMn = Uri.UnescapeDataString(mnVal); }
                catch { decodedMn = mnVal; }
                string[] parts = decodedMn.Split(',');
                string cand = (parts.Length >= 2 ? parts[1] : parts[0]).Trim().ToLowerInvariant();
                if (string.IsNullOrEmpty(cand) || !cand.StartsWith("sn-", StringComparison.Ordinal))
                    continue;
                if (cand.Length < 4 || cand.Length > 40) continue;
                bool validChars = true;
                for (int i = 0; i < cand.Length; i++)
                {
                    char c = cand[i];
                    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
                    {
                        validChars = false;
                        break;
                    }
                }
                if (!validChars) continue;

                string pq = uri.AbsolutePath + uri.Query;
                if (pq.IndexOf("fallback_count=", StringComparison.OrdinalIgnoreCase) < 0)
                    pq += "&fallback_count=1";
                if (pq.IndexOf("range=", StringComparison.OrdinalIgnoreCase) < 0)
                    pq += "&range=0-65535";

                extCluster = cand;
                pathAndQuery = pq;
                return true;
            }
            return false;
        }

        private static string ExtractQueryParam(string query, string key)
        {
            if (string.IsNullOrEmpty(query) || string.IsNullOrEmpty(key)) return null;
            string q = query[0] == '?' ? query.Substring(1) : query;
            string[] pairs = q.Split('&');
            string prefix = key + "=";
            for (int i = 0; i < pairs.Length; i++)
            {
                if (pairs[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return pairs[i].Substring(prefix.Length);
            }
            return null;
        }

        internal static byte[] DechunkHttpBody(byte[] raw, int bodyOffset, int totalLen)
        {
            if (raw == null || bodyOffset < 0 || totalLen <= bodyOffset || totalLen > raw.Length)
                return new byte[0];
            using (var ms = new MemoryStream(Math.Max(64, totalLen - bodyOffset)))
            {
                int pos = bodyOffset;
                while (pos < totalLen)
                {
                    int lineEnd = FindCrlf(raw, pos, totalLen);
                    if (lineEnd < 0) break;
                    int sizeEnd = lineEnd;
                    int semi = Array.IndexOf(raw, (byte)';', pos, lineEnd - pos);
                    if (semi >= 0) sizeEnd = semi;
                    string hexStr = Encoding.ASCII.GetString(raw, pos, sizeEnd - pos).Trim();
                    int chunkLen;
                    if (!int.TryParse(hexStr, System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out chunkLen) || chunkLen < 0)
                        break;
                    pos = lineEnd + 2;
                    if (chunkLen == 0) break;
                    int avail = totalLen - pos;
                    if (chunkLen > avail) chunkLen = avail;
                    ms.Write(raw, pos, chunkLen);
                    pos += chunkLen;
                    if (pos + 1 < totalLen && raw[pos] == (byte)'\r' && raw[pos + 1] == (byte)'\n')
                        pos += 2;
                }
                return ms.ToArray();
            }
        }

        private static int FindCrlf(byte[] buf, int start, int end)
        {
            for (int i = start; i + 1 < end; i++)
            {
                if (buf[i] == (byte)'\r' && buf[i + 1] == (byte)'\n')
                    return i;
            }
            return -1;
        }

        private static int FindHeaderEnd(byte[] buf, int len)
        {
            for (int i = 0; i + 3 < len; i++)
            {
                if (buf[i] == (byte)'\r' && buf[i + 1] == (byte)'\n' &&
                    buf[i + 2] == (byte)'\r' && buf[i + 3] == (byte)'\n')
                    return i;
            }
            return -1;
        }

        private static int ParseHttpStatusCode(byte[] buf, int len)
        {
            if (len < 12) return 0;
            int sp1 = -1;
            int max = Math.Min(len, 32);
            for (int i = 0; i < max; i++)
            {
                if (buf[i] == (byte)' ') { sp1 = i; break; }
                if (buf[i] == (byte)'\r' || buf[i] == (byte)'\n') return 0;
            }
            if (sp1 < 0 || sp1 + 4 > len) return 0;
            int code = 0;
            for (int i = 0; i < 3; i++)
            {
                byte b = buf[sp1 + 1 + i];
                if (b < (byte)'0' || b > (byte)'9') return 0;
                code = code * 10 + (b - (byte)'0');
            }
            return code;
        }

        private async Task<SignedClusterUrl> FetchIosClusterUrlAsync(string videoId, CancellationToken ct)
        {
            if (string.IsNullOrEmpty(videoId) || ct.IsCancellationRequested) return null;
            IPAddress ytIp = null;
            try
            {
                IPAddress[] addrs = await Dns.GetHostAddressesAsync(PlayerHost).ConfigureAwait(false);
                for (int i = 0; i < addrs.Length; i++)
                {
                    if (addrs[i].AddressFamily != AddressFamily.InterNetwork) continue;
                    byte[] b = addrs[i].GetAddressBytes();
                    uint ipBe = IpUtil.ToUInt32Be(b, 0);
                    if (ipBe != 0 && !IpUtil.IsPrivateOrLoopback(ipBe))
                    {
                        ytIp = addrs[i];
                        break;
                    }
                }
            }
            catch { }
            if (ytIp == null || ct.IsCancellationRequested) return null;

            string bodyStr = "{\"videoId\":\"" + videoId +
                "\",\"context\":{\"client\":{\"clientName\":\"IOS\",\"clientVersion\":\"20.10.4\"," +
                "\"deviceMake\":\"Apple\",\"deviceModel\":\"iPhone16,2\"," +
                "\"osName\":\"iPhone\",\"osVersion\":\"18.3.2.22D82\",\"hl\":\"ru\",\"gl\":\"RU\"}}}";
            byte[] bodyBytes = Encoding.UTF8.GetBytes(bodyStr);
            string hdrStr =
                "POST " + PlayerPath + " HTTP/1.1\r\n" +
                "Host: " + PlayerHost + "\r\n" +
                "User-Agent: " + IosUserAgent + "\r\n" +
                "Content-Type: application/json\r\n" +
                "Accept-Encoding: identity\r\n" +
                "Content-Length: " + bodyBytes.Length + "\r\n" +
                "Connection: close\r\n\r\n";
            byte[] hdrBytes = Encoding.ASCII.GetBytes(hdrStr);

            Socket sock = null;
            SslStream ssl = null;
            try
            {
                sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                sock.NoDelay = true;
                using (var connCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                using (connCts.Token.Register(() => { try { sock.Close(); } catch { } }))
                {
                    connCts.CancelAfter(PlayerConnectTimeoutMs);
                    await Task.Factory.FromAsync(
                        (cb, st) => sock.BeginConnect(ytIp, 443, cb, st),
                        ar => sock.EndConnect(ar),
                        null).ConfigureAwait(false);
                }
                if (ct.IsCancellationRequested) return null;

                ssl = new SslStream(new NetworkStream(sock, true), false);
                sock = null;
                using (var tlsCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                using (tlsCts.Token.Register(() => { try { ssl.Close(); } catch { } }))
                {
                    tlsCts.CancelAfter(PlayerReadTimeoutMs);
                    await ssl.AuthenticateAsClientAsync(PlayerHost, null, TlsProtocols, false).ConfigureAwait(false);
                    await ssl.WriteAsync(hdrBytes, 0, hdrBytes.Length, tlsCts.Token).ConfigureAwait(false);
                    await ssl.WriteAsync(bodyBytes, 0, bodyBytes.Length, tlsCts.Token).ConfigureAwait(false);
                    await ssl.FlushAsync(tlsCts.Token).ConfigureAwait(false);

                    using (var ms = new MemoryStream(65536))
                    {
                        byte[] buf = new byte[16384];
                        while (ms.Length < PlayerMaxResponseBytes)
                        {
                            int n = await ssl.ReadAsync(buf, 0, buf.Length, tlsCts.Token).ConfigureAwait(false);
                            if (n <= 0) break;
                            ms.Write(buf, 0, n);
                        }
                        byte[] raw = ms.ToArray();
                        int hdrEnd = FindHeaderEnd(raw, raw.Length);
                        if (hdrEnd < 0) return null;
                        string headers = Encoding.ASCII.GetString(raw, 0, hdrEnd);
                        int bodyStart = hdrEnd + 4;
                        byte[] body;
                        if (headers.IndexOf("transfer-encoding: chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                            body = DechunkHttpBody(raw, bodyStart, raw.Length);
                        else
                        {
                            int bLen = raw.Length - bodyStart;
                            body = new byte[bLen];
                            if (bLen > 0) Buffer.BlockCopy(raw, bodyStart, body, 0, bLen);
                        }
                        string json = Encoding.UTF8.GetString(body);
                        string cluster;
                        string pq;
                        if (TryParseIosPlayerResponse(json, out cluster, out pq))
                        {
                            var entry = new SignedClusterUrl
                            {
                                Cluster = cluster,
                                PathAndQuery = pq,
                                ExpiresTicks = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(ClusterUrlTtlMinutes).Ticks
                            };
                            _clusterUrls[cluster] = entry;
                            return entry;
                        }
                    }
                }
            }
            catch { }
            finally
            {
                if (ssl != null) { try { ssl.Dispose(); } catch { } }
                if (sock != null) { try { sock.Close(); } catch { } }
            }
            return null;
        }

        private async Task<ProbeOutcome> ProbeSinglePortAsync(
            IPAddress dstAddr, uint ipBe, string targetHost, string pathAndQuery, ushort port, CancellationToken ct)
        {
            if (ct.IsCancellationRequested || _racer == null || _racer.IsPausedOrVpnSymbiosis)
                return ProbeOutcome.Other;

            Socket rawSock = null;
            SslStream ssl = null;
            bool tlsOk = false;
            bool timedOut = false;
            int statusCode = 0;
            int totalBytes = 0;
            try
            {
                rawSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                rawSock.NoDelay = true;
                try { rawSock.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true); } catch { }
                try
                {
                    _racer.BindSpecificLocalPort(rawSock, dstAddr, port);
                }
                catch (SocketException)
                {
                    return ProbeOutcome.BindConflict;
                }
                try { rawSock.Ttl = 119; } catch { }

                using (var connCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                using (connCts.Token.Register(() => { AbortSock(rawSock); }))
                {
                    connCts.CancelAfter(ProbeConnectTimeoutMs);
                    await Task.Factory.FromAsync(
                        (cb, st) => rawSock.BeginConnect(dstAddr, 443, cb, st),
                        ar => rawSock.EndConnect(ar),
                        null).ConfigureAwait(false);
                }
                if (ct.IsCancellationRequested) return ProbeOutcome.Other;

                // Keep ownsSocket=false so we always set LingerOption(true, 0) on rawSock before closing.
                ssl = new SslStream(new NetworkStream(rawSock, false), false);
                using (var ioCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                using (ioCts.Token.Register(() => { AbortSock(rawSock); }))
                {
                    ioCts.CancelAfter(ProbeReadTimeoutMs);
                    await ssl.AuthenticateAsClientAsync(targetHost, null, TlsProtocols, false).ConfigureAwait(false);
                    tlsOk = true;

                    byte[] req = Encoding.ASCII.GetBytes(
                        "GET " + pathAndQuery + " HTTP/1.1\r\n" +
                        "Host: " + targetHost + "\r\n" +
                        "User-Agent: " + IosUserAgent + "\r\n" +
                        "Connection: close\r\n\r\n");
                    await ssl.WriteAsync(req, 0, req.Length, ioCts.Token).ConfigureAwait(false);
                    await ssl.FlushAsync(ioCts.Token).ConfigureAwait(false);

                    byte[] buf = new byte[16384];
                    while (totalBytes < ProbeMaxReadBytes)
                    {
                        int n = await ssl.ReadAsync(buf, 0, buf.Length, ioCts.Token).ConfigureAwait(false);
                        if (n <= 0) break;
                        if (statusCode == 0)
                        {
                            byte[] hdrProbe;
                            if (totalBytes == 0)
                            {
                                hdrProbe = buf;
                                statusCode = ParseHttpStatusCode(hdrProbe, n);
                            }
                        }
                        totalBytes += n;
                        if (statusCode == 302 && totalBytes >= OracleRedirectMinBytes)
                            break;
                        if (statusCode == 200 && totalBytes >= GgcPhantomRacer.CleanPortConfirmBytes)
                            break;
                    }
                }
            }
            catch
            {
                if (tlsOk) timedOut = true;
            }
            finally
            {
                if (rawSock != null)
                {
                    try { rawSock.LingerState = new LingerOption(true, 0); } catch { }
                }
                if (ssl != null) { try { ssl.Dispose(); } catch { } }
                if (rawSock != null) { try { rawSock.Close(); } catch { } }
            }

            if (tlsOk && IsOracleCleanResponse(statusCode, totalBytes))
            {
                _racer.RecordCleanSrcPort(ipBe, port, 119, notifyPersistence: true, initialWins: 2);
                _racer.ApplyCleanPortRecycleCooldown(ipBe, port);
                Interlocked.Increment(ref _portsFound);
                return ProbeOutcome.Clean;
            }
            if (tlsOk && timedOut && !ct.IsCancellationRequested)
            {
                _racer.MarkBadSrcPort(ipBe, port);
                return ProbeOutcome.PostDrop;
            }
            return tlsOk ? ProbeOutcome.Other : ProbeOutcome.TlsDrop;
        }

        private static void AbortSock(Socket s)
        {
            if (s == null) return;
            try { s.LingerState = new LingerOption(true, 0); } catch { }
            try { s.Close(); } catch { }
        }

        private int NextRandomPort()
        {
            lock (_rngLock)
                return _rng.Next(MinProbePort, MaxProbePort + 1);
        }

        private ActiveIpScan StartOrJoinIpScan(string targetHost, uint ipBe, string pathAndQuery, int targetCount, int maxBatches, int batchSize, bool isOnDemand)
        {
            ActiveIpScan existing;
            if (_activeIpScans.TryGetValue(ipBe, out existing) && existing != null)
                return existing;

            var created = new ActiveIpScan { TargetTotalCount = targetCount };
            if (!_activeIpScans.TryAdd(ipBe, created))
            {
                if (_activeIpScans.TryGetValue(ipBe, out existing) && existing != null)
                    return existing;
                return created;
            }

            CancellationToken ct = _cts != null ? _cts.Token : CancellationToken.None;
            created.FullTask = Task.Run(() => RunIpScanAsync(created, targetHost, ipBe, pathAndQuery, targetCount, maxBatches, batchSize, isOnDemand, ct));
            return created;
        }

        private async Task RunIpScanAsync(
            ActiveIpScan scan, string targetHost, uint ipBe, string pathAndQuery, int targetCount, int maxBatches, int batchSize, bool isOnDemand, CancellationToken ct)
        {
            bool gateHeld = false;
            int foundThisScan = 0;
            SemaphoreSlim gate = isOnDemand ? _onDemandScanGate : _bgScanGate;
            try
            {
                if (ct.IsCancellationRequested || _racer == null || _racer.IsPausedOrVpnSymbiosis)
                    return;

                await gate.WaitAsync(ct).ConfigureAwait(false);
                gateHeld = true;

                int capTarget = Math.Min(GgcPhantomRacer.MaxCleanPortsPerIp, targetCount);
                if ((!isOnDemand && _racer.CountLiveCleanPortsForIp(ipBe) >= targetCount) ||
                    _racer.CountLiveCleanPortsForIp(ipBe) >= capTarget)
                {
                    scan.FirstFound.TrySetResult(true);
                    return;
                }

                IPAddress dstAddr = new IPAddress(new byte[]
                {
                    (byte)(ipBe >> 24),
                    (byte)(ipBe >> 16),
                    (byte)(ipBe >> 8),
                    (byte)ipBe
                });
                var used = new HashSet<ushort>();
                long nowTicks = DateTime.UtcNow.Ticks;

                for (int batch = 0; batch < maxBatches && !ct.IsCancellationRequested; batch++)
                {
                    if (_racer.IsPausedOrVpnSymbiosis) break;
                    if (!isOnDemand && GameActivityMonitor.IsGameActive) break;
                    if (batch > 0)
                    {
                        try { await Task.Delay(15, ct).ConfigureAwait(false); }
                        catch { break; }
                    }
                    if (_racer.CountLiveCleanPortsForIp(ipBe) >= capTarget && (!isOnDemand || Volatile.Read(ref foundThisScan) >= 1))
                    {
                        scan.FirstFound.TrySetResult(true);
                        break;
                    }

                    var ports = new List<ushort>(batchSize);
                    if (batch == 0)
                    {
                        ushort[] sibs = _racer.GetEnhancedSiblingCandidates(ipBe);
                        for (int i = 0; i < sibs.Length && ports.Count < 4; i++)
                        {
                            ushort sp = sibs[i];
                            if (sp >= 1024 && used.Add(sp))
                                ports.Add(sp);
                        }
                    }

                    int guard = 0;
                    while (ports.Count < batchSize && guard < 250)
                    {
                        guard++;
                        ushort rp = (ushort)NextRandomPort();
                        if (used.Contains(rp)) continue;
                        if (_racer.IsBadSrcPort(ipBe, rp, nowTicks)) continue;
                        used.Add(rp);
                        ports.Add(rp);
                    }
                    if (ports.Count == 0) break;

                    using (var batchCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                    {
                        var tasks = new Task[ports.Count];
                        for (int i = 0; i < ports.Count; i++)
                        {
                            ushort p = ports[i];
                            tasks[i] = Task.Run(async () =>
                            {
                                ProbeOutcome outcome = await ProbeSinglePortAsync(dstAddr, ipBe, targetHost, pathAndQuery, p, batchCts.Token).ConfigureAwait(false);
                                if (outcome == ProbeOutcome.Clean)
                                {
                                    int cur = Interlocked.Increment(ref foundThisScan);
                                    scan.FirstFound.TrySetResult(true);
                                    int liveNow = _racer.CountLiveCleanPortsForIp(ipBe);
                                    if (isOnDemand)
                                    {
                                        if ((cur >= 1 && liveNow >= capTarget) || cur >= 2)
                                        {
                                            try { batchCts.Cancel(); } catch { }
                                        }
                                    }
                                    else if (cur >= targetCount || liveNow >= capTarget)
                                    {
                                        try { batchCts.Cancel(); } catch { }
                                    }
                                }
                            });
                        }
                        try { await Task.WhenAll(tasks).ConfigureAwait(false); } catch { }
                    }

                    if (isOnDemand)
                    {
                        if ((Volatile.Read(ref foundThisScan) >= 1 && _racer.CountLiveCleanPortsForIp(ipBe) >= capTarget) ||
                            Volatile.Read(ref foundThisScan) >= 2)
                            break;
                    }
                    else if (Volatile.Read(ref foundThisScan) >= targetCount || _racer.CountLiveCleanPortsForIp(ipBe) >= capTarget)
                    {
                        break;
                    }
                }

                if (Volatile.Read(ref foundThisScan) == 0)
                {
                    if (_racer.CountLiveCleanPortsForIp(ipBe) == 0)
                        _lastFailedScanTicks[ipBe] = DateTime.UtcNow.Ticks;
                }
                else
                {
                    scan.FirstFound.TrySetResult(true);
                }
            }
            catch { }
            finally
            {
                scan.FirstFound.TrySetResult(false);
                if (gateHeld)
                {
                    try { gate.Release(); } catch { }
                }
                ActiveIpScan ig;
                _activeIpScans.TryRemove(ipBe, out ig);
            }
        }

        private async Task VerifyExistingCleanPortsSynAsync(CancellationToken ct)
        {
            if (_racer == null || _racer.IsPausedOrVpnSymbiosis || GameActivityMonitor.IsGameActive || ct.IsCancellationRequested)
                return;
            List<Tuple<uint, ushort, short>> snap = _racer.GetSnapshotOfCleanPorts();
            if (snap == null || snap.Count == 0)
                return;

            int evictedDead = 0;
            using (var gate = new SemaphoreSlim(6, 6))
            {
                var tasks = new Task[snap.Count];
                for (int i = 0; i < snap.Count; i++)
                {
                    var item = snap[i];
                    tasks[i] = Task.Run(async () =>
                    {
                        bool held = false;
                        Socket s = null;
                        bool connected = false;
                        bool bindConflict = false;
                        bool skippedForGame = false;
                        try
                        {
                            if (ct.IsCancellationRequested || _racer.IsPausedOrVpnSymbiosis || GameActivityMonitor.IsGameActive)
                            {
                                skippedForGame = true;
                                return;
                            }
                            await gate.WaitAsync(ct).ConfigureAwait(false);
                            held = true;
                            if (ct.IsCancellationRequested || _racer.IsPausedOrVpnSymbiosis || GameActivityMonitor.IsGameActive)
                            {
                                skippedForGame = true;
                                return;
                            }

                            uint ipBe = item.Item1;
                            ushort port = item.Item2;
                            short ttl = item.Item3;
                            var dstAddr = new IPAddress(new byte[]
                            {
                                (byte)(ipBe >> 24),
                                (byte)(ipBe >> 16),
                                (byte)(ipBe >> 8),
                                (byte)ipBe
                            });

                            s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                            s.NoDelay = true;
                            try { s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true); } catch { }
                            try
                            {
                                _racer.BindSpecificLocalPort(s, dstAddr, port);
                            }
                            catch (SocketException sex)
                            {
                                if (sex.SocketErrorCode == SocketError.AddressAlreadyInUse ||
                                    sex.SocketErrorCode == SocketError.AccessDenied)
                                {
                                    bindConflict = true;
                                    return;
                                }
                                throw;
                            }
                            try { s.Ttl = ttl; } catch { }

                            using (var synCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                            using (synCts.Token.Register(() => { AbortSock(s); }))
                            {
                                synCts.CancelAfter(SynHealthTimeoutMs);
                                try
                                {
                                    await Task.Factory.FromAsync(
                                        (cb, st) => s.BeginConnect(dstAddr, 443, cb, st),
                                        ar => s.EndConnect(ar),
                                        null).ConfigureAwait(false);
                                    connected = true;
                                }
                                catch (SocketException sex)
                                {
                                    if (sex.SocketErrorCode == SocketError.AddressAlreadyInUse ||
                                        sex.SocketErrorCode == SocketError.AccessDenied)
                                    {
                                        bindConflict = true;
                                        return;
                                    }
                                    throw;
                                }
                            }
                        }
                        catch { }
                        finally
                        {
                            if (s != null)
                            {
                                try { s.LingerState = new LingerOption(true, 0); } catch { }
                                try { s.Close(); } catch { }
                            }
                            if (held && !skippedForGame && !ct.IsCancellationRequested)
                            {
                                try { await Task.Delay(12, ct).ConfigureAwait(false); } catch { }
                            }
                            if (held) { try { gate.Release(); } catch { } }
                        }

                        if (!skippedForGame && !bindConflict && !ct.IsCancellationRequested && !_racer.IsPausedOrVpnSymbiosis && !GameActivityMonitor.IsGameActive)
                        {
                            if (connected)
                            {
                                _racer.RecordCleanPortSynSuccess(item.Item1, item.Item2);
                                _racer.ApplyCleanPortRecycleCooldown(item.Item1, item.Item2);
                            }
                            else
                            {
                                if (_racer.EvictCleanSrcPort(item.Item1, item.Item2, notifyPersistence: true))
                                    Interlocked.Increment(ref evictedDead);
                            }
                        }
                    });
                }
                try { await Task.WhenAll(tasks).ConfigureAwait(false); } catch { }
            }

            if (evictedDead > 0)
            {
                RingLog.Info("Colexit Radar: удалено " + evictedDead + " нерабочих SYN-портов из кэша");
            }
        }

        private async Task RunBackgroundLoopAsync(CancellationToken ct)
        {
            try { await Task.Delay(StartupDelayMs, ct).ConfigureAwait(false); }
            catch { return; }

            while (!ct.IsCancellationRequested)
            {
                if (GameActivityMonitor.IsGameActive)
                {
                    try { await Task.Delay(10000, ct).ConfigureAwait(false); }
                    catch { break; }
                    continue;
                }
                try
                {
                    await RunWarmupPassAsync(ct).ConfigureAwait(false);
                }
                catch { }

                try { await Task.Delay(TimeSpan.FromMinutes(PeriodicIntervalMinutes), ct).ConfigureAwait(false); }
                catch { break; }
            }
        }

        private async Task RunWarmupPassAsync(CancellationToken ct)
        {
            if (_racer == null || _racer.IsPausedOrVpnSymbiosis || GameActivityMonitor.IsGameActive || ct.IsCancellationRequested)
                return;

            await VerifyExistingCleanPortsSynAsync(ct).ConfigureAwait(false);
            if (ct.IsCancellationRequested || _racer.IsPausedOrVpnSymbiosis || GameActivityMonitor.IsGameActive) return;

            long foundBefore = PortsFound;
            int seedCount = Math.Min(StartupSeedCount, SeedVideoIds.Length);
            using (var fetchGate = new SemaphoreSlim(3, 3))
            {
                var fetchTasks = new Task[seedCount];
                for (int i = 0; i < seedCount; i++)
                {
                    string vid = SeedVideoIds[i];
                    fetchTasks[i] = Task.Run(async () =>
                    {
                        bool held = false;
                        try
                        {
                            if (GameActivityMonitor.IsGameActive || ct.IsCancellationRequested) return;
                            await fetchGate.WaitAsync(ct).ConfigureAwait(false);
                            held = true;
                            if (GameActivityMonitor.IsGameActive || ct.IsCancellationRequested) return;
                            await FetchIosClusterUrlAsync(vid, ct).ConfigureAwait(false);
                            try { await Task.Delay(25, ct).ConfigureAwait(false); } catch { }
                        }
                        catch { }
                        finally
                        {
                            if (held) { try { fetchGate.Release(); } catch { } }
                        }
                    });
                }
                try { await Task.WhenAll(fetchTasks).ConfigureAwait(false); } catch { }
            }

            if (ct.IsCancellationRequested || _racer.IsPausedOrVpnSymbiosis || GameActivityMonitor.IsGameActive) return;

            long nowTicks = DateTime.UtcNow.Ticks;
            var clusters = new List<SignedClusterUrl>(MaxStartupClusters);
            foreach (var kv in _clusterUrls)
            {
                if (kv.Value != null && kv.Value.ExpiresTicks > nowTicks)
                {
                    clusters.Add(kv.Value);
                    if (clusters.Count >= MaxStartupClusters) break;
                }
            }

            int ipsQueued = 0;
            var seenIps = new HashSet<uint>();
            var scanTargets = new List<Tuple<string, uint, string>>();

            for (int c = 0; c < clusters.Count && ipsQueued < MaxStartupIpsPerPass && !ct.IsCancellationRequested; c++)
            {
                SignedClusterUrl scu = clusters[c];
                for (int rr = 1; rr <= 5 && ipsQueued < MaxStartupIpsPerPass && !ct.IsCancellationRequested; rr++)
                {
                    string host = "rr" + rr + "---" + scu.Cluster + ".googlevideo.com";
                    try
                    {
                        IPAddress[] addrs = await Dns.GetHostAddressesAsync(host).ConfigureAwait(false);
                        for (int a = 0; a < addrs.Length; a++)
                        {
                            if (addrs[a].AddressFamily != AddressFamily.InterNetwork) continue;
                            uint ipBe = IpUtil.ToUInt32Be(addrs[a].GetAddressBytes(), 0);
                            if (ipBe == 0 || !IpUtil.IsGoogleVideoIp(ipBe)) continue;
                            _ipToHostCluster[ipBe] = Tuple.Create(host, scu.Cluster);
                            if (!seenIps.Add(ipBe)) continue;
                            if (_racer.CountLiveCleanPortsForIp(ipBe) >= TargetCleanPortsPerIp) continue;
                            scanTargets.Add(Tuple.Create(host, ipBe, scu.PathAndQuery));
                            ipsQueued++;
                            break;
                        }
                    }
                    catch { }
                }
            }

            var scanTasks = new List<Task>(scanTargets.Count);
            for (int i = 0; i < scanTargets.Count && !ct.IsCancellationRequested; i++)
            {
                var t = scanTargets[i];
                ActiveIpScan scan = StartOrJoinIpScan(t.Item1, t.Item2, t.Item3, TargetCleanPortsPerIp, MaxStartupBatches, StartupBatchPorts, isOnDemand: false);
                if (scan.FullTask != null) scanTasks.Add(scan.FullTask);
            }
            if (scanTasks.Count > 0)
            {
                try { await Task.WhenAll(scanTasks.ToArray()).ConfigureAwait(false); } catch { }
            }

            long added = PortsFound - foundBefore;
            if (added > 0)
            {
                RingLog.Info(string.Format(
                    "Colexit Radar: {0} кластеров, +{1} чистых портов (всего {2})",
                    clusters.Count, added, _racer.CleanPortCount));
            }
        }

        public void NotifyIpNeedsReplenish(uint ipBe)
        {
            if (!_running || _racer == null || _racer.IsPausedOrVpnSymbiosis || GameActivityMonitor.IsGameActive || ipBe == 0 || !IpUtil.IsGoogleVideoIp(ipBe))
                return;
            if (_racer.CountLiveCleanPortsForIp(ipBe) >= TargetCleanPortsPerIp)
                return;
            long nowTicks = DateTime.UtcNow.Ticks;
            long lastFail;
            if (_lastFailedScanTicks.TryGetValue(ipBe, out lastFail) &&
                (nowTicks - lastFail) < TimeSpan.FromSeconds(OnDemandIpCooldownSec).Ticks)
                return;
            Tuple<string, string> hostCl;
            if (!_ipToHostCluster.TryGetValue(ipBe, out hostCl) || hostCl == null)
                return;
            SignedClusterUrl cached;
            if (_clusterUrls.TryGetValue(hostCl.Item2, out cached) && cached != null && cached.ExpiresTicks > nowTicks)
            {
                StartOrJoinIpScan(hostCl.Item1, ipBe, cached.PathAndQuery, TargetCleanPortsPerIp, MaxStartupBatches, StartupBatchPorts, isOnDemand: false);
            }
            else
            {
                StartBackgroundClusterHunt(hostCl.Item2, hostCl.Item1, ipBe, TargetCleanPortsPerIp);
            }
        }

        public Task<bool> TriggerOnDemandAndAwaitFirstAsync(string parsedSni, uint targetIpBe, int waitMs, CancellationToken ct)
        {
            return TriggerOnDemandAndAwaitAdditionalAsync(parsedSni, targetIpBe, waitMs, ct);
        }

        public async Task<bool> TriggerOnDemandAndAwaitAdditionalAsync(string parsedSni, uint targetIpBe, int waitMs, CancellationToken ct)
        {
            if (_racer == null || _racer.IsPausedOrVpnSymbiosis || !_running) return false;
            if (targetIpBe == 0 || !IpUtil.IsGoogleVideoIp(targetIpBe)) return false;

            int curCount = _racer.CountLiveCleanPortsForIp(targetIpBe);
            if (curCount >= GgcPhantomRacer.MaxCleanPortsPerIp) return false;

            string extCluster;
            if (!TryExtractGgcCluster(parsedSni, out extCluster)) return false;
            _ipToHostCluster[targetIpBe] = Tuple.Create(parsedSni, extCluster);

            int desiredCount = Math.Min(GgcPhantomRacer.MaxCleanPortsPerIp, Math.Max(TargetCleanPortsPerIp, curCount + 1));
            long nowTicks = DateTime.UtcNow.Ticks;
            SignedClusterUrl cached;
            if (_clusterUrls.TryGetValue(extCluster, out cached) && cached != null && cached.ExpiresTicks > nowTicks)
            {
                ActiveIpScan scan;
                if (!_activeIpScans.TryGetValue(targetIpBe, out scan) || scan == null)
                {
                    long lastFail;
                    if (_lastFailedScanTicks.TryGetValue(targetIpBe, out lastFail) &&
                        (nowTicks - lastFail) < TimeSpan.FromSeconds(OnDemandIpCooldownSec).Ticks)
                        return false;
                    scan = StartOrJoinIpScan(parsedSni, targetIpBe, cached.PathAndQuery, desiredCount, MaxOnDemandBatches,
                        GameActivityMonitor.IsGameActive ? OnDemandGameBatchPorts : OnDemandBatchPorts, isOnDemand: true);
                }

                if (waitMs <= 0) return false;
                using (var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    try
                    {
                        await Task.WhenAny(scan.FirstFound.Task, Task.Delay(waitMs, waitCts.Token)).ConfigureAwait(false);
                    }
                    catch { }
                    finally
                    {
                        try { waitCts.Cancel(); } catch { }
                    }
                }
                return scan.FirstFound.Task.IsCompleted && scan.FirstFound.Task.Status == TaskStatus.RanToCompletion && scan.FirstFound.Task.Result;
            }

            StartBackgroundClusterHunt(extCluster, parsedSni, targetIpBe, desiredCount);
            return false;
        }

        private void StartBackgroundClusterHunt(string targetCluster, string targetHost, uint targetIpBe, int desiredCount)
        {
            bool gameActiveAtStart = GameActivityMonitor.IsGameActive;
            bool urgentZeroPorts = _racer != null && _racer.CountLiveCleanPortsForIp(targetIpBe) == 0;
            if (gameActiveAtStart && !urgentZeroPorts) return;
            long nowTicks = DateTime.UtcNow.Ticks;
            long lastHunt;
            if (_lastClusterHuntTicks.TryGetValue(targetCluster, out lastHunt) &&
                (nowTicks - lastHunt) < TimeSpan.FromSeconds(OnDemandClusterFetchCooldownSec).Ticks)
                return;
            if (!_activeClusterHunts.TryAdd(targetCluster, 1)) return;
            _lastClusterHuntTicks[targetCluster] = nowTicks;

            CancellationToken ct = _cts != null ? _cts.Token : CancellationToken.None;
            Task.Run(async () =>
            {
                try
                {
                    SignedClusterUrl found = null;
                    int total = gameActiveAtStart ? Math.Min(12, SeedVideoIds.Length) : SeedVideoIds.Length;
                    int maxConc = gameActiveAtStart ? 1 : 3;
                    int paceMs = gameActiveAtStart ? 100 : 25;
                    int startIdx = Interlocked.Add(ref _seedCursor, 6);
                    using (var gate = new SemaphoreSlim(maxConc, maxConc))
                    {
                        var tasks = new List<Task>(total);
                        for (int i = 0; i < total; i++)
                        {
                            string vid = SeedVideoIds[(startIdx + i) % SeedVideoIds.Length];
                            tasks.Add(Task.Run(async () =>
                            {
                                bool held = false;
                                try
                                {
                                    if (Volatile.Read(ref found) != null || (!urgentZeroPorts && GameActivityMonitor.IsGameActive) || ct.IsCancellationRequested) return;
                                    await gate.WaitAsync(ct).ConfigureAwait(false);
                                    held = true;
                                    if (Volatile.Read(ref found) != null || (!urgentZeroPorts && GameActivityMonitor.IsGameActive) || ct.IsCancellationRequested) return;
                                    SignedClusterUrl got = await FetchIosClusterUrlAsync(vid, ct).ConfigureAwait(false);
                                    if (got != null && string.Equals(got.Cluster, targetCluster, StringComparison.OrdinalIgnoreCase))
                                        Interlocked.CompareExchange(ref found, got, null);
                                    try { await Task.Delay(paceMs, ct).ConfigureAwait(false); } catch { }
                                }
                                catch { }
                                finally
                                {
                                    if (held) { try { gate.Release(); } catch { } }
                                }
                            }));
                        }
                        try { await Task.WhenAll(tasks.ToArray()).ConfigureAwait(false); } catch { }
                    }

                    SignedClusterUrl hit = Volatile.Read(ref found);
                    if (hit == null)
                        _clusterUrls.TryGetValue(targetCluster, out hit);
                    bool allowScan = hit != null && !ct.IsCancellationRequested && !_racer.IsPausedOrVpnSymbiosis &&
                                     (urgentZeroPorts || !GameActivityMonitor.IsGameActive);
                    if (allowScan)
                    {
                        bool quietScan = GameActivityMonitor.IsGameActive;
                        StartOrJoinIpScan(targetHost, targetIpBe, hit.PathAndQuery, desiredCount,
                            quietScan ? 2 : MaxOnDemandBatches,
                            quietScan ? OnDemandGameBatchPorts : OnDemandBatchPorts,
                            isOnDemand: quietScan);
                        if (!quietScan)
                        {
                            for (int rr = 1; rr <= 5 && !ct.IsCancellationRequested; rr++)
                            {
                                string sh = "rr" + rr + "---" + targetCluster + ".googlevideo.com";
                                try
                                {
                                    IPAddress[] addrs = await Dns.GetHostAddressesAsync(sh).ConfigureAwait(false);
                                    for (int a = 0; a < addrs.Length; a++)
                                    {
                                        if (addrs[a].AddressFamily != AddressFamily.InterNetwork) continue;
                                        uint sip = IpUtil.ToUInt32Be(addrs[a].GetAddressBytes(), 0);
                                        if (sip == 0 || !IpUtil.IsGoogleVideoIp(sip)) continue;
                                        _ipToHostCluster[sip] = Tuple.Create(sh, targetCluster);
                                        if (sip == targetIpBe) continue;
                                        if (_racer.CountLiveCleanPortsForIp(sip) < TargetCleanPortsPerIp)
                                            StartOrJoinIpScan(sh, sip, hit.PathAndQuery, TargetCleanPortsPerIp, MaxStartupBatches, StartupBatchPorts, isOnDemand: false);
                                        break;
                                    }
                                }
                                catch { }
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    byte ig;
                    _activeClusterHunts.TryRemove(targetCluster, out ig);
                }
            });
        }
    }
}
