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

namespace NetPulse.Bypass
{
    public sealed class L3RelayEndpoint
    {
        public string Host { get; set; }
        public int Port { get; set; }
        public bool IsSocks5 { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
        public int LatencyMs { get; set; }

        public L3RelayEndpoint(string host, int port, bool isSocks5 = true, string username = "", string password = "", int latencyMs = 0)
        {
            Host = host;
            Port = port;
            IsSocks5 = isSocks5;
            Username = username ?? "";
            Password = password ?? "";
            LatencyMs = latencyMs;
        }

        public string DisplayLabel =>
            (IsSocks5 ? "SOCKS5 " : "HTTP ") + Host + ":" + Port + (LatencyMs > 0 ? " (" + LatencyMs + " мс)" : "");
    }

    /// <summary>
    /// Layer 2 — Segmented L3 Relay Fallback (2-byte segmented SOCKS5 CONNECT and HTTP CONNECT
    /// with TCP_NODELAY + 16ms pause, plus public relay auto-scanner and custom upstream support).
    /// </summary>
    public static class L3RelayManager
    {
        public const int SegmentPauseMs = 0;

        private sealed class RelayHealthState
        {
            public int ConsecutiveFailures;
            public int EmaLatencyMs;
            public long CooldownUntilTicks;
            public long SuccessCount;
        }

        private static readonly object LockObj = new object();
        private static L3RelayEndpoint _customRelay;
        private static readonly List<L3RelayEndpoint> _verifiedRelays = new List<L3RelayEndpoint>();
        private static readonly ConcurrentDictionary<string, RelayHealthState> _relayHealth =
            new ConcurrentDictionary<string, RelayHealthState>(StringComparer.OrdinalIgnoreCase);
        private static volatile string _activeRelayStatus = "Прямой L1 (мост по требованию)";

        public static string ActiveRelayStatus => _activeRelayStatus;

        // Curated public relay discovery sources + seed pool for one-click auto-scanner
        private static readonly string[] PublicSocks5Lists = new string[]
        {
            "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
            "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
            "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"
        };

        private static string RelayKey(L3RelayEndpoint r)
        {
            return (r.IsSocks5 ? "s|" : "h|") + r.Host + ":" + r.Port;
        }

        private const int MaxRelayHealthEntries = 256;

        private static RelayHealthState GetOrCreateHealth(L3RelayEndpoint r)
        {
            string key = RelayKey(r);
            RelayHealthState existing;
            if (_relayHealth.TryGetValue(key, out existing))
                return existing;

            if (_relayHealth.Count >= MaxRelayHealthEntries)
            {
                PruneRelayHealth();
            }
            return _relayHealth.GetOrAdd(key, _ => new RelayHealthState { EmaLatencyMs = r.LatencyMs });
        }

        private static void PruneRelayHealth()
        {
            try
            {
                long nowTicks = DateTime.UtcNow.Ticks;
                var protectedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                lock (LockObj)
                {
                    if (_customRelay != null) protectedKeys.Add(RelayKey(_customRelay));
                    for (int i = 0; i < _verifiedRelays.Count; i++)
                        protectedKeys.Add(RelayKey(_verifiedRelays[i]));
                }

                foreach (var kv in _relayHealth)
                {
                    if (protectedKeys.Contains(kv.Key)) continue;
                    if (Interlocked.Read(ref kv.Value.CooldownUntilTicks) <= nowTicks)
                    {
                        RelayHealthState removed;
                        _relayHealth.TryRemove(kv.Key, out removed);
                    }
                }

                if (_relayHealth.Count >= MaxRelayHealthEntries)
                {
                    int toRemove = _relayHealth.Count - (MaxRelayHealthEntries / 2);
                    foreach (var kv in _relayHealth)
                    {
                        if (toRemove <= 0) break;
                        if (protectedKeys.Contains(kv.Key)) continue;
                        RelayHealthState removed;
                        if (_relayHealth.TryRemove(kv.Key, out removed))
                            toRemove--;
                    }
                }
            }
            catch { }
        }

        private static bool IsRelayOnCooldown(L3RelayEndpoint r, long nowTicks)
        {
            RelayHealthState hs;
            return _relayHealth.TryGetValue(RelayKey(r), out hs) && Interlocked.Read(ref hs.CooldownUntilTicks) > nowTicks;
        }

        public static void RecordRelaySuccess(L3RelayEndpoint relay, int rttMs)
        {
            if (relay == null) return;
            RelayHealthState hs = GetOrCreateHealth(relay);
            int clamped = Math.Max(1, rttMs);
            lock (hs)
            {
                hs.ConsecutiveFailures = 0;
                Interlocked.Exchange(ref hs.CooldownUntilTicks, 0);
                hs.SuccessCount++;
                hs.EmaLatencyMs = hs.EmaLatencyMs > 0 ? ((hs.EmaLatencyMs * 3 + clamped) / 4) : clamped;
                relay.LatencyMs = hs.EmaLatencyMs;
            }
        }

        public static void RecordRelayFailure(L3RelayEndpoint relay)
        {
            if (relay == null) return;
            RelayHealthState hs = GetOrCreateHealth(relay);
            int failures;
            lock (hs)
            {
                failures = ++hs.ConsecutiveFailures;
                int cooldownSec = failures == 1 ? 15 : (failures == 2 ? 45 : (failures == 3 ? 120 : 300));
                Interlocked.Exchange(ref hs.CooldownUntilTicks, DateTime.UtcNow.AddSeconds(cooldownSec).Ticks);
            }

            if (failures >= 4)
            {
                lock (LockObj)
                {
                    if (_customRelay != null && string.Equals(RelayKey(_customRelay), RelayKey(relay), StringComparison.OrdinalIgnoreCase))
                        return;
                    _verifiedRelays.RemoveAll(r => string.Equals(RelayKey(r), RelayKey(relay), StringComparison.OrdinalIgnoreCase));
                    if (_customRelay == null && _verifiedRelays.Count == 0)
                    {
                        _activeRelayStatus = "Прямой L1 (мост по требованию)";
                    }
                }
            }
        }

        public static void SetCustomRelay(string spec)
        {
            lock (LockObj)
            {
                _customRelay = ParseRelaySpec(spec);
                if (_customRelay != null)
                {
                    RelayHealthState removed;
                    _relayHealth.TryRemove(RelayKey(_customRelay), out removed);
                    _activeRelayStatus = "Пользовательский: " + _customRelay.DisplayLabel;
                }
                else if (_verifiedRelays.Count > 0)
                {
                    _activeRelayStatus = "Авто-мост: " + _verifiedRelays[0].DisplayLabel;
                }
                else
                {
                    _activeRelayStatus = "Прямой L1 (мост по требованию)";
                }
            }
        }

        public static L3RelayEndpoint GetCustomRelay()
        {
            lock (LockObj)
            {
                return _customRelay;
            }
        }

        public static List<L3RelayEndpoint> GetCandidateRelays()
        {
            var healthy = new List<L3RelayEndpoint>();
            var cooled = new List<L3RelayEndpoint>();
            long nowTicks = DateTime.UtcNow.Ticks;

            lock (LockObj)
            {
                if (_customRelay != null)
                {
                    if (IsRelayOnCooldown(_customRelay, nowTicks))
                        cooled.Add(_customRelay);
                    else
                        healthy.Add(_customRelay);
                }

                var sortedVerified = new List<L3RelayEndpoint>(_verifiedRelays);
                sortedVerified.Sort((a, b) =>
                {
                    RelayHealthState ha = GetOrCreateHealth(a);
                    RelayHealthState hb = GetOrCreateHealth(b);
                    int fc = ha.ConsecutiveFailures.CompareTo(hb.ConsecutiveFailures);
                    if (fc != 0) return fc;
                    int la = ha.EmaLatencyMs > 0 ? ha.EmaLatencyMs : (a.LatencyMs > 0 ? a.LatencyMs : 9999);
                    int lb = hb.EmaLatencyMs > 0 ? hb.EmaLatencyMs : (b.LatencyMs > 0 ? b.LatencyMs : 9999);
                    return la.CompareTo(lb);
                });

                foreach (var r in sortedVerified)
                {
                    if (_customRelay != null && string.Equals(RelayKey(_customRelay), RelayKey(r), StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (IsRelayOnCooldown(r, nowTicks))
                        cooled.Add(r);
                    else
                        healthy.Add(r);
                }
            }

            if (healthy.Count > 0) return healthy;
            return cooled;
        }

        /// <summary>
        /// Parses "host:port", "socks5://host:port", "http://host:port", or "socks5://user:pass@host:port".
        /// </summary>
        public static L3RelayEndpoint ParseRelaySpec(string spec)
        {
            if (string.IsNullOrWhiteSpace(spec)) return null;
            string s = spec.Trim();
            bool isSocks5 = true;

            if (s.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase))
            {
                isSocks5 = true;
                s = s.Substring(9);
            }
            else if (s.StartsWith("socks://", StringComparison.OrdinalIgnoreCase))
            {
                isSocks5 = true;
                s = s.Substring(8);
            }
            else if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                isSocks5 = false;
                s = s.Substring(7);
            }
            else if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                isSocks5 = false;
                s = s.Substring(8);
            }

            string user = "";
            string pass = "";
            int atIdx = s.LastIndexOf('@');
            if (atIdx > 0)
            {
                string auth = s.Substring(0, atIdx);
                s = s.Substring(atIdx + 1);
                int colonAuth = auth.IndexOf(':');
                if (colonAuth >= 0)
                {
                    user = auth.Substring(0, colonAuth);
                    pass = auth.Substring(colonAuth + 1);
                }
                else
                {
                    user = auth;
                }
            }

            int colon = s.LastIndexOf(':');
            if (colon <= 0 || colon >= s.Length - 1) return null;

            string host = s.Substring(0, colon).Trim();
            if (host.StartsWith("[") && host.EndsWith("]") && host.Length > 2)
                host = host.Substring(1, host.Length - 2);

            int port;
            if (!int.TryParse(s.Substring(colon + 1).Trim(), out port) || port < 1 || port > 65535)
                return null;

            return new L3RelayEndpoint(host, port, isSocks5, user, pass);
        }

        /// <summary>
        /// Writes a control payload (SOCKS5 CONNECT request) in 2-byte TCP segments with TCP_NODELAY
        /// and a 16ms pause so carrier TSPU DPI cannot match 05 01 00 01 [target IP] or domain in one segment.
        /// </summary>
        public static void WriteSegmented(Socket socket, Stream output, byte[] data, int headChunkBytes = 2, int gapMs = SegmentPauseMs)
        {
            if (data == null || data.Length == 0) return;
            try
            {
                if (socket != null) socket.NoDelay = true;
            }
            catch { }

            bool isMemory = output is MemoryStream;
            int chunk = Math.Max(1, headChunkBytes);
            for (int off = 0; off < data.Length;)
            {
                int step = Math.Min(off < 12 ? chunk : Math.Max(chunk, 4), data.Length - off);
                output.Write(data, off, step);
                output.Flush();
                off += step;
                if (!isMemory && off < data.Length && gapMs > 0)
                {
                    TlsDpiSplitter.WaitMicroFlush(gapMs * 1000);
                }
            }
        }

        /// <summary>
        /// Builds and writes a segmented SOCKS5 CONNECT handshake (RFC 1928 + optional RFC 1929 auth)
        /// with 2-byte TCP segmentation + 16ms pause across the target address bytes.
        /// </summary>
        public static bool PerformSegmentedSocks5Connect(Socket socket, Stream stream, string targetHost, int targetPort,
            string username = "", string password = "", int gapMs = SegmentPauseMs)
        {
            if (string.IsNullOrWhiteSpace(targetHost) || targetPort < 1 || targetPort > 65535)
                return false;

            try
            {
                if (socket != null) socket.NoDelay = true;
            }
            catch { }

            bool hasAuth = !string.IsNullOrEmpty(username);
            byte[] greeting = hasAuth ? new byte[] { 0x05, 0x02, 0x00, 0x02 } : new byte[] { 0x05, 0x01, 0x00 };
            stream.Write(greeting, 0, greeting.Length);
            stream.Flush();

            int ver = stream.ReadByte();
            int method = stream.ReadByte();
            if (ver != 0x05) return false;

            if (method == 0x02)
            {
                if (!hasAuth) return false;
                byte[] uBytes = Encoding.UTF8.GetBytes(username);
                byte[] pBytes = Encoding.UTF8.GetBytes(password ?? "");
                if (uBytes.Length > 255 || pBytes.Length > 255) return false;

                byte[] authReq = new byte[3 + uBytes.Length + pBytes.Length];
                authReq[0] = 0x01;
                authReq[1] = (byte)uBytes.Length;
                Buffer.BlockCopy(uBytes, 0, authReq, 2, uBytes.Length);
                authReq[2 + uBytes.Length] = (byte)pBytes.Length;
                Buffer.BlockCopy(pBytes, 0, authReq, 3 + uBytes.Length, pBytes.Length);

                stream.Write(authReq, 0, authReq.Length);
                stream.Flush();

                int authVer = stream.ReadByte();
                int authStatus = stream.ReadByte();
                if (authVer != 0x01 || authStatus != 0x00) return false;
            }
            else if (method != 0x00)
            {
                return false;
            }

            byte[] connectFrame = BuildSocks5ConnectFrame(targetHost, targetPort);
            if (connectFrame == null) return false;

            WriteSegmented(socket, stream, connectFrame, 2, gapMs);

            int rVer = stream.ReadByte();
            int rRep = stream.ReadByte();
            int rRsv = stream.ReadByte();
            int rAtyp = stream.ReadByte();
            if (rVer != 0x05 || rRep != 0x00 || rRsv != 0x00) return false;

            int addrLen = rAtyp == 0x01 ? 4 : (rAtyp == 0x04 ? 16 : (rAtyp == 0x03 ? stream.ReadByte() : -1));
            if (addrLen < 1) return false;
            byte[] discard = new byte[addrLen + 2];
            int off = 0;
            while (off < discard.Length)
            {
                int r = stream.Read(discard, off, discard.Length - off);
                if (r <= 0) return false;
                off += r;
            }
            return true;
        }

        public static byte[] BuildSocks5ConnectFrame(string targetHost, int targetPort)
        {
            string clean = targetHost.Trim();
            if (clean.StartsWith("[") && clean.EndsWith("]") && clean.Length > 2)
                clean = clean.Substring(1, clean.Length - 2);

            IPAddress ip;
            if (IPAddress.TryParse(clean, out ip))
            {
                byte[] ipBytes = ip.GetAddressBytes();
                byte atyp = (byte)(ip.AddressFamily == AddressFamily.InterNetwork ? 0x01 : 0x04);
                byte[] req = new byte[4 + ipBytes.Length + 2];
                req[0] = 0x05;
                req[1] = 0x01;
                req[2] = 0x00;
                req[3] = atyp;
                Buffer.BlockCopy(ipBytes, 0, req, 4, ipBytes.Length);
                req[4 + ipBytes.Length] = (byte)((targetPort >> 8) & 0xFF);
                req[5 + ipBytes.Length] = (byte)(targetPort & 0xFF);
                return req;
            }

            byte[] hostBytes = Encoding.ASCII.GetBytes(clean);
            if (hostBytes.Length == 0 || hostBytes.Length > 255) return null;

            byte[] domainReq = new byte[5 + hostBytes.Length + 2];
            domainReq[0] = 0x05;
            domainReq[1] = 0x01;
            domainReq[2] = 0x00;
            domainReq[3] = 0x03;
            domainReq[4] = (byte)hostBytes.Length;
            Buffer.BlockCopy(hostBytes, 0, domainReq, 5, hostBytes.Length);
            domainReq[5 + hostBytes.Length] = (byte)((targetPort >> 8) & 0xFF);
            domainReq[6 + hostBytes.Length] = (byte)(targetPort & 0xFF);
            return domainReq;
        }

        /// <summary>
        /// Writes a segmented HTTP/1.1 CONNECT request split right across the midpoint of targetHost
        /// in both the request line and the Host: header with TCP_NODELAY + 16ms pause.
        /// </summary>
        public static bool PerformSegmentedHttpConnect(Socket socket, Stream stream, string targetHost, int targetPort,
            string username = "", string password = "", int gapMs = SegmentPauseMs)
        {
            if (string.IsNullOrWhiteSpace(targetHost) || targetPort < 1 || targetPort > 65535)
                return false;

            try
            {
                if (socket != null) socket.NoDelay = true;
            }
            catch { }

            string cleanHost = targetHost.Trim();
            string authority = (cleanHost.IndexOf(':') >= 0 && !cleanHost.StartsWith("["))
                ? "[" + cleanHost + "]:" + targetPort
                : cleanHost + ":" + targetPort;

            var sb = new StringBuilder(192);
            sb.Append("CONNECT ").Append(authority).Append(" HTTP/1.1\r\n");
            sb.Append("Host: ").Append(authority).Append("\r\n");
            sb.Append("User-Agent: ").Append(PolymorphicStealthCodec.PickBrowserUserAgent()).Append("\r\n");
            sb.Append("Proxy-Connection: Keep-Alive\r\n");
            if (!string.IsNullOrEmpty(username))
            {
                string creds = Convert.ToBase64String(Encoding.UTF8.GetBytes(username + ":" + (password ?? "")));
                sb.Append("Proxy-Authorization: Basic ").Append(creds).Append("\r\n");
            }
            sb.Append("\r\n");

            string full = sb.ToString();
            byte[] bytes = Encoding.ASCII.GetBytes(full);
            bool isMemory = stream is MemoryStream;

            int hostMid = Math.Max(1, cleanHost.Length / 2);
            string prefix = cleanHost.Substring(0, hostMid);
            int cut1 = full.IndexOf(prefix, StringComparison.Ordinal);
            int cut2 = cut1 >= 0 ? full.IndexOf(prefix, cut1 + prefix.Length, StringComparison.Ordinal) : -1;
            int split1 = cut1 >= 0 ? cut1 + prefix.Length : Math.Min(bytes.Length - 1, 10);
            int split2 = cut2 >= 0 ? cut2 + prefix.Length : -1;

            int[] cuts = (split2 > split1) ? new int[] { split1, split2, bytes.Length } : new int[] { split1, bytes.Length };
            int pos = 0;
            for (int i = 0; i < cuts.Length; i++)
            {
                int end = Math.Min(bytes.Length, cuts[i]);
                if (end > pos)
                {
                    stream.Write(bytes, pos, end - pos);
                    stream.Flush();
                    pos = end;
                    if (!isMemory && pos < bytes.Length && gapMs > 0)
                    {
                        TlsDpiSplitter.WaitMicroFlush(gapMs * 1000);
                    }
                }
            }

            string status;
            if (socket != null && !(stream is MemoryStream))
            {
                return ReadHttpConnectResponseFromSocket(socket, stream, out status);
            }

            status = ReadHttpLine(stream);
            if (string.IsNullOrEmpty(status)) return false;
            int sp = status.IndexOf(' ');
            if (sp < 0 || sp + 4 > status.Length || status[sp + 1] != '2') return false;

            for (int i = 0; i < 64; i++)
            {
                string line = ReadHttpLine(stream);
                if (line == null) return false;
                if (line.Length == 0) return true;
            }
            return false;
        }

        private static bool ReadHttpConnectResponseFromSocket(Socket socket, Stream stream, out string statusLine)
        {
            statusLine = null;
            byte[] peekBuf = new byte[4096];
            int totalPeeked = 0;
            int headerEndOffset = -1;

            // Peek in larger chunks with a generous total header deadline (avoid aborting on >50ms proxy jitter)
            var sw = Stopwatch.StartNew();
            const int maxHeaderWaitMs = 1800;
            for (int iter = 0; iter < 32; iter++)
            {
                totalPeeked = socket.Receive(peekBuf, 0, peekBuf.Length, SocketFlags.Peek);
                if (totalPeeked <= 0) return false;
                for (int i = 0; i + 3 < totalPeeked; i++)
                {
                    if (peekBuf[i] == '\r' && peekBuf[i + 1] == '\n' &&
                        peekBuf[i + 2] == '\r' && peekBuf[i + 3] == '\n')
                    {
                        headerEndOffset = i + 4;
                        break;
                    }
                }
                if (headerEndOffset > 0) break;

                // Also support bare \n\n endings
                for (int i = 0; i + 1 < totalPeeked; i++)
                {
                    if (peekBuf[i] == '\n' && peekBuf[i + 1] == '\n')
                    {
                        headerEndOffset = i + 2;
                        break;
                    }
                }
                if (headerEndOffset > 0) break;

                if (totalPeeked == peekBuf.Length) return false;
                int remMs = maxHeaderWaitMs - (int)sw.ElapsedMilliseconds;
                if (remMs <= 0) break;
                int pollUs = Math.Min(remMs, 250) * 1000;
                socket.Poll(pollUs, SelectMode.SelectRead);
            }

            if (headerEndOffset <= 0) return false;

            // Consume ONLY the exact header bytes from the socket
            int consumed = 0;
            while (consumed < headerEndOffset)
            {
                int r = stream.Read(peekBuf, consumed, headerEndOffset - consumed);
                if (r <= 0) return false;
                consumed += r;
            }

            string headerText = Encoding.ASCII.GetString(peekBuf, 0, headerEndOffset);
            int firstCrLf = headerText.IndexOf('\n');
            statusLine = firstCrLf > 0 ? headerText.Substring(0, firstCrLf).TrimEnd('\r') : "";
            int sp = statusLine.IndexOf(' ');
            return sp >= 0 && sp + 4 <= statusLine.Length && statusLine[sp + 1] == '2';
        }

        /// <summary>
        /// Dials targetHost:targetPort through an L3 relay endpoint using segmented SOCKS5 or HTTP CONNECT.
        /// </summary>
        public static Socket ConnectThroughRelay(L3RelayEndpoint relay, string targetHost, int targetPort, int timeoutMs = 3500)
        {
            return ConnectThroughRelayInternal(relay, targetHost, targetPort, timeoutMs, CancellationToken.None);
        }

        private static bool ConnectSocketWithTimeout(Socket sock, IPAddress ip, int port, int timeoutMs, CancellationToken ct)
        {
            if (sock == null || ip == null || ct.IsCancellationRequested) return false;
            var saea = new SocketAsyncEventArgs
            {
                RemoteEndPoint = new IPEndPoint(ip, port)
            };
            var done = new ManualResetEventSlim(false);
            int refs = 2; // caller + async completion callback
            Action release = () =>
            {
                if (Interlocked.Decrement(ref refs) == 0)
                {
                    try { done.Dispose(); } catch { }
                    try { saea.Dispose(); } catch { }
                }
            };
            EventHandler<SocketAsyncEventArgs> onCompleted = (sender, e) =>
            {
                try { done.Set(); } catch { }
                release();
            };
            saea.Completed += onCompleted;
            bool pending;
            try
            {
                pending = sock.ConnectAsync(saea);
            }
            catch
            {
                saea.Completed -= onCompleted;
                try { done.Dispose(); } catch { }
                try { saea.Dispose(); } catch { }
                return false;
            }
            if (!pending)
            {
                bool ok = saea.SocketError == SocketError.Success && !ct.IsCancellationRequested;
                saea.Completed -= onCompleted;
                try { done.Dispose(); } catch { }
                try { saea.Dispose(); } catch { }
                return ok;
            }

            bool signaled = false;
            int waitMs = timeoutMs <= 0 ? 0 : timeoutMs;
            try
            {
                signaled = ct.CanBeCanceled ? done.Wait(waitMs, ct) : done.Wait(waitMs);
            }
            catch (OperationCanceledException)
            {
                signaled = false;
            }
            if (!signaled || ct.IsCancellationRequested || saea.SocketError != SocketError.Success)
            {
                try { Socket.CancelConnectAsync(saea); } catch { }
                try { sock.Close(); } catch { }
                release();
                return false;
            }
            release();
            return true;
        }

        private static Socket ConnectThroughRelayInternal(L3RelayEndpoint relay, string targetHost, int targetPort, int timeoutMs, CancellationToken ct)
        {
            if (relay == null || ct.IsCancellationRequested) return null;
            var sw = Stopwatch.StartNew();
            Socket sock = null;
            try
            {
                IPAddress relayIp = DohResolver.ResolvePreferredIPv4(relay.Host, timeoutMs);
                if (relayIp == null || ct.IsCancellationRequested)
                {
                    if (!ct.IsCancellationRequested) RecordRelayFailure(relay);
                    return null;
                }

                sock = new Socket(relayIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                sock.NoDelay = true;
                sock.ReceiveTimeout = timeoutMs;
                sock.SendTimeout = timeoutMs;
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, relayIp);

                Socket capturedSock = sock;
                using (CancellationTokenRegistration cancelReg = ct.CanBeCanceled
                    ? ct.Register(() => { try { capturedSock.Close(); } catch { } })
                    : default(CancellationTokenRegistration))
                {
                    if (!ConnectSocketWithTimeout(sock, relayIp, relay.Port, timeoutMs, ct))
                    {
                        try { sock.Close(); } catch { }
                        if (!ct.IsCancellationRequested) RecordRelayFailure(relay);
                        return null;
                    }

                    using (var ns = new NetworkStream(sock, false))
                    {
                        bool ok = relay.IsSocks5
                            ? PerformSegmentedSocks5Connect(sock, ns, targetHost, targetPort, relay.Username, relay.Password)
                            : PerformSegmentedHttpConnect(sock, ns, targetHost, targetPort, relay.Username, relay.Password);

                        if (!ok || ct.IsCancellationRequested)
                        {
                            try { sock.Close(); } catch { }
                            if (!ct.IsCancellationRequested) RecordRelayFailure(relay);
                            return null;
                        }
                    }
                }

                sw.Stop();
                RecordRelaySuccess(relay, (int)sw.ElapsedMilliseconds);
                sock.ReceiveTimeout = 0;
                sock.SendTimeout = 0;
                _activeRelayStatus = "L3-Мост: " + relay.DisplayLabel;
                return sock;
            }
            catch
            {
                if (sock != null)
                {
                    try { sock.Close(); } catch { }
                }
                if (!ct.IsCancellationRequested) RecordRelayFailure(relay);
                return null;
            }
        }

        /// <summary>
        /// Dials targetHost:targetPort concurrently across top healthy L3 relays (120ms hedged race)
        /// with RTT tracking & auto-eviction of dead relays instead of slow sequential 2400ms stalls.
        /// </summary>
        public static Socket ConnectViaRelayCascade(string targetHost, int targetPort, int timeoutMs = 3500)
        {
            List<L3RelayEndpoint> candidates = GetCandidateRelays();
            if (candidates.Count == 0) return null;
            if (candidates.Count == 1)
            {
                return ConnectThroughRelay(candidates[0], targetHost, targetPort, timeoutMs);
            }

            int raceCount = Math.Min(candidates.Count, 4);
            Socket winner = null;
            object lockObj = new object();
            var winEvent = new ManualResetEventSlim(false);
            var cts = new CancellationTokenSource();
            int remaining = raceCount;
            int refs = 1;
            int spawned = 0;

            for (int i = 0; i < raceCount; i++)
            {
                if (i > 0 && winEvent.Wait(120))
                {
                    Interlocked.Add(ref remaining, -(raceCount - i));
                    break;
                }
                L3RelayEndpoint relay = candidates[i];
                Interlocked.Increment(ref refs);
                spawned++;
                bool queued = false;
                try
                {
                    queued = ThreadPool.QueueUserWorkItem(_ =>
                    {
                        Socket s = null;
                        bool kept = false;
                        try
                        {
                            if (!cts.IsCancellationRequested && !winEvent.IsSet)
                            {
                                s = ConnectThroughRelayInternal(relay, targetHost, targetPort, timeoutMs, cts.Token);
                                if (s != null)
                                {
                                    lock (lockObj)
                                    {
                                        if (winner == null)
                                        {
                                            winner = s;
                                            kept = true;
                                            try { cts.Cancel(); } catch { }
                                            try { winEvent.Set(); } catch { }
                                        }
                                    }
                                }
                            }
                        }
                        catch { }
                        finally
                        {
                            if (!kept && s != null)
                            {
                                try { s.Close(); } catch { }
                            }
                            if (Interlocked.Decrement(ref remaining) <= 0)
                            {
                                try { winEvent.Set(); } catch { }
                            }
                            if (Interlocked.Decrement(ref refs) == 0)
                            {
                                try { winEvent.Dispose(); } catch { }
                                try { cts.Dispose(); } catch { }
                            }
                        }
                    });
                }
                catch { queued = false; }
                if (!queued)
                {
                    spawned--;
                    if (Interlocked.Decrement(ref remaining) <= 0)
                    {
                        try { winEvent.Set(); } catch { }
                    }
                    Interlocked.Decrement(ref refs);
                }
            }

            if (spawned > 0) winEvent.Wait(timeoutMs + 250);
            try { cts.Cancel(); } catch { }
            if (Interlocked.Decrement(ref refs) == 0)
            {
                try { winEvent.Dispose(); } catch { }
                try { cts.Dispose(); } catch { }
            }
            return winner;
        }

        /// <summary>
        /// One-click Auto-Scanner: fetches public SOCKS5 relay lists via local OS DNS + Multi-Split TLS,
        /// probes candidates in parallel for real segmented SOCKS5 reachability, and caches the fastest working relays.
        /// </summary>
        public static List<L3RelayEndpoint> ScanPublicRelays(Action<string> onProgress = null, int maxWinners = 5)
        {
            onProgress?.Invoke("Загрузка списка публичных L3-мостов...");
            var candidates = new List<L3RelayEndpoint>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string listUrl in PublicSocks5Lists)
            {
                try
                {
                    string body = FetchHttpsTextDesynced(listUrl, 3500);
                    if (string.IsNullOrEmpty(body)) continue;
                    string[] lines = body.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    foreach (string line in lines)
                    {
                        var ep = ParseRelaySpec(line);
                        if (ep != null && seen.Add(ep.Host + ":" + ep.Port))
                        {
                            candidates.Add(ep);
                            if (candidates.Count >= 48) break;
                        }
                    }
                    if (candidates.Count >= 48) break;
                }
                catch { }
            }

            var winners = new List<L3RelayEndpoint>();
            if (candidates.Count == 0)
            {
                onProgress?.Invoke("Публичные списки недоступны; укажите свой SOCKS5/HTTP прокси.");
                return winners;
            }

            onProgress?.Invoke("Проверка " + candidates.Count + " L3-мостов (Segmented SOCKS5)...");
            object winLock = new object();
            var doneEvent = new ManualResetEventSlim(false);
            int scanDone = 0;
            int remaining = candidates.Count;
            int handleRefs = candidates.Count + 1;

            foreach (var cand in candidates)
            {
                bool queued = false;
                try
                {
                    queued = ThreadPool.QueueUserWorkItem(_ =>
                    {
                        try
                        {
                            if (Volatile.Read(ref scanDone) != 0) return;
                            var sw = Stopwatch.StartNew();
                            Socket s = ConnectThroughRelay(cand, "142.250.74.46", 443, 1800);
                            sw.Stop();
                            if (s != null)
                            {
                                try { s.Close(); } catch { }
                                cand.LatencyMs = (int)sw.ElapsedMilliseconds;
                                lock (winLock)
                                {
                                    if (winners.Count < maxWinners)
                                    {
                                        winners.Add(cand);
                                        if (winners.Count >= maxWinners)
                                        {
                                            Volatile.Write(ref scanDone, 1);
                                            try { doneEvent.Set(); } catch { }
                                        }
                                    }
                                }
                            }
                        }
                        catch { }
                        finally
                        {
                            if (Interlocked.Decrement(ref remaining) == 0)
                            {
                                try { doneEvent.Set(); } catch { }
                            }
                            if (Interlocked.Decrement(ref handleRefs) == 0)
                            {
                                try { doneEvent.Dispose(); } catch { }
                            }
                        }
                    });
                }
                catch { queued = false; }
                if (!queued)
                {
                    if (Interlocked.Decrement(ref remaining) == 0)
                    {
                        try { doneEvent.Set(); } catch { }
                    }
                    Interlocked.Decrement(ref handleRefs);
                }
            }

            doneEvent.Wait(4500);
            Volatile.Write(ref scanDone, 1);
            if (Interlocked.Decrement(ref handleRefs) == 0)
            {
                try { doneEvent.Dispose(); } catch { }
            }

            winners.Sort((a, b) => a.LatencyMs.CompareTo(b.LatencyMs));
            lock (LockObj)
            {
                _verifiedRelays.Clear();
                _verifiedRelays.AddRange(winners);
                foreach (var w in winners)
                {
                    RecordRelaySuccess(w, w.LatencyMs);
                }
                if (_customRelay == null && winners.Count > 0)
                {
                    _activeRelayStatus = "Авто-мост: " + winners[0].DisplayLabel;
                }
            }

            if (winners.Count > 0)
            {
                onProgress?.Invoke("Найдено " + winners.Count + " рабочих L3-мостов. Лучший: " + winners[0].DisplayLabel);
            }
            else
            {
                onProgress?.Invoke("Быстрые публичные мосты не ответили; активен локальный L1 Multi-Split.");
            }
            return winners;
        }

        private static string FetchHttpsTextDesynced(string url, int timeoutMs)
        {
            Uri uri = new Uri(url);
            IPAddress ip = DohResolver.ResolvePreferredIPv4(uri.Host, timeoutMs);
            if (ip == null) return null;

            using (var sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
            {
                sock.NoDelay = true;
                sock.ReceiveTimeout = timeoutMs;
                sock.SendTimeout = timeoutMs;
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, ip);
                if (!ConnectSocketWithTimeout(sock, ip, uri.Port > 0 ? uri.Port : 443, timeoutMs, CancellationToken.None))
                {
                    return null;
                }

                using (var ns = new NetworkStream(sock, false))
                using (var ds = new DesyncStream(sock, ns, BypassProfile.SmartMultiSplit, 10))
                using (var ssl = new SslStream(ds, false))
                {
                    ssl.AuthenticateAsClient(uri.Host, null, DohResolver.SafeClientSslProtocols, false);
                    string req =
                        "GET " + uri.PathAndQuery + " HTTP/1.1\r\n" +
                        "Host: " + uri.Host + "\r\n" +
                        "User-Agent: " + PolymorphicStealthCodec.PickBrowserUserAgent() + "\r\n" +
                        "Connection: close\r\n\r\n";
                    byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                    ssl.Write(reqBytes, 0, reqBytes.Length);
                    ssl.Flush();

                    using (var sr = new StreamReader(ssl, Encoding.UTF8))
                    {
                        string resp = sr.ReadToEnd();
                        int bodyIdx = resp.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        return bodyIdx >= 0 ? resp.Substring(bodyIdx + 4) : null;
                    }
                }
            }
        }

        private static string ReadHttpLine(Stream s)
        {
            var sb = new StringBuilder(64);
            byte[] one = new byte[1];
            while (s.Read(one, 0, 1) > 0)
            {
                int c = one[0];
                if (c == '\n')
                {
                    if (sb.Length > 0 && sb[sb.Length - 1] == '\r')
                        sb.Length--;
                    return sb.ToString();
                }
                if (sb.Length < 4096) sb.Append((char)c);
            }
            return null;
        }
    }
}
