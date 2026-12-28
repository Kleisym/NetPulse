using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace NetPulse.V6
{
    public sealed class ProbeService
    {
        private static readonly string[] DiscordVoiceEndpoints =
        {
            "104.29.149.20:19300",
            "66.22.238.10:50000",
            "162.159.138.232:19300"
        };

        private static readonly string[] BlockpageIndicators =
        {
            "195.82.146.",
            "217.10.34.",
            "rkn",
            "zapret",
            "warning.rt.ru",
            "eais.rkn.gov.ru",
            "blocklist"
        };

        private readonly NetPulseConfig _config;
        private readonly LocalAuthDns _dns;

        internal const string InstagramProbeHost = "www.instagram.com";

        internal ProbeResult ProbeInstagramOnce()
        {
            return ProbeHttps("Instagram", "Web", InstagramProbeHost, "/", 3000, StatusRule.InstagramOk);
        }

        public ProbeService(NetPulseConfig config, LocalAuthDns dns)
        {
            _config = config ?? new NetPulseConfig();
            _dns = dns;
        }

        public Dictionary<string, ProbeResult> RunAllProbes(
            out string gameName, out string gameIp, out int gamePingMs, out int gameJitterMs,
            Task waitBeforeInstagram = null)
        {
            gameName = "Roblox";
            gameIp = "128.116.5.3";
            gamePingMs = 0;
            gameJitterMs = 0;

            var results = new Dictionary<string, ProbeResult>(StringComparer.OrdinalIgnoreCase);
            var tasks = new List<Task<ProbeResult>>
            {
                Task.Run(() => ProbeHttps("YouTube", "Video", "www.youtube.com", "/generate_204", 2600, StatusRule.StandardOkOrRedirect)),
                Task.Run(() => ProbeHttps("Shorts", "Video", "redirector.googlevideo.com", "/generate_204", 2600, StatusRule.StandardOkOrRedirect)),
                Task.Run(() => ProbeHttps("SoundCloud", "Audio", "soundcloud.com", "/robots.txt", 2600, StatusRule.Ok200OrRedirect)),
                Task.Run(() => ProbeHttps("Discord", "Chat", "discord.com", "/api/v10/gateway", 2600, StatusRule.Exact200)),
                Task.Run(() => ProbeHttps("Discord GW", "Chat", "gateway.discord.gg", "/", 2600, StatusRule.DiscordGateway)),
                Task.Run(() => ProbeDiscordVoiceUdp("Discord Voice", DiscordVoiceEndpoints)),
                Task.Run(() => ProbeTelegramWss("Telegram")),
                Task.Run(() =>
                {
                    if (waitBeforeInstagram != null)
                    {
                        try { waitBeforeInstagram.Wait(3200); } catch { }
                    }
                    return ProbeHttps("Instagram", "Web", InstagramProbeHost, "/", 3000, StatusRule.InstagramOk);
                }),
                Task.Run(() => ProbeHttps("X", "Web", "x.com", "/", 3000, StatusRule.XOk)),
                Task.Run(() => ProbeRobloxFull())
            };

            string gIp = gameIp;
            var pingTask = Task.Run(() => MeasureIcmpStats(gIp));

            try { Task.WaitAll(tasks.ToArray(), 5500); } catch { }
            for (int i = 0; i < tasks.Count; i++)
            {
                if (tasks[i].Status == TaskStatus.RanToCompletion && tasks[i].Result != null)
                    results[tasks[i].Result.Name] = tasks[i].Result;
            }

            try
            {
                if (pingTask.Wait(1500))
                {
                    gamePingMs = pingTask.Result.Item1;
                    gameJitterMs = pingTask.Result.Item2;
                }
            }
            catch { }

            results["Roblox ICMP"] = new ProbeResult
            {
                Name = "Roblox ICMP",
                Category = "Game",
                Ok = gamePingMs > 0,
                LatencyMs = gamePingMs > 0 ? gamePingMs : -1,
                ColdTotalMs = gamePingMs > 0 ? gamePingMs : -1,
                TcpRttMs = gamePingMs > 0 ? gamePingMs : -1,
                Detail = gamePingMs > 0 ? string.Format("{0} мс (jitter {1} мс)", gamePingMs, gameJitterMs) : "Нет ICMP-ответа"
            };
            return results;
        }

        private enum StatusRule
        {
            StandardOkOrRedirect, // 200, 204, 301, 302, 303, 307, 308
            Ok200OrRedirect,      // 200, 301, 302, 303, 307, 308
            Exact200,             // 200
            DiscordGateway,       // 200/30x OR 400/404/426 with cloudflare/discord Server header
            InstagramOk,          // 200, 30x, 429
            XOk                   // 200, 30x, OR 403 with cloudflare/cf-ray/x.com/twitter header
        }

        private ProbeResult ProbeRobloxFull()
        {
            var cdnTask = Task.Run(() => ResolveSystemHost("tr.rbxcdn.com"));
            var r = ProbeHttps("Roblox", "Game", "roblox.com", "/robots.txt", 2800, StatusRule.StandardOkOrRedirect);
            IPAddress cdnIp = null;
            try { if (cdnTask.Wait(2500)) cdnIp = cdnTask.Result; } catch { }
            bool cdnValid = false;
            if (cdnIp != null && cdnIp.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = cdnIp.GetAddressBytes();
                uint v4 = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                cdnValid = b[0] != 0 && !IpUtil.IsPrivateOrLoopback(v4);
            }
            else if (cdnIp != null && cdnIp.AddressFamily == AddressFamily.InterNetworkV6)
            {
                cdnValid = true;
            }

            if (r.Ok && cdnValid)
            {
                r.Detail = r.Detail + " · CDN OK (" + cdnIp + ")";
            }
            else if (!cdnValid)
            {
                r.Ok = false;
                r.LatencyMs = -1;
                r.Detail = "tr.rbxcdn.com DNS fail (thumbnails)";
            }
            return r;
        }

        private ProbeResult ProbeTelegramWss(string name)
        {
            int tcpMs;
            int totalMs;
            string detail;
            bool ok = TelegramBridge.ProbeWssHandshake(2600, out tcpMs, out totalMs, out detail);
            return new ProbeResult
            {
                Name = name,
                Category = "Chat",
                Ok = ok,
                LatencyMs = ok ? tcpMs : -1,
                ColdTotalMs = ok ? totalMs : -1,
                TcpRttMs = tcpMs,
                Detail = ok ? string.Format("{0} мс · 101 WSS (cold {1} мс)", tcpMs, totalMs) : ("WSS fail: " + detail)
            };
        }

        private ProbeResult ProbeHttps(string name, string category, string host, string path, int timeoutMs, StatusRule rule)
        {
            var res = new ProbeResult { Name = name, Category = category, LatencyMs = -1, ColdTotalMs = -1, TcpRttMs = -1 };
            Socket sock = null;
            SslStream ssl = null;
            try
            {
                // Honest OS DNS check: do not silently mask broken system DNS with LocalAuthDns fallback.
                IPAddress ip = ResolveSystemHost(host);
                if (ip == null)
                {
                    res.Detail = "OS DNS fail (NSDI?)";
                    return res;
                }

                sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                sock.NoDelay = true;
                try { sock.IOControl((IOControlCode)unchecked((int)0x98000017), BitConverter.GetBytes(1), null); } catch { }
                var totalSw = Stopwatch.StartNew();
                var ar = sock.BeginConnect(ip, 443, null, null);
                try
                {
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false))
                    {
                        res.Detail = "TCP timeout";
                        if (_dns != null && !string.Equals(host, InstagramProbeHost, StringComparison.OrdinalIgnoreCase))
                            _dns.InvalidateHost(host);
                        return res;
                    }
                    sock.EndConnect(ar);
                }
                finally
                {
                    try { ar.AsyncWaitHandle.Close(); } catch { }
                }
                int tcpMs = Math.Max(1, (int)totalSw.ElapsedMilliseconds);
                res.TcpRttMs = tcpMs;
                int remMs = Math.Max(300, timeoutMs - tcpMs);
                sock.ReceiveTimeout = remMs;
                sock.SendTimeout = remMs;

                ssl = new SslStream(new NetworkStream(sock, true), false);
                ssl.AuthenticateAsClient(
                    host,
                    null,
                    System.Security.Authentication.SslProtocols.Tls12 | (System.Security.Authentication.SslProtocols)12288,
                    false);

                string req = "HEAD " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: NetPulse-Colexit/15.0\r\nConnection: close\r\n\r\n";
                byte[] b = Encoding.ASCII.GetBytes(req);
                ssl.Write(b, 0, b.Length);
                ssl.Flush();

                bool earlyStatusOk = (rule != StatusRule.DiscordGateway && rule != StatusRule.XOk);
                string headers = ReadHttpHeaders(ssl, 4096, earlyStatusOk);
                totalSw.Stop();
                if (string.IsNullOrEmpty(headers))
                {
                    res.Detail = "Empty HTTP";
                    return res;
                }

                int statusCode;
                if (!TryParseHttpStatus(headers, out statusCode))
                {
                    res.Detail = "Bad HTTP status";
                    return res;
                }

                if (LooksLikeBlockpage(headers))
                {
                    res.Detail = string.Format("ISP blockpage HTTP {0}", statusCode);
                    return res;
                }

                bool ok = EvaluateStatusRule(rule, statusCode, headers);
                int coldMs = Math.Max(tcpMs, (int)totalSw.ElapsedMilliseconds);
                res.Ok = ok;
                res.ColdTotalMs = coldMs;
                res.LatencyMs = ok ? tcpMs : -1;
                res.Detail = ok
                    ? string.Format("{0} мс · HTTP {1} (cold {2} мс)", tcpMs, statusCode, coldMs)
                    : string.Format("HTTP {0} rejected", statusCode);
                return res;
            }
            catch (Exception ex)
            {
                if (_dns != null && !string.Equals(host, InstagramProbeHost, StringComparison.OrdinalIgnoreCase))
                    _dns.InvalidateHost(host);
                res.Detail = ex.Message;
                return res;
            }
            finally
            {
                try { ssl?.Dispose(); } catch { }
                try { sock?.Close(); } catch { }
            }
        }

        private static string ReadHttpHeaders(SslStream ssl, int maxBytes, bool allowEarlyOkStatusExit)
        {
            byte[] buf = new byte[maxBytes];
            int total = 0;
            while (total < maxBytes)
            {
                int n = ssl.Read(buf, total, maxBytes - total);
                if (n <= 0) break;
                int start = Math.Max(0, total - 3);
                total += n;
                if (allowEarlyOkStatusExit && total >= 14)
                {
                    int nl = -1;
                    for (int i = 0; i < total; i++) { if (buf[i] == '\n') { nl = i; break; } }
                    if (nl >= 12)
                    {
                        string sl = Encoding.ASCII.GetString(buf, 0, nl).Trim();
                        int code;
                        if (TryParseHttpStatus(sl, out code) && (code == 200 || code == 204))
                            return Encoding.ASCII.GetString(buf, 0, total);
                    }
                }
                for (int i = start; i + 3 < total; i++)
                {
                    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                        return Encoding.ASCII.GetString(buf, 0, i + 4);
                }
            }
            return total > 0 ? Encoding.ASCII.GetString(buf, 0, total) : "";
        }

        private static bool TryParseHttpStatus(string headers, out int statusCode)
        {
            statusCode = 0;
            int lineEnd = headers.IndexOf('\n');
            string statusLine = lineEnd >= 0 ? headers.Substring(0, lineEnd).Trim() : headers.Trim();
            if (!statusLine.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase)) return false;
            int sp = statusLine.IndexOf(' ');
            if (sp < 0 || sp + 4 > statusLine.Length) return false;
            int code;
            if (!int.TryParse(statusLine.Substring(sp + 1, 3), out code)) return false;
            if (code < 100 || code > 599) return false;
            statusCode = code;
            return true;
        }

        private static bool LooksLikeBlockpage(string headers)
        {
            string lower = headers.ToLowerInvariant();
            int locIdx = lower.IndexOf("\r\nlocation:", StringComparison.Ordinal);
            if (locIdx < 0) return false;
            int endIdx = lower.IndexOf("\r\n", locIdx + 2, StringComparison.Ordinal);
            string loc = endIdx > locIdx ? lower.Substring(locIdx, endIdx - locIdx) : lower.Substring(locIdx);
            for (int i = 0; i < BlockpageIndicators.Length; i++)
            {
                if (loc.Contains(BlockpageIndicators[i])) return true;
            }
            return false;
        }

        private static bool EvaluateStatusRule(StatusRule rule, int code, string headers)
        {
            bool isRedirect = code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
            switch (rule)
            {
                case StatusRule.Exact200:
                    return code == 200;
                case StatusRule.Ok200OrRedirect:
                    return code == 200 || isRedirect;
                case StatusRule.StandardOkOrRedirect:
                    return code == 200 || code == 204 || isRedirect;
                case StatusRule.InstagramOk:
                    return code == 200 || code == 429 || isRedirect;
                case StatusRule.DiscordGateway:
                    if (code == 200 || isRedirect) return true;
                    if (code == 400 || code == 404 || code == 426)
                        return HasServerMatch(headers, "cloudflare", "discord");
                    return false;
                case StatusRule.XOk:
                    if (code == 200 || isRedirect) return true;
                    if (code == 403)
                    {
                        string lower = headers.ToLowerInvariant();
                        return lower.Contains("\r\ncf-ray:") ||
                               HasServerMatch(headers, "cloudflare", "twitter") ||
                               lower.Contains("x.com") || lower.Contains("twitter");
                    }
                    return false;
                default:
                    return false;
            }
        }

        private static bool HasServerMatch(string headers, string token1, string token2)
        {
            string lower = headers.ToLowerInvariant();
            int idx = lower.IndexOf("\r\nserver:", StringComparison.Ordinal);
            if (idx < 0) return false;
            int endIdx = lower.IndexOf("\r\n", idx + 2, StringComparison.Ordinal);
            string srv = endIdx > idx ? lower.Substring(idx, endIdx - idx) : lower.Substring(idx);
            return srv.Contains(token1) || srv.Contains(token2);
        }

        private static ProbeResult ProbeDiscordVoiceUdp(string name, string[] endpoints)
        {
            var res = new ProbeResult { Name = name, Category = "Voice", LatencyMs = -1, ColdTotalMs = -1, TcpRttMs = -1 };
            if (endpoints == null || endpoints.Length == 0) { res.Detail = "No endpoints"; return res; }
            var cts = new System.Threading.CancellationTokenSource();
            var done = new System.Threading.ManualResetEventSlim(false);
            ProbeResult winner = null;
            string lastErr = "No UDP reply";
            int remaining = endpoints.Length;
            var tasks = new Task[endpoints.Length];
            var tok = cts.Token;

            for (int i = 0; i < endpoints.Length; i++)
            {
                int idx = i;
                string epStr = endpoints[i];
                tasks[i] = Task.Run(() =>
                {
                    UdpClient udp = null;
                    try
                    {
                        if (idx > 0)
                        {
                            try { Task.Delay(idx * 150, tok).Wait(); } catch { return; }
                        }
                        if (tok.IsCancellationRequested) return;
                        int colon = epStr.LastIndexOf(':');
                        if (colon <= 0) return;
                        string ipStr = epStr.Substring(0, colon);
                        int port;
                        if (!int.TryParse(epStr.Substring(colon + 1), out port)) return;

                        udp = new UdpClient();
                        udp.Client.ReceiveTimeout = 450;
                        using (tok.Register(() => { try { udp.Close(); } catch { } }))
                        {
                            // Discord IP discovery 74-byte packet (Type=1, Length=70, SSRC=0x12345678).
                            byte[] pkt = new byte[74];
                            pkt[1] = 1; pkt[3] = 70; pkt[4] = 0x12; pkt[5] = 0x34; pkt[6] = 0x56; pkt[7] = 0x78;
                            byte[] rx = null;
                            var sw = Stopwatch.StartNew();
                            for (int attempt = 0; attempt < 2 && !tok.IsCancellationRequested; attempt++)
                            {
                                try
                                {
                                    udp.Send(pkt, pkt.Length, ipStr, port);
                                    IPEndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                                    rx = udp.Receive(ref ep);
                                    if (rx != null && rx.Length >= 74 && rx[1] == 2) break;
                                }
                                catch (SocketException se)
                                {
                                    if (attempt == 1 || se.SocketErrorCode != SocketError.TimedOut) throw;
                                }
                            }
                            sw.Stop();
                            if (rx != null && rx.Length >= 74 && rx[1] == 2)
                            {
                                int ms = Math.Max(1, (int)sw.ElapsedMilliseconds);
                                var ok = new ProbeResult
                                {
                                    Name = name,
                                    Category = "Voice",
                                    Ok = true,
                                    LatencyMs = ms,
                                    ColdTotalMs = ms,
                                    TcpRttMs = ms,
                                    Detail = string.Format("{0} мс (UDP 74B · {1})", ms, epStr)
                                };
                                if (System.Threading.Interlocked.CompareExchange(ref winner, ok, null) == null)
                                {
                                    try { cts.Cancel(); } catch { }
                                    try { done.Set(); } catch { }
                                }
                            }
                            else System.Threading.Interlocked.Exchange(ref lastErr, "Invalid UDP reply");
                        }
                    }
                    catch (Exception ex)
                    {
                        if (!tok.IsCancellationRequested) System.Threading.Interlocked.Exchange(ref lastErr, ex.Message);
                    }
                    finally
                    {
                        try { udp?.Close(); } catch { }
                        if (System.Threading.Interlocked.Decrement(ref remaining) == 0)
                        {
                            try { done.Set(); } catch { }
                        }
                    }
                });
            }
            try
            {
                done.Wait(1600);
                try { cts.Cancel(); } catch { }
                var win = System.Threading.Volatile.Read(ref winner);
                if (win != null) return win;
                res.Detail = System.Threading.Volatile.Read(ref lastErr);
                return res;
            }
            finally
            {
                var _ = Task.WhenAll(tasks).ContinueWith(__ =>
                {
                    try { cts.Dispose(); } catch { }
                    try { done.Dispose(); } catch { }
                }, TaskScheduler.Default);
            }
        }

        private static IPAddress ResolveSystemHost(string host)
        {
            try
            {
                IPAddress[] ips = Dns.GetHostAddresses(host);
                if (ips == null || ips.Length == 0) return null;
                IPAddress firstV6 = null;
                for (int i = 0; i < ips.Length; i++)
                {
                    if (ips[i].AddressFamily == AddressFamily.InterNetwork) return ips[i];
                    if (firstV6 == null && ips[i].AddressFamily == AddressFamily.InterNetworkV6) firstV6 = ips[i];
                }
                return firstV6;
            }
            catch { return null; }
        }

        private static Tuple<int, int> MeasureIcmpStats(string ip)
        {
            var tasks = new Task<int>[3];
            for (int i = 0; i < 3; i++)
            {
                tasks[i] = Task.Run(() =>
                {
                    try
                    {
                        using (var ping = new Ping())
                        {
                            PingReply r = ping.Send(ip, 450);
                            if (r != null && r.Status == IPStatus.Success)
                                return Math.Max(1, (int)r.RoundtripTime);
                        }
                    }
                    catch { }
                    return 0;
                });
            }
            try { Task.WaitAll(tasks, 700); } catch { }
            var rtts = new List<int>(3);
            for (int i = 0; i < tasks.Length; i++)
            {
                if (tasks[i].Status == TaskStatus.RanToCompletion && tasks[i].Result > 0)
                    rtts.Add(tasks[i].Result);
            }
            if (rtts.Count == 0) return Tuple.Create(0, 0);
            int sum = 0, min = int.MaxValue, max = 0;
            for (int i = 0; i < rtts.Count; i++)
            {
                sum += rtts[i];
                if (rtts[i] < min) min = rtts[i];
                if (rtts[i] > max) max = rtts[i];
            }
            return Tuple.Create(sum / rtts.Count, max - min);
        }
    }
}
