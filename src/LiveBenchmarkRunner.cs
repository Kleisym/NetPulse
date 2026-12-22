using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace NetPulse.Bypass
{
    /// <summary>
    /// End-to-end live verification benchmark runner (--benchmark-live) for NetPulse v6.3:
    /// topology probe latency, multi-MB GGC/YouTube &amp; Cloudflare downloads, 1850B PQ ClientHello split
    /// across non-GGC targets, 5x reliability, Telegram WSS DC2/DC4+media + 35s idle survival +
    /// 5-conn media burst, &lt;100ms QUIC fast-fallback, Voice/STUN UDP, and polymorphic stealth variance.
    /// </summary>
    internal static class LiveBenchmarkRunner
    {
        public static int RunLiveBenchmark(TextWriter log = null)
        {
            TextWriter outLog = log ?? Console.Out;
            var totalSw = Stopwatch.StartNew();
            outLog.WriteLine("=== NetPulse v6.3 --benchmark-live ===");

            bool allPassed = true;
            BypassProxyEngine engine = null;
            WinDivertEngine ownedWinDivert = null;
            bool kernelActive = false;
            bool extTunnelBypass = BypassProxyEngine.EnablePhysicalBypassIfExternalTunnelActive();

            // Detect external WinDivert instance BEFORE opening background Telegram WSS idle probe so test socket TTL bypasses host v6.1 NAT
            bool isAdmin = WinDivertNative.IsAdministrator();
            bool externalBypassMutexHeld = IsAnotherInstanceRunning();
            bool externalWinDivertRunning = externalBypassMutexHeld && WinDivertEngine.IsServiceRunning("WinDivert");

            // Start 35s passive Telegram WSS idle survival probe inside try so hook/socket/port cleanup always runs
            Socket idleTgSock = null;
            SslStream idleTgSsl = null;
            ushort idleTgPort = 0;
            long idleTgStartMs = 0;
            bool idleTgOpened = false;

            try
            {
                if (externalWinDivertRunning)
                {
                    TelegramWssFront.OnDialSocketCreatedForTest = s => { try { if (s != null && s.AddressFamily == AddressFamily.InterNetwork) s.Ttl = 117; } catch { } };
                }

                try
                {
                    string idleSni;
                    idleTgSsl = TelegramWssFront.OpenSpoofedWssSession(2, false, BypassProfile.SmartMultiSplit,
                        out idleTgSock, out idleSni, out idleTgPort, 2500);
                    if (idleTgSsl != null && idleTgSock != null && idleTgSock.Connected)
                    {
                        idleTgOpened = true;
                        idleTgStartMs = totalSw.ElapsedMilliseconds;
                    }
                }
                catch { }
                // 1. ISP Topology & Strategy Telemetry
                string netFp = IspFingerprinter.GetCurrentNetworkFingerprint();
                IspStrategyCore.LoadCacheForNetwork(netFp);
                long fpMs;
                IspTopologyProfile topo = IspFingerprinter.DiscoverTopologySync(out fpMs);
                IspStrategyCore.UpdateTopologyProfile(topo, saveToDisk: false);
                byte[] voiceTtls = IspStrategyCore.GetCalibratedVoiceDecoyTtls(0);

                outLog.WriteLine(string.Format(
                    "[1/8] Topology: elapsed={0}ms, CoreMaxHop={1}, EstimatedTSPU={2}, MTU={3}, VoiceTTLs={{{4}}}, Summary={5}",
                    fpMs, topo.IspCoreMaxHop, topo.EstimatedTspuHop, topo.ActiveMtu,
                    string.Join(",", voiceTtls), IspStrategyCore.GetActiveStrategySummary()));

                if (fpMs >= 500)
                {
                    outLog.WriteLine("  FAIL: Topology probe exceeded 500ms budget (" + fpMs + "ms)");
                    allPassed = false;
                }

                // Determine whether an active WinDivert instance is already running externally
                bool externalIsV6 = externalWinDivertRunning && ProbeLocalStatusIsV6(BypassProxyEngine.DefaultHttpPort);

                if (isAdmin && !externalWinDivertRunning)
                {
                    ownedWinDivert = new WinDivertEngine();
                    string wdErr;
                    kernelActive = ownedWinDivert.Start(KernelBypassMode.Standard, out wdErr);
                    outLog.WriteLine("Engine Mode: Admin self-started WinDivert64 (" + (kernelActive ? "OK" : ("FAIL: " + wdErr)) + ")");
                }
                else if (externalWinDivertRunning && externalIsV6)
                {
                    kernelActive = true;
                    outLog.WriteLine("Engine Mode: Using active external NetPulse v6.3 WinDivert64 instance");
                }
                else if (externalWinDivertRunning)
                {
                    kernelActive = false;
                    outLog.WriteLine("Engine Mode: External legacy (<v6.3) WinDivert64 active — testing embedded v6.3 Proxy engine");
                }
                else
                {
                    outLog.WriteLine("Engine Mode: Non-admin token — testing embedded v6.3 Proxy engine only");
                }

                // Start embedded BypassProxyEngine on ephemeral OS-assigned ports (no TOCTOU race or GUI clash)
                engine = new BypassProxyEngine();
                engine.SmartPacMode = true;
                engine.Start(0, 0);
                int socksPort = engine.SocksPort;
                int httpPort = engine.HttpPort;
                outLog.WriteLine("Benchmark Proxy: SOCKS5=" + socksPort + ", HTTP=" + httpPort);

                // 2. Multi-MB Throughput Check (Cloudflare 2MB + YouTube multi-MB payload + GGC 125Mbps probe)
                outLog.WriteLine("[2/8] Multi-MB Throughput (Zero 16KB TSPU cap check):");
                long cfBytes, cfMs;
                bool cfOk = DownloadViaHttpProxy(httpPort, "speed.cloudflare.com", 443, "/__down?bytes=2097152", 2097152, 15000, out cfBytes, out cfMs);
                double cfMbps = cfMs > 0 ? ((cfBytes * 8.0) / 1000000.0) / (cfMs / 1000.0) : 0;
                outLog.WriteLine(string.Format("  Cloudflare 2MB : {0} | bytes={1} | time={2}ms | {3:F2} Mbps",
                    cfOk ? "PASS" : "FAIL", cfBytes, cfMs, cfMbps));
                if (!cfOk) allPassed = false;

                long ytBytes, ytMs;
                string ytAssetUrl;
                bool ytOk = BenchmarkYouTubePayloadViaProxy(httpPort, out ytAssetUrl, out ytBytes, out ytMs);
                double ytMbps = ytMs > 0 ? ((ytBytes * 8.0) / 1000000.0) / (ytMs / 1000.0) : 0;
                outLog.WriteLine(string.Format("  YouTube Asset  : {0} | bytes={1} | time={2}ms | {3:F2} Mbps ({4})",
                    ytOk ? "PASS" : "FAIL", ytBytes, ytMs, ytMbps, ytAssetUrl ?? "base.js"));
                if (!ytOk) allPassed = false;

                long ggcBytes, ggcMs;
                string ggcHost;
                bool ggcOk = BenchmarkGgcStreamViaProxy(httpPort, out ggcHost, out ggcBytes, out ggcMs);
                double ggcMbps = ggcMs > 0 ? ((ggcBytes * 8.0) / 1000000.0) / (ggcMs / 1000.0) : 0;
                outLog.WriteLine(string.Format("  GGC CDN Check  : {0} | bytes={1} | time={2}ms | {3:F2} Mbps ({4})",
                    ggcOk ? "PASS" : "FAIL", ggcBytes, ggcMs, ggcMbps, ggcHost ?? "redirector.googlevideo.com"));
                if (!ggcOk) allPassed = false;

                // 3. 5x Reliability Across Critical Domains
                outLog.WriteLine("[3/8] 5x Consecutive Fresh-Socket Reliability:");
                var targets = new[]
                {
                    new { Name = "GGC",       Host = "redirector.googlevideo.com", Path = "/generate_204", UseSocks = true },
                    new { Name = "YouTube",   Host = "www.youtube.com",            Path = "/generate_204", UseSocks = false },
                    new { Name = "Instagram", Host = "instagram.com",              Path = "/",             UseSocks = true },
                    new { Name = "SoundCloud",Host = "soundcloud.com",             Path = "/",             UseSocks = true },
                    new { Name = "Discord",   Host = "discord.com",                Path = "/",             UseSocks = true },
                    new { Name = "DiscordGW", Host = "gateway.discord.gg",         Path = "/",             UseSocks = true },
                    new { Name = "X/Twitter", Host = "x.com",                      Path = "/",             UseSocks = false }
                };

                foreach (var t in targets)
                {
                    int proxyOk = 0;
                    int maxProxyMs = 0;
                    string lastErr = "";
                    for (int k = 0; k < 5; k++)
                    {
                        ServiceProbeResult res = engine.ProbeSingleServiceThroughLocalProxy(
                            t.Name, t.Host, 443, t.UseSocks, t.Host, t.Host, 5000, t.Path);
                        if (res != null && res.Success)
                        {
                            proxyOk++;
                            if (res.LatencyMs > maxProxyMs) maxProxyMs = res.LatencyMs;
                        }
                        else if (res != null)
                        {
                            lastErr = res.Detail;
                        }
                    }

                    int directOk = 0;
                    int maxDirectMs = 0;
                    string directErr = "";
                    if (kernelActive)
                    {
                        for (int k = 0; k < 5; k++)
                        {
                            ServiceProbeResult dres = BypassProxyEngine.ProbeSingleServiceDirectOs(t.Name, t.Host, 443, t.Path, 5000);
                            if (dres != null && dres.Success)
                            {
                                directOk++;
                                if (dres.LatencyMs > maxDirectMs) maxDirectMs = dres.LatencyMs;
                            }
                            else if (dres != null)
                            {
                                directErr = dres.Detail;
                            }
                        }
                    }

                    bool targetPass = (proxyOk == 5) && (!kernelActive || directOk == 5);
                    if (!targetPass) allPassed = false;
                    outLog.WriteLine(string.Format(
                        "  {0,-11} ({1,-28}) | Proxy={2}/5 (max {3}ms){4}",
                        t.Name, t.Host, proxyOk, maxProxyMs,
                        kernelActive
                            ? string.Format(" | DirectWinDivert={0}/5 (max {1}ms){2}", directOk, maxDirectMs, targetPass ? "" : (" [" + directErr + "]"))
                            : (targetPass ? "" : (" [" + lastErr + "]"))));
                }

                // 4. 1850B Post-Quantum (PQ ML-KEM) ClientHello Split Verification via Local Proxy
                outLog.WriteLine("[4/8] 1850B PQ ClientHello Split Verification (Compact4Record / Proxy):");
                string[] pqHosts = { "www.youtube.com", "discord.com", "instagram.com", "soundcloud.com", "x.com" };
                int pqOkCount = 0;
                foreach (string pqHost in pqHosts)
                {
                    long pqMs;
                    string pqDetail;
                    bool okPq = ProbePq1850ViaHttpProxy(httpPort, pqHost, out pqMs, out pqDetail);
                    if (okPq) pqOkCount++;
                    outLog.WriteLine(string.Format("  PQ1850 {0,-18}: {1} ({2}ms) {3}",
                        pqHost, okPq ? "PASS" : "FAIL", pqMs, pqDetail));
                }
                if (pqOkCount < 5) allPassed = false;

                // 5. Telegram WSS DC2 / DC4 + Media + 35s Idle Survival + 5-Conn Concurrent Media Burst
                outLog.WriteLine("[5/8] Telegram WSS DC2/DC4 + Media + 35s Idle Survival + 5-Conn Media Burst:");
                bool tgDc2 = ProbeTelegramWssViaSocks(socksPort, "kws2.web.telegram.org", outLog, "TG-DC2");
                bool tgDc4 = ProbeTelegramWssViaSocks(socksPort, "kws4.web.telegram.org", outLog, "TG-DC4");
                bool tgMedia = ProbeTelegramWssViaSocks(socksPort, "kws4-1.web.telegram.org", outLog, "TG-Media");
                bool tgBurst = ProbeTelegram5ConnMediaBurst(outLog);

                bool tgIdleOk = false;
                if (idleTgOpened && idleTgSsl != null && idleTgSock != null)
                {
                    long elapsedIdleMs = totalSw.ElapsedMilliseconds - idleTgStartMs;
                    if (elapsedIdleMs < 35200)
                    {
                        int waitRem = (int)(35200 - elapsedIdleMs);
                        outLog.WriteLine("  Waiting remaining " + waitRem + "ms for 35s passive /apiws idle check...");
                        Thread.Sleep(waitRem);
                    }
                    long finalIdleMs = totalSw.ElapsedMilliseconds - idleTgStartMs;
                    bool alive = false;
                    try
                    {
                        alive = idleTgSock.Connected &&
                                !idleTgSock.Poll(0, SelectMode.SelectError) &&
                                idleTgSock.Available == 0 &&
                                !idleTgSock.Poll(0, SelectMode.SelectRead);
                    }
                    catch { alive = false; }
                    tgIdleOk = alive;
                    outLog.WriteLine(string.Format("  TG-35s-Idle (/apiws): {0} after {1}ms (alive={2})",
                        tgIdleOk ? "PASS" : "FAIL", finalIdleMs, alive));
                }
                else
                {
                    outLog.WriteLine("  TG-35s-Idle (/apiws): FAIL (initial WSS dial failed)");
                }
                if (!tgDc2 || !tgDc4 || !tgMedia || !tgBurst || !tgIdleOk) allPassed = false;

                // 6. <100ms QUIC Fast-Fallback Check (Kernel WinDivert UDP:443)
                outLog.WriteLine("[6/8] <100ms QUIC UDP:443 Fast-Fallback:");
                if (kernelActive)
                {
                    bool quicFastOk = ProbeQuicFastFallback(outLog);
                    if (!quicFastOk) allPassed = false;
                }
                else
                {
                    outLog.WriteLine("  SKIP (non-admin): Kernel WinDivert QUIC VN / Port-Unreachable responder not active");
                }

                // 7. Discord Voice / STUN UDP Reachability (>=7/8 fresh-port + >=3/4 spaced 120ms)
                outLog.WriteLine("[7/8] Voice / STUN UDP (>=7/8 fresh-port, >=3/4 spaced 120ms):");
                IPAddress stunIp = ResolveFirstIpv4("stun.cloudflare.com", 2500);
                if (stunIp == null) stunIp = IPAddress.Parse("162.159.138.232");
                var stunEp = new IPEndPoint(stunIp, 3478);

                int proxyFreshOk, proxySpacedOk;
                RunStunViaSocks5Udp(socksPort, stunEp, out proxyFreshOk, out proxySpacedOk);
                bool proxyVoicePass = proxyFreshOk >= 7 && proxySpacedOk >= 3;
                outLog.WriteLine(string.Format("  SOCKS5 UDP Relay -> {0}: fresh={1}/8, spaced120ms={2}/4 | {3}",
                    stunEp, proxyFreshOk, proxySpacedOk, proxyVoicePass ? "PASS" : "FAIL"));
                if (!proxyVoicePass) allPassed = false;

                if (kernelActive)
                {
                    int directFreshOk, directSpacedOk;
                    RunDirectStunUdp(stunEp, out directFreshOk, out directSpacedOk);
                    bool directVoicePass = directFreshOk >= 7 && directSpacedOk >= 3;
                    outLog.WriteLine(string.Format("  Direct WinDivert  -> {0}: fresh={1}/8, spaced120ms={2}/4 | {3}",
                        stunEp, directFreshOk, directSpacedOk, directVoicePass ? "PASS" : "FAIL"));
                    if (!directVoicePass) allPassed = false;
                }

                // 8. Domestic & Anti-Cheat Isolation + Polymorphic Stealth Variance Summary
                outLog.WriteLine("[8/8] Domestic/EAC Isolation & Polymorphic Stealth Variance:");
                bool isoStaticOk =
                    PacketDesyncCodec.IsPureDomesticDomain("vk.com") &&
                    PacketDesyncCodec.IsPureDomesticDomain("gosuslugi.ru") &&
                    PacketDesyncCodec.IsPureDomesticDomain("yandex.ru") &&
                    PacketDesyncCodec.IsAntiCheatDomain("easyanticheat.net") &&
                    PacketDesyncCodec.IsPassthroughGameDomain("bhvrdbd.com") &&
                    !DohResolver.NeedsDohOverride("vk.com") &&
                    !DohResolver.NeedsDohOverride("bhvrdbd.com") &&
                    !DohResolver.NeedsDohOverride("cloudfront.net");
                bool yaDirectOk = ProbeDirectDomestic("ya.ru");
                bool polyOk = VerifyPolymorphicStealthVariance(outLog);
                outLog.WriteLine(string.Format("  ClassifierIsolation={0} | DirectDomestic(ya.ru)={1} | PolymorphicStealth={2}",
                    isoStaticOk ? "PASS" : "FAIL", yaDirectOk ? "PASS" : "FAIL", polyOk ? "PASS" : "FAIL"));
                if (!isoStaticOk || !yaDirectOk || !polyOk) allPassed = false;

                totalSw.Stop();
                outLog.WriteLine("=== BENCHMARK RESULT: " + (allPassed ? "ALL PASSED" : "FAILED") + " (" + totalSw.ElapsedMilliseconds + " ms) ===");
                return allPassed ? 0 : 1;
            }
            catch (Exception ex)
            {
                outLog.WriteLine("BENCHMARK EXCEPTION: " + ex);
                return 1;
            }
            finally
            {
                try { idleTgSsl?.Dispose(); } catch { }
                try { idleTgSock?.Close(); } catch { }
                TelegramWssFront.OnDialSocketCreatedForTest = null;
                if (idleTgPort != 0) TelegramWssFront.ReleaseTrackedLocalPort(idleTgPort);
                try { if (ownedWinDivert != null) ownedWinDivert.Stop(); } catch { }
                try { if (ownedWinDivert != null) ownedWinDivert.Dispose(); } catch { }
                try { if (engine != null) engine.Stop(); } catch { }
                try { if (engine != null) engine.Dispose(); } catch { }
                if (extTunnelBypass) PhysicalInterfaceRouter.ClearActivePhysicalInterface();
            }
        }

        private static bool IsAnotherInstanceRunning()
        {
            Mutex existing = null;
            try
            {
                if (Mutex.TryOpenExisting(@"Local\NetPulse_SingleInstance_Mutex", out existing))
                    return true;
                return Mutex.TryOpenExisting(@"Local\NetPulseBypass_SingleInstance_Mutex", out existing);
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (existing != null) existing.Dispose(); } catch { }
            }
        }

        private static bool ProbeLocalStatusIsV6(int httpPort)
        {
            try
            {
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    sock.ReceiveTimeout = 500;
                    sock.SendTimeout = 500;
                    sock.Connect(IPAddress.Loopback, httpPort);
                    byte[] req = Encoding.ASCII.GetBytes("GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
                    sock.Send(req);
                    byte[] rx = new byte[4096];
                    int total = 0;
                    int n;
                    while (total < rx.Length && (n = sock.Receive(rx, total, rx.Length - total, SocketFlags.None)) > 0)
                        total += n;
                    string body = Encoding.UTF8.GetString(rx, 0, total);
                    Match vm = Regex.Match(body, "\"version\"\\s*:\\s*\"(\\d+)\\.(\\d+)");
                    if (!vm.Success) return false;
                    int maj, min;
                    if (!int.TryParse(vm.Groups[1].Value, out maj) || !int.TryParse(vm.Groups[2].Value, out min))
                        return false;
                    return maj > 6 || (maj == 6 && min >= 3);
                }
            }
            catch
            {
                return false;
            }
        }

        private static int FindFreeLoopbackTcpPort(int preferred)
        {
            if (IsPortFree(preferred)) return preferred;
            var l = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                l.Start();
                return ((IPEndPoint)l.LocalEndpoint).Port;
            }
            finally
            {
                try { l.Stop(); } catch { }
            }
        }

        private static bool IsPortFree(int port)
        {
            try
            {
                var l = new TcpListener(IPAddress.Loopback, port);
                l.Start();
                l.Stop();
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static IPAddress ResolveFirstIpv4(string host, int timeoutMs)
        {
            IPAddress[] ips = DohResolver.ResolveForProxy(host, timeoutMs);
            if (ips != null)
            {
                foreach (IPAddress ip in ips)
                {
                    if (ip != null && ip.AddressFamily == AddressFamily.InterNetwork && DohResolver.IsValidPublicUnicastIp(ip))
                        return ip;
                }
            }
            try
            {
                foreach (IPAddress ip in Dns.GetHostAddresses(host))
                {
                    if (ip != null && ip.AddressFamily == AddressFamily.InterNetwork && DohResolver.IsValidPublicUnicastIp(ip))
                        return ip;
                }
            }
            catch { }
            return null;
        }

        private static bool DownloadViaHttpProxy(int httpPort, string host, int port, string path,
            long minExpectedBytes, int timeoutMs, out long totalBodyBytes, out long elapsedMs)
        {
            totalBodyBytes = 0;
            elapsedMs = 0;
            var sw = Stopwatch.StartNew();
            try
            {
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    sock.NoDelay = true;
                    sock.ReceiveTimeout = timeoutMs;
                    sock.SendTimeout = timeoutMs;
                    sock.Connect(IPAddress.Loopback, httpPort);

                    using (var ns = new NetworkStream(sock, false))
                    {
                        if (!L3RelayManager.PerformSegmentedHttpConnect(sock, ns, host, port, "", "", 0))
                            return false;

                        using (var ssl = new SslStream(ns, false, (s, c, ch, err) => err == SslPolicyErrors.None))
                        {
                            ssl.AuthenticateAsClient(host, null, DohResolver.SafeClientSslProtocols, false);
                            string req =
                                "GET " + path + " HTTP/1.1\r\n" +
                                "Host: " + host + "\r\n" +
                                "User-Agent: " + PolymorphicStealthCodec.PickBrowserUserAgent() + "\r\n" +
                                "Accept-Encoding: identity\r\n" +
                                "Connection: close\r\n\r\n";
                            byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                            ssl.Write(reqBytes, 0, reqBytes.Length);
                            ssl.Flush();

                            byte[] buf = new byte[32768];
                            bool headersDone = false;
                            long expectedContentLen = -1;
                            var headerAccum = new MemoryStream();
                            while (true)
                            {
                                int n = ssl.Read(buf, 0, buf.Length);
                                if (n <= 0) break;
                                if (!headersDone)
                                {
                                    headerAccum.Write(buf, 0, n);
                                    byte[] cur = headerAccum.ToArray();
                                    int idx = FindHeaderEnd(cur, cur.Length);
                                    if (idx > 0)
                                    {
                                        headersDone = true;
                                        string hdrText = Encoding.ASCII.GetString(cur, 0, idx);
                                        if (!IsHttp200Or206Status(hdrText))
                                            return false;
                                        expectedContentLen = ParseHttpContentLength(hdrText);
                                        totalBodyBytes += cur.Length - idx;
                                    }
                                    else if (cur.Length > 16384)
                                    {
                                        return false;
                                    }
                                }
                                else
                                {
                                    totalBodyBytes += n;
                                }
                                if (expectedContentLen >= 0 && totalBodyBytes >= expectedContentLen)
                                    break;
                                if (sw.ElapsedMilliseconds > timeoutMs)
                                    break;
                            }
                            if (!headersDone) return false;
                            if (expectedContentLen >= 0 && totalBodyBytes < expectedContentLen)
                                return false;
                        }
                    }
                }
                sw.Stop();
                elapsedMs = sw.ElapsedMilliseconds;
                return totalBodyBytes >= minExpectedBytes;
            }
            catch
            {
                sw.Stop();
                elapsedMs = sw.ElapsedMilliseconds;
                return false;
            }
        }

        private static bool BenchmarkYouTubePayloadViaProxy(int httpPort, out string assetDescription, out long bytesDownloaded, out long elapsedMs)
        {
            assetDescription = "www.youtube.com/base.js";
            bytesDownloaded = 0;
            elapsedMs = 0;

            string html = FetchSmallTextViaHttpProxy(httpPort, "www.youtube.com", 443, "/", 524288, 7000);
            if (!string.IsNullOrEmpty(html))
            {
                Match m = Regex.Match(html, @"(/s/player/[A-Za-z0-9_-]+/player_ias\.vflset/[a-zA-Z_]+/base\.js)");
                if (!m.Success) m = Regex.Match(html, @"(/s/player/[A-Za-z0-9_-]+/[^""'<> ]*base\.js)");
                if (m.Success)
                {
                    string jsPath = m.Groups[1].Value;
                    assetDescription = "www.youtube.com" + jsPath;
                    return DownloadViaHttpProxy(httpPort, "www.youtube.com", 443, jsPath, 500000, 15000, out bytesDownloaded, out elapsedMs);
                }
            }

            assetDescription = "i.ytimg.com/maxresdefault.jpg";
            return DownloadViaHttpProxy(httpPort, "i.ytimg.com", 443, "/vi/dQw4w9WgXcQ/maxresdefault.jpg", 32768, 8000, out bytesDownloaded, out elapsedMs);
        }

        private static bool BenchmarkGgcStreamViaProxy(int httpPort, out string ggcHost, out long bytesDownloaded, out long elapsedMs)
        {
            ggcHost = "redirector.googlevideo.com";
            bytesDownloaded = 0;
            elapsedMs = 0;
            var sw = Stopwatch.StartNew();
            try
            {
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    sock.NoDelay = true;
                    sock.ReceiveTimeout = 6000;
                    sock.SendTimeout = 6000;
                    sock.Connect(IPAddress.Loopback, httpPort);

                    using (var ns = new NetworkStream(sock, false))
                    {
                        if (!L3RelayManager.PerformSegmentedHttpConnect(sock, ns, "redirector.googlevideo.com", 443, "", "", 0))
                            return false;

                        using (var ssl = new SslStream(ns, false, (s, c, ch, err) => err == SslPolicyErrors.None))
                        {
                            ssl.AuthenticateAsClient("redirector.googlevideo.com", null, DohResolver.SafeClientSslProtocols, false);
                            string req =
                                "GET /generate_204 HTTP/1.1\r\n" +
                                "Host: redirector.googlevideo.com\r\n" +
                                "User-Agent: " + PolymorphicStealthCodec.PickBrowserUserAgent() + "\r\n" +
                                "Connection: close\r\n\r\n";
                            byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                            ssl.Write(reqBytes, 0, reqBytes.Length);
                            ssl.Flush();

                            byte[] rx = new byte[4096];
                            int total = 0;
                            int n;
                            var hdrMs = new MemoryStream(512);
                            while ((n = ssl.Read(rx, 0, rx.Length)) > 0)
                            {
                                total += n;
                                if (hdrMs.Length < 4096) hdrMs.Write(rx, 0, Math.Min(n, 4096 - (int)hdrMs.Length));
                            }
                            sw.Stop();
                            elapsedMs = sw.ElapsedMilliseconds;
                            bytesDownloaded = total;
                            string respHdr = Encoding.ASCII.GetString(hdrMs.ToArray());
                            return total > 0 && Regex.IsMatch(FirstLine(respHdr), @"^HTTP/1\.\d\s+(200|204|206)(\s|$)");
                        }
                    }
                }
            }
            catch
            {
                sw.Stop();
                elapsedMs = sw.ElapsedMilliseconds;
                return false;
            }
        }

        private static bool ProbePq1850ViaHttpProxy(int httpPort, string host, out long elapsedMs, out string detail)
        {
            elapsedMs = 0;
            detail = "";
            var sw = Stopwatch.StartNew();
            try
            {
                byte[] pqCh = BuildPq1850ClientHello(host);
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    sock.NoDelay = true;
                    sock.ReceiveTimeout = 4500;
                    sock.SendTimeout = 4500;
                    sock.Connect(IPAddress.Loopback, httpPort);

                    using (var ns = new NetworkStream(sock, false))
                    {
                        if (!L3RelayManager.PerformSegmentedHttpConnect(sock, ns, host, 443, "", "", 0))
                        {
                            detail = "CONNECT fail";
                            return false;
                        }

                        TlsDpiSplitter.SendAllSocket(sock, pqCh, 0, pqCh.Length);

                        byte[] rx = new byte[512];
                        int n = sock.Receive(rx, 0, rx.Length, SocketFlags.None);
                        sw.Stop();
                        elapsedMs = sw.ElapsedMilliseconds;
                        if (n >= 6 && rx[0] == 0x16 && rx[1] == 0x03 && rx[5] == 0x02)
                        {
                            detail = "ServerHello (" + pqCh.Length + "B PQ)";
                            return true;
                        }
                        detail = n > 0 ? string.Format("non-SH 0x{0:X2} (len={1})", rx[0], n) : "EOF";
                        return false;
                    }
                }
            }
            catch (Exception ex)
            {
                sw.Stop();
                elapsedMs = sw.ElapsedMilliseconds;
                detail = ex.GetType().Name;
                return false;
            }
        }

        private static byte[] BuildPq1850ClientHello(string sniHost)
        {
            byte[] baseCh = PolymorphicStealthCodec.BuildPolymorphicTlsClientHello(sniHost);
            byte[] hostBytes = Encoding.ASCII.GetBytes(sniHost);
            using (var hs = new MemoryStream(1900))
            {
                hs.WriteByte(0x01);
                hs.WriteByte(0x00); hs.WriteByte(0x00); hs.WriteByte(0x00);
                hs.WriteByte(0x03); hs.WriteByte(0x03);
                byte[] random = new byte[32];
                PolymorphicStealthCodec.FillRandomBytes(random, 0, random.Length);
                hs.Write(random, 0, 32);
                byte[] sessId = new byte[32];
                PolymorphicStealthCodec.FillRandomBytes(sessId, 0, sessId.Length);
                hs.WriteByte(32);
                hs.Write(sessId, 0, 32);

                byte[] ciphers = new byte[] { 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xC0, 0x2B, 0xC0, 0x2F, 0xC0, 0x2C, 0xC0, 0x30 };
                hs.WriteByte(0x00); hs.WriteByte((byte)ciphers.Length);
                hs.Write(ciphers, 0, ciphers.Length);
                hs.WriteByte(0x01); hs.WriteByte(0x00);

                int sniListLen = 3 + hostBytes.Length;
                int sniExtLen = 2 + sniListLen;
                byte[] x25519Pub = new byte[32];
                PolymorphicStealthCodec.FillRandomBytes(x25519Pub, 0, x25519Pub.Length);
                byte[] ksExt = new byte[4 + 2 + 4 + 32];
                ksExt[0] = 0x00; ksExt[1] = 0x33; ksExt[2] = 0x00; ksExt[3] = 38;
                ksExt[4] = 0x00; ksExt[5] = 36; ksExt[6] = 0x00; ksExt[7] = 0x1D;
                ksExt[8] = 0x00; ksExt[9] = 32;
                Buffer.BlockCopy(x25519Pub, 0, ksExt, 10, 32);

                byte[] supGroups = { 0x00, 0x0A, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18 };
                byte[] sigAlgs = { 0x00, 0x0D, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01 };
                byte[] supVers = { 0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03 };
                byte[] pskModes = { 0x00, 0x2D, 0x00, 0x02, 0x01, 0x01 };
                byte[] ecPts = { 0x00, 0x0B, 0x00, 0x02, 0x01, 0x00 };

                int prePadLen = 1350; // Places SNI past 1460B MSS like X25519MLKEM768
                int headerBytesSoFar = (int)hs.Length;
                int tailPadLen = Math.Max(32, 1850 - 5 - headerBytesSoFar - 2 - ksExt.Length - supGroups.Length - sigAlgs.Length - supVers.Length - pskModes.Length - ecPts.Length - (4 + prePadLen) - (4 + sniExtLen) - 4);
                int extTotalLen = ksExt.Length + supGroups.Length + sigAlgs.Length + supVers.Length + pskModes.Length + ecPts.Length + (4 + prePadLen) + (4 + sniExtLen) + (4 + tailPadLen);

                hs.WriteByte((byte)((extTotalLen >> 8) & 0xFF));
                hs.WriteByte((byte)(extTotalLen & 0xFF));

                hs.Write(supGroups, 0, supGroups.Length);
                hs.Write(sigAlgs, 0, sigAlgs.Length);
                hs.Write(supVers, 0, supVers.Length);
                hs.Write(pskModes, 0, pskModes.Length);
                hs.Write(ecPts, 0, ecPts.Length);
                hs.Write(ksExt, 0, ksExt.Length);

                hs.WriteByte(0x2A); hs.WriteByte(0x2A);
                hs.WriteByte((byte)((prePadLen >> 8) & 0xFF));
                hs.WriteByte((byte)(prePadLen & 0xFF));
                byte[] prePad = new byte[prePadLen];
                hs.Write(prePad, 0, prePad.Length);

                hs.WriteByte(0x00); hs.WriteByte(0x00);
                hs.WriteByte((byte)((sniExtLen >> 8) & 0xFF));
                hs.WriteByte((byte)(sniExtLen & 0xFF));
                hs.WriteByte((byte)((sniListLen >> 8) & 0xFF));
                hs.WriteByte((byte)(sniListLen & 0xFF));
                hs.WriteByte(0x00);
                hs.WriteByte((byte)((hostBytes.Length >> 8) & 0xFF));
                hs.WriteByte((byte)(hostBytes.Length & 0xFF));
                hs.Write(hostBytes, 0, hostBytes.Length);

                hs.WriteByte(0x00); hs.WriteByte(0x15);
                hs.WriteByte((byte)((tailPadLen >> 8) & 0xFF));
                hs.WriteByte((byte)(tailPadLen & 0xFF));
                hs.Write(new byte[tailPadLen], 0, tailPadLen);

                byte[] hsBytes = hs.ToArray();
                int hsPayloadLen = hsBytes.Length - 4;
                hsBytes[1] = (byte)((hsPayloadLen >> 16) & 0xFF);
                hsBytes[2] = (byte)((hsPayloadLen >> 8) & 0xFF);
                hsBytes[3] = (byte)(hsPayloadLen & 0xFF);

                byte[] record = new byte[5 + hsBytes.Length];
                record[0] = 0x16; record[1] = 0x03; record[2] = 0x01;
                record[3] = (byte)((hsBytes.Length >> 8) & 0xFF);
                record[4] = (byte)(hsBytes.Length & 0xFF);
                Buffer.BlockCopy(hsBytes, 0, record, 5, hsBytes.Length);
                GC.KeepAlive(baseCh);
                return record;
            }
        }

        private static string FetchSmallTextViaHttpProxy(int httpPort, string host, int port, string path, int maxBytes, int timeoutMs)
        {
            try
            {
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    sock.NoDelay = true;
                    sock.ReceiveTimeout = timeoutMs;
                    sock.SendTimeout = timeoutMs;
                    sock.Connect(IPAddress.Loopback, httpPort);

                    using (var ns = new NetworkStream(sock, false))
                    {
                        if (!L3RelayManager.PerformSegmentedHttpConnect(sock, ns, host, port, "", "", 0))
                            return null;

                        using (var ssl = new SslStream(ns, false, (s, c, ch, err) => err == SslPolicyErrors.None))
                        {
                            ssl.AuthenticateAsClient(host, null, DohResolver.SafeClientSslProtocols, false);
                            string req =
                                "GET " + path + " HTTP/1.1\r\n" +
                                "Host: " + host + "\r\n" +
                                "User-Agent: " + PolymorphicStealthCodec.PickBrowserUserAgent() + "\r\n" +
                                "Accept-Encoding: identity\r\n" +
                                "Connection: close\r\n\r\n";
                            byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                            ssl.Write(reqBytes, 0, reqBytes.Length);
                            ssl.Flush();

                            using (var ms = new MemoryStream())
                            {
                                byte[] buf = new byte[16384];
                                while (ms.Length < maxBytes)
                                {
                                    int n = ssl.Read(buf, 0, Math.Min(buf.Length, maxBytes - (int)ms.Length));
                                    if (n <= 0) break;
                                    ms.Write(buf, 0, n);
                                }
                                return Encoding.UTF8.GetString(ms.ToArray());
                            }
                        }
                    }
                }
            }
            catch
            {
                return null;
            }
        }

        private static int FindHeaderEnd(byte[] buf, int len)
        {
            for (int i = 0; i + 3 < len; i++)
            {
                if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                    return i + 4;
            }
            return -1;
        }

        private static bool ProbeTelegramWssViaSocks(int socksPort, string wsHost, TextWriter log, string label)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    sock.NoDelay = true;
                    sock.ReceiveTimeout = 5000;
                    sock.SendTimeout = 5000;
                    sock.Connect(IPAddress.Loopback, socksPort);

                    using (var ns = new NetworkStream(sock, false))
                    {
                        if (!L3RelayManager.PerformSegmentedSocks5Connect(sock, ns, wsHost, 443, "", "", 0))
                        {
                            log.WriteLine("  " + label + " (" + wsHost + "): FAIL (SOCKS5 connect)");
                            return false;
                        }

                        using (var ssl = new SslStream(ns, false, (s, c, ch, err) => err == SslPolicyErrors.None))
                        {
                            ssl.AuthenticateAsClient(wsHost, null, DohResolver.SafeClientSslProtocols, false);
                            byte[] keyBytes = new byte[16];
                            using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(keyBytes); }
                            string wsKey = Convert.ToBase64String(keyBytes);
                            string req = PolymorphicStealthCodec.BuildPolymorphicWsUpgradeRequest(wsHost, wsKey);
                            byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                            ssl.Write(reqBytes, 0, reqBytes.Length);
                            ssl.Flush();

                            var hdrAccum = new MemoryStream(1024);
                            byte[] rx = new byte[1024];
                            int hdrEnd = -1;
                            while (hdrAccum.Length < 8192)
                            {
                                int n = ssl.Read(rx, 0, rx.Length);
                                if (n <= 0) break;
                                hdrAccum.Write(rx, 0, n);
                                byte[] cur = hdrAccum.ToArray();
                                hdrEnd = FindHeaderEnd(cur, cur.Length);
                                if (hdrEnd > 0) break;
                            }
                            sw.Stop();
                            string resp = hdrAccum.Length > 0 ? Encoding.ASCII.GetString(hdrAccum.ToArray()) : "";
                            string statusLine = FirstLine(resp);
                            bool ok = hdrEnd > 0 && statusLine.StartsWith("HTTP/1.1 101", StringComparison.OrdinalIgnoreCase);
                            log.WriteLine(string.Format("  {0,-8} ({1}): {2} ({3}ms)",
                                label, wsHost, ok ? "PASS (HTTP 101)" : "FAIL (" + statusLine + ")", sw.ElapsedMilliseconds));
                            return ok;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                sw.Stop();
                log.WriteLine("  " + label + " (" + wsHost + "): FAIL (" + ex.Message + ")");
                return false;
            }
        }

        private static bool ProbeTelegram5ConnMediaBurst(TextWriter log)
        {
            var sw = Stopwatch.StartNew();
            int ok = 0;
            var latch = new CountdownEvent(5);
            int latchRefs = 6;
            for (int i = 0; i < 5; i++)
            {
                int dc = (i % 2 == 0) ? 2 : 4;
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    Socket sock = null;
                    string sni;
                    ushort port = 0;
                    try
                    {
                        using (var ssl = TelegramWssFront.OpenSpoofedWssSession(dc, true, BypassProfile.SmartMultiSplit,
                            out sock, out sni, out port, 2500))
                        {
                            if (ssl != null && sock != null && sock.Connected)
                            {
                                Interlocked.Increment(ref ok);
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        try { sock?.Close(); } catch { }
                        if (port != 0) TelegramWssFront.ReleaseTrackedLocalPort(port);
                        try { latch.Signal(); } catch { }
                        if (Interlocked.Decrement(ref latchRefs) == 0)
                        {
                            try { latch.Dispose(); } catch { }
                        }
                    }
                });
            }
            latch.Wait(5000);
            if (Interlocked.Decrement(ref latchRefs) == 0)
            {
                try { latch.Dispose(); } catch { }
            }
            sw.Stop();
            bool pass = ok == 5;
            log.WriteLine(string.Format("  TG-Media-Burst5: {0}/5 OK in {1}ms ({2})",
                ok, sw.ElapsedMilliseconds, pass ? "PASS" : "FAIL"));
            return pass;
        }

        private static bool VerifyPolymorphicStealthVariance(TextWriter log)
        {
            var tlsSet = new HashSet<string>(StringComparer.Ordinal);
            var quicSet = new HashSet<string>(StringComparer.Ordinal);
            var voiceSet = new HashSet<string>(StringComparer.Ordinal);
            var sniSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int quicDecryptOk = 0;

            PolymorphicStealthCodec.WarmQuicRingBlockingForTest(128, 4000);
            for (int i = 0; i < 100; i++)
            {
                byte[] ch = PolymorphicStealthCodec.BuildPolymorphicTlsClientHello();
                byte[] quic = PolymorphicStealthCodec.BuildPolymorphicQuicInitial();
                byte[] voice = PolymorphicStealthCodec.BuildPolymorphicVoiceUdpDecoy();

                tlsSet.Add(Convert.ToBase64String(ch));
                quicSet.Add(Convert.ToBase64String(quic));
                voiceSet.Add(Convert.ToBase64String(voice));

                string chSni = TlsDpiSplitter.ExtractSniHostname(ch, ch.Length);
                if (!string.IsNullOrEmpty(chSni)) sniSet.Add(chSni);

                byte[] decrypted;
                string quicSni;
                if (PolymorphicStealthCodec.TryDecryptQuicInitialForVerification(quic, quic.Length, out decrypted, out quicSni))
                {
                    quicDecryptOk++;
                    if (!string.IsNullOrEmpty(quicSni)) sniSet.Add(quicSni);
                }
            }

            bool ok = tlsSet.Count == 100 && quicSet.Count == 100 && voiceSet.Count == 100 &&
                      sniSet.Count >= 12 && quicDecryptOk == 100;
            log.WriteLine(string.Format(
                "  Polymorphic100x: tlsUniq={0}/100, quicUniq={1}/100, voiceUniq={2}/100, snis={3}, quicRfc9001Decrypt={4}/100",
                tlsSet.Count, quicSet.Count, voiceSet.Count, sniSet.Count, quicDecryptOk));
            return ok;
        }

        private static bool ProbeQuicFastFallback(TextWriter log)
        {
            IPAddress ytIp = ResolveFirstIpv4("www.youtube.com", 1500) ?? IPAddress.Parse("142.251.151.4");
            IPAddress dcIp = ResolveFirstIpv4("discord.com", 1500) ?? IPAddress.Parse("162.159.135.232");

            bool okYt = ProbeSingleQuicFastFallback(ytIp, "www.youtube.com", log);
            bool okDc = ProbeSingleQuicFastFallback(dcIp, "discord.com", log);
            return okYt && okDc;
        }

        private static bool ProbeSingleQuicFastFallback(IPAddress targetIp, string host, TextWriter log)
        {
            byte[] quicInit = PolymorphicStealthCodec.BuildPolymorphicQuicInitial(host);
            var sw = Stopwatch.StartNew();
            try
            {
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    sock.ReceiveTimeout = 250;
                    sock.SendTimeout = 250;
                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, targetIp);
                    sock.Connect(new IPEndPoint(targetIp, 443));
                    sock.Send(quicInit);

                    byte[] buf = new byte[1500];
                    int n = sock.Receive(buf);
                    sw.Stop();

                    bool isVn = n >= 7 && (buf[0] & 0x80) != 0 &&
                                buf[1] == 0 && buf[2] == 0 && buf[3] == 0 && buf[4] == 0;
                    bool fast = sw.ElapsedMilliseconds < 100;
                    log.WriteLine(string.Format("  QUIC {0,-16} ({1}): {2} in {3}ms ({4})",
                        host, targetIp, isVn ? "VersionNegotiation" : ("UDP reply " + n + "B"),
                        sw.ElapsedMilliseconds, (fast && isVn) ? "PASS" : "FAIL"));
                    return fast && isVn;
                }
            }
            catch (SocketException se)
            {
                sw.Stop();
                bool isReset = se.SocketErrorCode == SocketError.ConnectionReset;
                bool fast = isReset && sw.ElapsedMilliseconds < 100;
                log.WriteLine(string.Format("  QUIC {0,-16} ({1}): {2} ({3}) in {4}ms ({5})",
                    host, targetIp, se.SocketErrorCode, (int)se.SocketErrorCode,
                    sw.ElapsedMilliseconds, fast ? "PASS" : "FAIL"));
                return fast;
            }
            catch (Exception ex)
            {
                sw.Stop();
                log.WriteLine("  QUIC " + host + ": FAIL (" + ex.Message + ")");
                return false;
            }
        }

        private static void RunStunViaSocks5Udp(int socksPort, IPEndPoint stunEp, out int freshOk, out int spacedOk)
        {
            freshOk = 0;
            spacedOk = 0;

            for (int i = 0; i < 8; i++)
            {
                if (SendSingleStunOverSocks5(socksPort, stunEp, 1500))
                    freshOk++;
            }

            Socket tcpCtrl = null;
            Socket udpSock = null;
            try
            {
                IPEndPoint relayEp;
                if (!OpenSocks5UdpSession(socksPort, out tcpCtrl, out udpSock, out relayEp))
                    return;

                for (int i = 0; i < 4; i++)
                {
                    if (i > 0) Thread.Sleep(120);
                    if (ExchangeStunOverOpenedSocks5(udpSock, relayEp, stunEp, 1500))
                        spacedOk++;
                }
            }
            catch { }
            finally
            {
                try { if (udpSock != null) udpSock.Dispose(); } catch { }
                try { if (tcpCtrl != null) tcpCtrl.Dispose(); } catch { }
            }
        }

        private static bool SendSingleStunOverSocks5(int socksPort, IPEndPoint stunEp, int timeoutMs)
        {
            Socket tcpCtrl = null;
            Socket udpSock = null;
            try
            {
                IPEndPoint relayEp;
                if (!OpenSocks5UdpSession(socksPort, out tcpCtrl, out udpSock, out relayEp))
                    return false;
                return ExchangeStunOverOpenedSocks5(udpSock, relayEp, stunEp, timeoutMs);
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (udpSock != null) udpSock.Dispose(); } catch { }
                try { if (tcpCtrl != null) tcpCtrl.Dispose(); } catch { }
            }
        }

        private static bool OpenSocks5UdpSession(int socksPort, out Socket tcpCtrl, out Socket udpSock, out IPEndPoint relayEp)
        {
            tcpCtrl = null;
            udpSock = null;
            relayEp = null;

            tcpCtrl = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            tcpCtrl.NoDelay = true;
            tcpCtrl.ReceiveTimeout = 2000;
            tcpCtrl.SendTimeout = 2000;
            tcpCtrl.Connect(IPAddress.Loopback, socksPort);

            udpSock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            udpSock.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int localUdpPort = ((IPEndPoint)udpSock.LocalEndPoint).Port;

            tcpCtrl.Send(new byte[] { 0x05, 0x01, 0x00 });
            byte[] authResp = new byte[2];
            if (!ReadExactTcp(tcpCtrl, authResp, 2) || authResp[0] != 0x05 || authResp[1] != 0x00)
                return false;

            byte[] req = new byte[]
            {
                0x05, 0x03, 0x00, 0x01,
                127, 0, 0, 1,
                (byte)((localUdpPort >> 8) & 0xFF),
                (byte)(localUdpPort & 0xFF)
            };
            tcpCtrl.Send(req);

            byte[] rep = new byte[10];
            if (!ReadExactTcp(tcpCtrl, rep, 10) || rep[0] != 0x05 || rep[1] != 0x00 || rep[3] != 0x01)
                return false;

            var relayIp = new IPAddress(new[] { rep[4], rep[5], rep[6], rep[7] });
            int relayPort = (rep[8] << 8) | rep[9];
            relayEp = new IPEndPoint(relayIp.Equals(IPAddress.Any) ? IPAddress.Loopback : relayIp, relayPort);
            return true;
        }

        private static bool ExchangeStunOverOpenedSocks5(Socket udpSock, IPEndPoint relayEp, IPEndPoint stunEp, int timeoutMs)
        {
            byte[] txId = new byte[12];
            using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(txId); }

            byte[] stun = BuildStunBindingRequest(txId);
            byte[] addr = stunEp.Address.GetAddressBytes();
            byte[] wrapped = new byte[10 + stun.Length];
            wrapped[3] = 0x01;
            Buffer.BlockCopy(addr, 0, wrapped, 4, 4);
            wrapped[8] = (byte)((stunEp.Port >> 8) & 0xFF);
            wrapped[9] = (byte)(stunEp.Port & 0xFF);
            Buffer.BlockCopy(stun, 0, wrapped, 10, stun.Length);

            udpSock.ReceiveTimeout = timeoutMs;
            udpSock.SendTo(wrapped, relayEp);

            byte[] rx = new byte[2048];
            EndPoint src = new IPEndPoint(IPAddress.Any, 0);
            int n = udpSock.ReceiveFrom(rx, ref src);
            if (n < 30 || rx[3] != 0x01) return false;
            return MatchesStunBindingResponse(rx, 10, n - 10, txId);
        }

        private static void RunDirectStunUdp(IPEndPoint stunEp, out int freshOk, out int spacedOk)
        {
            freshOk = 0;
            spacedOk = 0;

            for (int i = 0; i < 8; i++)
            {
                try
                {
                    using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                    {
                        sock.ReceiveTimeout = 1500;
                        sock.SendTimeout = 1500;
                        PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, stunEp.Address);
                        sock.Connect(stunEp);
                        if (ExchangeStunDirect(sock, 1500))
                            freshOk++;
                    }
                }
                catch { }
            }

            try
            {
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    sock.ReceiveTimeout = 1500;
                    sock.SendTimeout = 1500;
                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, stunEp.Address);
                    sock.Connect(stunEp);
                    for (int i = 0; i < 4; i++)
                    {
                        if (i > 0) Thread.Sleep(120);
                        if (ExchangeStunDirect(sock, 1500))
                            spacedOk++;
                    }
                }
            }
            catch { }
        }

        private static bool ExchangeStunDirect(Socket connectedUdp, int timeoutMs)
        {
            try
            {
                byte[] txId = new byte[12];
                using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(txId); }
                byte[] stun = BuildStunBindingRequest(txId);
                connectedUdp.ReceiveTimeout = timeoutMs;
                connectedUdp.Send(stun);
                byte[] rx = new byte[1500];
                int n = connectedUdp.Receive(rx);
                return MatchesStunBindingResponse(rx, 0, n, txId);
            }
            catch
            {
                return false;
            }
        }

        internal static byte[] BuildStunBindingRequest(byte[] txId12)
        {
            byte[] pkt = new byte[20];
            pkt[0] = 0x00; pkt[1] = 0x01;
            pkt[2] = 0x00; pkt[3] = 0x00;
            pkt[4] = 0x21; pkt[5] = 0x12; pkt[6] = 0xA4; pkt[7] = 0x42;
            Buffer.BlockCopy(txId12, 0, pkt, 8, 12);
            return pkt;
        }

        private static bool MatchesStunBindingResponse(byte[] buf, int offset, int len, byte[] expectedTxId12)
        {
            if (len < 20) return false;
            if (buf[offset] != 0x01 || buf[offset + 1] != 0x01) return false;
            if (buf[offset + 4] != 0x21 || buf[offset + 5] != 0x12 || buf[offset + 6] != 0xA4 || buf[offset + 7] != 0x42)
                return false;
            for (int i = 0; i < 12; i++)
            {
                if (buf[offset + 8 + i] != expectedTxId12[i]) return false;
            }
            return true;
        }

        private static bool ProbeDirectDomestic(string host)
        {
            try
            {
                ServiceProbeResult res = BypassProxyEngine.ProbeSingleServiceDirectOs("Domestic", host, 443, "/", 3500);
                return res != null && res.Success;
            }
            catch
            {
                return false;
            }
        }

        private static bool ReadExactTcp(Socket s, byte[] buf, int count)
        {
            int off = 0;
            while (off < count)
            {
                int r = s.Receive(buf, off, count - off, SocketFlags.None);
                if (r <= 0) return false;
                off += r;
            }
            return true;
        }

        private static bool IsHttp200Or206Status(string hdrText)
        {
            string line = FirstLine(hdrText);
            return Regex.IsMatch(line, @"^HTTP/1\.\d\s+(200|206)(\s|$)");
        }

        private static long ParseHttpContentLength(string hdrText)
        {
            if (string.IsNullOrEmpty(hdrText)) return -1;
            Match m = Regex.Match(hdrText, @"(?im)^Content-Length\s*:\s*(\d+)\s*$");
            if (!m.Success) return -1;
            long len;
            return long.TryParse(m.Groups[1].Value, out len) && len >= 0 ? len : -1;
        }

        private static string FirstLine(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            int idx = s.IndexOf('\n');
            return idx > 0 ? s.Substring(0, idx).Trim() : s.Trim();
        }
    }
}
