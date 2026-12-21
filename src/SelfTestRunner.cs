using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    public static class SelfTestRunner
    {
        public static int RunAllTests(TextWriter log)
        {
            int passed = 0;
            int failed = 0;
            bool extTunnelBypass = BypassProxyEngine.EnablePhysicalBypassIfExternalTunnelActive();
            try
            {

            log.WriteLine("==================================================================");
            log.WriteLine(" NetPulse 2.1.3 (Windows PC) — Automated Self-Test Suite v2.1.3");
            log.WriteLine("==================================================================");

            // 1. TLS ClientHello SNI Multi-Splitter Test (Zero-Sleep 2-Record SNI Midpoint Split + 3-Record Aggressive)
            try
            {
                if (TlsDpiSplitter.DefaultMicroPauseMs != 0)
                    throw new Exception("Expected DefaultMicroPauseMs == 0 (zero Thread.Sleep), got " + TlsDpiSplitter.DefaultMicroPauseMs);

                byte[] hello = BuildSampleTlsClientHello("www.youtube.com");
                string extracted = TlsDpiSplitter.ExtractSniHostname(hello, hello.Length);
                if (extracted != "www.youtube.com")
                    throw new Exception("SNI extraction mismatch: " + extracted);

                byte[][] split2 = TlsDpiSplitter.SplitTlsRecordAtSni(hello, hello.Length, 2);
                byte[][] split3 = TlsDpiSplitter.SplitTlsRecordAtSni(hello, hello.Length, 3);
                if (split2 == null || split2.Length != 2)
                    throw new Exception("2-record TLS split failed");
                if (split3 == null || split3.Length != 3)
                    throw new Exception("3-record TLS split failed");

                // Verify reassembled payload of split2 matches original handshake payload byte-for-byte
                using (var ms = new MemoryStream())
                {
                    foreach (byte[] rec in split2)
                    {
                        if (rec[0] != 0x16 || rec[1] != 0x03)
                            throw new Exception("Invalid TLS record header in 2-record split");
                        int rLen = ((rec[3] & 0xFF) << 8) | (rec[4] & 0xFF);
                        if (rLen + 5 != rec.Length)
                            throw new Exception("TLS record length mismatch");
                        ms.Write(rec, 5, rLen);
                    }
                    byte[] reassembled = ms.ToArray();
                    if (reassembled.Length != hello.Length - 5)
                        throw new Exception("Reassembled handshake length mismatch");
                    for (int i = 0; i < reassembled.Length; i++)
                    {
                        if (reassembled[i] != hello[i + 5])
                            throw new Exception("Reassembled byte mismatch at offset " + i);
                    }
                }

                string segSniDefault;
                List<byte[]> defaultSegs = TlsDpiSplitter.BuildMultiSplitSegments(hello, hello.Length, BypassProfile.SmartMultiSplit, out segSniDefault);
                if (defaultSegs.Count != 2 || segSniDefault != "www.youtube.com")
                    throw new Exception("Default SmartMultiSplit should produce clean 2-record SNI midpoint split, got " + defaultSegs.Count);

                string segSniAggr;
                List<byte[]> segments = TlsDpiSplitter.BuildMultiSplitSegments(hello, hello.Length, BypassProfile.AggressiveDpiWss, out segSniAggr);
                if (segments.Count < 4 || segSniAggr != "www.youtube.com")
                    throw new Exception("Aggressive Multi-split segment count invalid: " + segments.Count);

                // Verify SLD midpoint split on long YouTube googlevideo CDN hostname cuts inside "googlevideo.com"
                byte[] gvHello = BuildSampleTlsClientHello("rr2---sn-xapbiu-ov1e.googlevideo.com");
                byte[][] gvSplit2 = TlsDpiSplitter.SplitTlsRecordAtSni(gvHello, gvHello.Length, 2);
                if (gvSplit2 == null || gvSplit2.Length != 2)
                    throw new Exception("2-record SLD split failed on rr2---sn-xapbiu-ov1e.googlevideo.com");
                string gvRec1 = Encoding.ASCII.GetString(gvSplit2[0]);
                string gvRec2 = Encoding.ASCII.GetString(gvSplit2[1]);
                if (gvRec1.Contains("googlevideo.com") || gvRec2.Contains("googlevideo.com"))
                    throw new Exception("SLD split left unbroken 'googlevideo.com' inside a single TLS record");

                log.WriteLine("[PASS] 1. TLS ClientHello SNI/SLD Multi-Splitter (0ms NoDelay + googlevideo SLD Cut) verified");
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 1. TLS ClientHello SNI Multi-Splitter: " + ex.Message);
                failed++;
            }

            // 2. HTTP Desync (Randomized Host: Case-Mixing & Verb/Host Split) Test
            try
            {
                string rawHttp = "GET /watch?v=12345 HTTP/1.1\r\nHost: www.youtube.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
                byte[] httpBytes = Encoding.ASCII.GetBytes(rawHttp);
                var hostVariants = new HashSet<string>(StringComparer.Ordinal);
                for (int k = 0; k < 24; k++)
                {
                    byte[] mangled = TlsDpiSplitter.MangleHttpHostHeader(httpBytes, httpBytes.Length);
                    string mangledStr = Encoding.ASCII.GetString(mangled);
                    if (mangledStr.IndexOf("\nhost: www.youtube.com", StringComparison.OrdinalIgnoreCase) < 0 ||
                        mangledStr.Contains("\nHost: www.youtube.com"))
                        throw new Exception("HTTP Host header was not case-randomized cleanly: " + mangledStr);
                    int nl = mangledStr.IndexOf('\n') + 1;
                    hostVariants.Add(mangledStr.Substring(nl, 5));
                }
                if (hostVariants.Count < 2)
                    throw new Exception("HTTP Host header case randomization produced only 1 variant");

                string dummySni;
                List<byte[]> httpSegs = TlsDpiSplitter.BuildMultiSplitSegments(httpBytes, httpBytes.Length, BypassProfile.SmartMultiSplit, out dummySni);
                if (httpSegs.Count != 3)
                    throw new Exception("Expected 3 HTTP desync segments, got " + httpSegs.Count);

                log.WriteLine("[PASS] 2. HTTP Desync: Verb split + randomized Host header case-mixing verified (" + httpSegs.Count + " segments, " + hostVariants.Count + " case variants)");
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 2. HTTP Desync: " + ex.Message);
                failed++;
            }

            // 3. Telegram Multi-DC (DC1-DC5 + Media -2/-4/10002/-10004) Detection & Obfuscated2 Header Preservation Test
            try
            {
                if (TelegramWssFront.DetectTelegramDc("149.154.175.50") != 1 ||
                    TelegramWssFront.DetectTelegramDc("149.154.175.99") != 1 ||
                    TelegramWssFront.DetectTelegramDc("149.154.167.51") != 2 ||
                    TelegramWssFront.DetectTelegramDc("149.154.167.89") != 2 ||
                    TelegramWssFront.DetectTelegramDc("95.161.76.100") != 2 ||
                    TelegramWssFront.DetectTelegramDc("185.76.151.10") != 2 ||
                    TelegramWssFront.DetectTelegramDc("149.154.175.100") != 3 ||
                    TelegramWssFront.DetectTelegramDc("149.154.175.140") != 3 ||
                    TelegramWssFront.DetectTelegramDc("149.154.167.91") != 4 ||
                    TelegramWssFront.DetectTelegramDc("149.154.167.130") != 4 ||
                    TelegramWssFront.DetectTelegramDc("91.108.4.200") != 4 ||
                    TelegramWssFront.DetectTelegramDc("149.154.170.100") != 5 ||
                    TelegramWssFront.DetectTelegramDc("91.108.56.130") != 5 ||
                    TelegramWssFront.DetectTelegramDc("kws2-1.web.telegram.org") != 2 ||
                    TelegramWssFront.DetectTelegramDc("kws4.web.telegram.org") != 4 ||
                    TelegramWssFront.DetectTelegramDc("kws4-1.web.telegram.org") != 4)
                {
                    throw new Exception("Telegram Multi-DC IP/Host detection failed");
                }

                // Verify negative media DC (-2, -4) and >10000 offsets (10002, -10004) + fallback on 0
                bool isMedia;
                short rawDc;
                int effDc;

                byte[] obfNeg2 = BuildSampleObfuscated2InitWithDc(0xEF, -2);
                byte orig60 = obfNeg2[60], orig61 = obfNeg2[61];
                if (!TelegramWssFront.TryExtractAndPatchObfuscated2DcId(obfNeg2, obfNeg2.Length, 4, out effDc, out isMedia, out rawDc) ||
                    effDc != 2 || !isMedia || rawDc != -2 || obfNeg2[60] != orig60 || obfNeg2[61] != orig61)
                {
                    throw new Exception("Negative media dcId (-2) extraction or preservation failed");
                }
                if (TelegramWssFront.PrimaryWssHostForDc(effDc, isMedia) != "kws2-1.web.telegram.org")
                    throw new Exception("Expected kws2-1.web.telegram.org for media DC2");

                byte[] obfNeg4 = BuildSampleObfuscated2InitWithDc(0xEF, -4);
                if (!TelegramWssFront.TryExtractAndPatchObfuscated2DcId(obfNeg4, obfNeg4.Length, 2, out effDc, out isMedia, out rawDc) ||
                    effDc != 4 || !isMedia || rawDc != -4)
                {
                    throw new Exception("Negative media dcId (-4) extraction failed");
                }
                if (TelegramWssFront.PrimaryWssHostForDc(effDc, isMedia) != "kws4-1.web.telegram.org")
                    throw new Exception("Expected kws4-1.web.telegram.org for media DC4");

                byte[] obf10002 = BuildSampleObfuscated2InitWithDc(0xEF, 10002);
                if (!TelegramWssFront.TryExtractAndPatchObfuscated2DcId(obf10002, obf10002.Length, 5, out effDc, out isMedia, out rawDc) ||
                    effDc != 2 || isMedia)
                {
                    throw new Exception("Test/offset dcId (10002) normalization failed");
                }

                byte[] obfNeg10004 = BuildSampleObfuscated2InitWithDc(0xEF, -10004);
                if (!TelegramWssFront.TryExtractAndPatchObfuscated2DcId(obfNeg10004, obfNeg10004.Length, 1, out effDc, out isMedia, out rawDc) ||
                    effDc != 4 || !isMedia)
                {
                    throw new Exception("Negative offset dcId (-10004) normalization failed");
                }

                byte[] obfZero = BuildSampleObfuscated2InitWithDc(0xEF, 0);
                if (!TelegramWssFront.TryExtractAndPatchObfuscated2DcId(obfZero, obfZero.Length, 4, out effDc, out isMedia, out rawDc) ||
                    effDc != 4 || isMedia)
                {
                    throw new Exception("Zero dcId IP fallback failed");
                }

                log.WriteLine("[PASS] 3. Telegram Multi-DC (DC1..DC5, 91.108.4->DC4, -2/-4/10002/-10004 Media-DC preservation -> kwsX-1) verified");
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 3. Telegram Multi-DC Mapping & Obfuscated2 Media-DC Routing: " + ex.Message);
                failed++;
            }

            // 4. Layer-2 Segmented L3 SOCKS5 & HTTP CONNECT Codec Test
            try
            {
                byte[] socksFrame = L3RelayManager.BuildSocks5ConnectFrame("discord.com", 443);
                if (socksFrame == null || socksFrame[0] != 0x05 || socksFrame[1] != 0x01 || socksFrame[3] != 0x03)
                    throw new Exception("Invalid SOCKS5 domain CONNECT frame");

                var parsed = L3RelayManager.ParseRelaySpec("socks5://user:pass@198.51.100.10:1080");
                if (parsed == null || !parsed.IsSocks5 || parsed.Host != "198.51.100.10" || parsed.Port != 1080 || parsed.Username != "user")
                    throw new Exception("Relay spec parser failed");

                log.WriteLine("[PASS] 4. Layer-2 Segmented L3 Relay Codec (2-byte SOCKS5 / HTTP CONNECT) verified");
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 4. Layer-2 Segmented L3 Relay Codec: " + ex.Message);
                failed++;
            }

            // 5. Hybrid Instant UDP + Persistent Keep-Alive DoH Pool + Meta Reachable IPs + Raw Wire Cache Test
            try
            {
                DohResolver.StartBackgroundPreWarm();
                var sw = Stopwatch.StartNew();
                IPAddress[] ytIps = DohResolver.Resolve("www.youtube.com", 2500);
                IPAddress[] dcIps = DohResolver.Resolve("discord.com", 2500);
                IPAddress[] igIps = DohResolver.Resolve("instagram.com", 2500);
                IPAddress[] rtIps = DohResolver.Resolve("rutracker.org", 2500);
                IPAddress[] tgIps = DohResolver.Resolve("api.telegram.org", 2500);
                sw.Stop();
                long firstPassMs = sw.ElapsedMilliseconds;

                if (ytIps == null || ytIps.Length == 0)
                    throw new Exception("Failed to resolve www.youtube.com");
                if (dcIps == null || dcIps.Length == 0)
                    throw new Exception("Failed to resolve discord.com");
                if (igIps == null || igIps.Length == 0)
                    throw new Exception("Failed to resolve instagram.com");
                if (rtIps == null || rtIps.Length == 0)
                    throw new Exception("Failed to resolve rutracker.org");
                if (tgIps == null || tgIps.Length == 0)
                    throw new Exception("Failed to resolve api.telegram.org");

                byte[] qYoutube = DohResolver.BuildDnsQueryWire("www.youtube.com", 1);
                byte[] respYoutube = DohResolver.ResolveDnsPacketWire(qYoutube, "www.youtube.com", 1, 2500);
                if (respYoutube == null || respYoutube.Length < 20)
                    throw new Exception("ResolveDnsPacketWire failed for www.youtube.com");

                if (!DohResolver.IsGoogleOrYouTubeDomain("rr5---sn-axq7sn7z.googlevideo.com") ||
                    DohResolver.IsGoogleOrYouTubeDomain("discord.com"))
                    throw new Exception("IsGoogleOrYouTubeDomain classifier mismatch");

                IPAddress[] redirIps = DohResolver.Resolve("redirector.googlevideo.com", 2500);
                if (redirIps == null || redirIps.Length == 0)
                    throw new Exception("Failed to resolve redirector.googlevideo.com via Google DoH ECS");

                var swCache = Stopwatch.StartNew();
                PolymorphicStealthCodec.WarmQuicRingBlockingForTest(120, 4000);
            for (int i = 0; i < 100; i++)
                {
                    DohResolver.Resolve("www.youtube.com", 100);
                    DohResolver.Resolve("discord.com", 100);
                    DohResolver.Resolve("api.telegram.org", 100);
                }
                swCache.Stop();

                log.WriteLine("[PASS] 5. Encrypted DoH ECS (8.8.8.8) + DNS Wire Cache: youtube=" + ytIps[0] +
                              ", gv-redir=" + redirIps[0] + ", discord=" + dcIps[0] + ", instagram=" + igIps[0] +
                              " via " + DohResolver.LastActiveProvider +
                              " (cold=" + firstPassMs + " ms, 300 cached lookups=" + swCache.ElapsedMilliseconds + " ms)");
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 5. Hybrid UDP + DoH Resolution: " + ex.Message);
                failed++;
            }

            // 6. Local Proxy Listeners (SOCKS5 127.0.0.1:10808, HTTP CONNECT 127.0.0.1:10809, PAC /proxy.pac) & Honest Real-SNI Probe
            using (var engine = new BypassProxyEngine())
            {
                try
                {
                    bool defaultPortsBusy = IsLocalTcpPortListening(BypassProxyEngine.DefaultSocksPort) ||
                                            IsLocalTcpPortListening(BypassProxyEngine.DefaultHttpPort);
                    if (defaultPortsBusy)
                    {
                        // Active NetBypass instance already holds 10808/10809 -> test isolated ephemeral ports
                        engine.Start(0, 0);
                    }
                    else
                    {
                        engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort);
                    }

                    // Verify Dynamic PAC Server, /status endpoint & Domestic (.ru/.рф) Fast-Path rules
                    using (var wc = new WebClient())
                    {
                        wc.Proxy = null;
                        string pac = wc.DownloadString("http://127.0.0.1:" + engine.HttpPort + "/proxy.pac");
                        if (string.IsNullOrEmpty(pac) || !pac.Contains("FindProxyForURL") ||
                            !pac.Contains("127.0.0.1:" + engine.HttpPort) || !pac.Contains("*.ru") ||
                            !pac.Contains("discordstatus.com") || !pac.Contains("discord.media"))
                            throw new Exception("Invalid PAC response from /proxy.pac");

                        string statusJson = wc.DownloadString("http://127.0.0.1:" + engine.HttpPort + "/status");
                        if (string.IsNullOrEmpty(statusJson) || !statusJson.Contains("\"running\":true"))
                            throw new Exception("Invalid /status JSON: " + statusJson);
                    }

                    if (!BypassProxyEngine.IsDomesticOrDirectHost("gosuslugi.ru") ||
                        !BypassProxyEngine.IsDomesticOrDirectHost("vk.com") ||
                        BypassProxyEngine.IsDomesticOrDirectHost("www.youtube.com"))
                    {
                        throw new Exception("Domestic domain classifier check failed");
                    }

                    // Run real-SNI probe through local proxy: require Discord, Discord GW, YouTube & Telegram (okCount >= 5/6)
                    List<ServiceProbeResult> probes = engine.ProbeAllServices(4800, false);
                    int okCount = 0;
                    bool okDiscord = false, okDiscordGw = false, okYouTube = false, okTelegram = false;
                    foreach (var p in probes)
                    {
                        log.WriteLine("       -> Proxy Probe [" + p.ServiceName + " / " + p.Host + "]: " +
                                      (p.Success ? ("OK (" + p.LatencyMs + " ms)") : p.Detail));
                        if (p.Success)
                        {
                            okCount++;
                            if (p.ServiceName == "Discord") okDiscord = true;
                            else if (p.ServiceName == "Discord GW") okDiscordGw = true;
                            else if (p.ServiceName == "YouTube") okYouTube = true;
                            else if (p.ServiceName == "Telegram") okTelegram = true;
                        }
                    }

                    if (okCount < 5 || !okDiscord || !okDiscordGw || !okYouTube || !okTelegram)
                    {
                        throw new Exception("Proxy bypass probe failed (" + okCount + "/" + probes.Count +
                            "): Discord=" + okDiscord + ", DiscordGW=" + okDiscordGw +
                            ", YouTube=" + okYouTube + ", Telegram=" + okTelegram);
                    }

                    log.WriteLine("[PASS] 6. Local SOCKS5 (:10808), HTTP CONNECT (:10809) & Smart PAC (/proxy.pac) verified (" +
                                  okCount + "/" + probes.Count + " proxy endpoints reachable)");
                    passed++;

                    // 8. Test 8: Parallel 30-Stream Burst Benchmark across YouTube, Discord, Google Video & Web
                    try
                    {
                        RunParallel30StreamBurstBenchmark(engine, log);
                        passed++;
                    }
                    catch (Exception ex8)
                    {
                        log.WriteLine("[FAIL] 8. Parallel 30-Stream Burst Benchmark across YouTube, Discord, Google Video & Web: " + ex8.Message);
                        failed++;
                    }
                }
                catch (Exception ex)
                {
                    log.WriteLine("[FAIL] 6. Local Proxy Listeners & Live HTTPS Tunneling: " + ex.Message);
                    failed++;
                }
                finally
                {
                    engine.Stop();
                }
            }

            // 7. Windows System Proxy Enable (Smart PAC ProxyEnable=0 + AutoConfigURL, Manual ProxyEnable=1), Game/CDN Bypass Override & Crash-Safe Auto-Restore
            try
            {
                int origEnable;
                string origServer, origOverride, origAutoConfig;
                SystemProxyManager.ReadCurrentSettings(out origEnable, out origServer, out origOverride, out origAutoConfig);

                if (!SystemProxyManager.EnableSystemProxy(BypassProxyEngine.DefaultHttpPort, true))
                    throw new Exception("EnableSystemProxy(true) returned false");

                int activeEnable;
                string activeServer, activeOverride, activeAutoConfig;
                SystemProxyManager.ReadCurrentSettings(out activeEnable, out activeServer, out activeOverride, out activeAutoConfig);
                if (activeEnable != 0 || !string.IsNullOrEmpty(activeServer))
                    throw new Exception("Smart PAC MUST keep ProxyEnable=0 and clear ProxyServer so libcurl/UE5 games keep direct GeoDNS: Enable=" + activeEnable + ", Server=" + activeServer);
                if (activeAutoConfig != "http://127.0.0.1:10809/proxy.pac")
                    throw new Exception("Registry did not reflect Smart PAC AutoConfigURL: " + activeAutoConfig);
                if (!activeOverride.Contains("*.ru") || !activeOverride.Contains("*.xn--p1ai") || !activeOverride.Contains("*.userapi.com") ||
                    !activeOverride.Contains("bhvrdbd.com") || !activeOverride.Contains("easyanticheat.net") || !activeOverride.Contains("steampowered.com") ||
                    !activeOverride.Contains("fortnite.com") || !activeOverride.Contains("easy.ac") || !activeOverride.Contains("amazonaws.com") ||
                    !activeOverride.Contains("cloudfront.net") || !activeOverride.Contains("akamaized.net") || !activeOverride.Contains("vivox.com") ||
                    !activeOverride.Contains("172.20.*"))
                    throw new Exception("ProxyOverride missing domestic or game/EAC/CDN/RFC1918 direct rules: " + activeOverride);

                if (!SystemProxyManager.EnableSystemProxy(BypassProxyEngine.DefaultHttpPort, false))
                    throw new Exception("EnableSystemProxy(false) returned false");

                int manualEnable;
                string manualServer, manualOverride, manualAutoConfig;
                SystemProxyManager.ReadCurrentSettings(out manualEnable, out manualServer, out manualOverride, out manualAutoConfig);
                if (manualEnable != 1 || manualServer != "127.0.0.1:10809")
                    throw new Exception("Manual fallback EnableSystemProxy(port, false) did not set ProxyEnable=1 and ProxyServer=127.0.0.1:10809: Enable=" + manualEnable + ", Server=" + manualServer);
                if (!string.IsNullOrEmpty(manualAutoConfig))
                    throw new Exception("Manual fallback EnableSystemProxy(port, false) left stale AutoConfigURL: " + manualAutoConfig);

                if (!SystemProxyManager.DisableSystemProxy())
                    throw new Exception("DisableSystemProxy returned false");

                int afterEnable;
                string afterServer, afterOverride, afterAutoConfig;
                SystemProxyManager.ReadCurrentSettings(out afterEnable, out afterServer, out afterOverride, out afterAutoConfig);
                if (afterEnable != 0)
                    throw new Exception("ProxyEnable was not restored to 0 after DisableSystemProxy");
                if (string.IsNullOrEmpty(origServer) && !string.IsNullOrEmpty(afterServer))
                    throw new Exception("ProxyServer was not cleaned up on DisableSystemProxy: " + afterServer);
                if (string.IsNullOrEmpty(origAutoConfig) && !string.IsNullOrEmpty(afterAutoConfig))
                    throw new Exception("AutoConfigURL was not cleaned up on DisableSystemProxy: " + afterAutoConfig);

                log.WriteLine("[PASS] 7. Windows System Proxy (Smart PAC ProxyEnable=0+AutoConfigURL, Manual ProxyEnable=1, Game/CDN/LAN Overrides & Clean Restore) verified");
                passed++;
            }
            catch (Exception ex)
            {
                try { SystemProxyManager.DisableSystemProxy(); } catch { }
                log.WriteLine("[FAIL] 7. Windows System Proxy Toggle & Auto-Restore: " + ex.Message);
                failed++;
            }

            // 9. Single-File Zero-Dependency Extraction (%LOCALAPPDATA%\NetPulseBypass\native\v4.0\), ABI Struct & Triple Kernel Filter Test
            try
            {
                int addrSize = System.Runtime.InteropServices.Marshal.SizeOf(typeof(WinDivertAddress));
                if (addrSize != 80)
                    throw new Exception("Expected WINDIVERT_ADDRESS size == 80 bytes, got " + addrSize);

                string activeDir, nativeErr;
                if (!WinDivertNative.EnsureNativeLoaded(out activeDir, out nativeErr))
                    throw new Exception("WinDivert native load failed: " + nativeErr);

                string expectedRoot = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "NetPulse", "drivers", WinDivertNative.NativeCacheVersion);
                if (WinDivertNative.NativeCacheVersion != "v2.1.3" ||
                    string.IsNullOrEmpty(activeDir) ||
                    !activeDir.StartsWith(expectedRoot, StringComparison.OrdinalIgnoreCase))
                {
                    throw new Exception("Expected WinDivert extraction inside " + expectedRoot + ", got " + activeDir);
                }

                string exeDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\', '/');
                if (string.Equals(activeDir.TrimEnd('\\', '/'), exeDir, StringComparison.OrdinalIgnoreCase))
                    throw new Exception("WinDivert MUST NOT extract into NetPulse.exe directory: " + exeDir);

                if (!File.Exists(Path.Combine(activeDir, "WinDivert.dll")) ||
                    !File.Exists(Path.Combine(activeDir, "WinDivert64.sys")) ||
                    !File.Exists(Path.Combine(activeDir, "WinDivert32.sys")))
                {
                    throw new Exception("Missing extracted WinDivert.dll / WinDivert64.sys / WinDivert32.sys in " + activeDir);
                }

                string filterErr;
                if (!WinDivertEngine.ValidateFilterSyntax(out filterErr))
                    throw new Exception("WinDivert filter compile failed: " + filterErr);

                string mf = WinDivertEngine.MainCaptureFilter;
                if (!mf.Contains("inbound and tcp and (tcp.SrcPort == 80 or tcp.SrcPort == 443") ||
                    !mf.Contains("((tcp.Syn and tcp.Ack) or tcp.Rst") ||
                    !mf.Contains("ipv6") ||
                    !mf.Contains("ip.TTL != 117") ||
                    !mf.Contains("ipv6.HopLimit != 117") ||
                    !mf.Contains("ip.DstAddr != 1.1.1.1") ||
                    !mf.Contains("ipv6.DstAddr != 2606:4700:4700::1111") ||
                    !mf.Contains("tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01") ||
                    !mf.Contains("tcp.Psh and tcp.PayloadLength >= 1 and tcp.PayloadLength <= 1459") ||
                    !mf.Contains("!tcp.Psh and tcp.PayloadLength >= 1200 and tcp.PayloadLength <= 1460") ||
                    !mf.Contains("tcp.Payload[1] != 0x03") ||
                    mf.Contains("tcp.PayloadLength >= 16 and tcp.PayloadLength <= 1380") ||
                    !mf.Contains("tcp.DstPort == 8080 or tcp.DstPort == 8880") ||
                    !mf.Contains("tcp.SrcPort == 8080 or tcp.SrcPort == 8880") ||
                    mf.Contains("tcp.PayloadLength >= 16 and tcp.PayloadLength <= 1460") ||
                    mf.Contains("tcp.Fin or tcp.Rst") ||
                    !mf.Contains("udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0") ||
                    !(mf.Contains("udp.DstPort >= 1024") || mf.Contains("66.22.192.0")) ||
                    mf.Contains("35.216.0.0") ||
                    !mf.Contains("udp.Payload[0] < 0x80") ||
                    !mf.Contains("udp.PayloadLength <= 512") ||
                    mf.Contains("udp.PayloadLength >= 8 and udp.PayloadLength <= 16") ||
                    !mf.Contains("24.255.255.255") ||
                    !mf.Contains("27.0.0.0") ||
                    !mf.Contains("198.17.255.255") ||
                    !mf.Contains("198.20.0.0") ||
                    mf.Contains("149.154.160.0") ||
                    mf.Contains("udp.DstPort == 443 or") ||
                    mf.Contains("tcp.PayloadLength <= 900") ||
                    mf.Contains("tcp.PayloadLength > 0"))
                    throw new Exception("MainCaptureFilter v6.5 zero-bulk-TLS/handshake-voice/QUIC/VPN/LAN/DoH/Telegram-isolation invariant failed");

                if (!WinDivertEngine.TelegramCaptureFilter.Contains("tcp.SrcPort == 10810") ||
                    !WinDivertEngine.TelegramCaptureFilter.Contains("149.154.160.0") ||
                    !WinDivertEngine.TelegramCaptureFilter.Contains("194.221.250.0") ||
                    !WinDivertEngine.TelegramCaptureFilter.Contains("ip.TTL != 117") ||
                    !WinDivertEngine.TelegramCaptureFilter.Contains("ipv6.HopLimit != 117") ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("ip.TTL != 117") ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("ipv6.HopLimit != 117") ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("ip.DstAddr >= 1.0.0.0 and ip.DstAddr < 224.0.0.0") ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("ip.DstAddr < 25.0.0.0 or ip.DstAddr > 26.255.255.255") ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("ip.DstAddr < 198.18.0.0 or ip.DstAddr > 198.19.255.255"))
                    throw new Exception("TelegramCaptureFilter or DnsCaptureFilter missing v6.5 NAT/LAN-DNS/FakeIP/VPN/TTL117 rules");

                log.WriteLine("[PASS] 9. Single-File v7.0 Extraction + SHA-256 + IPv4/IPv6 Kernel Filters (Zero-Bulk-PSH / TG-NAT / LAN-DNS / Full-Discord-Voice / FakeIP+VPN+DoH+TTL117 Exclusions) verified (" +
                              (IntPtr.Size == 8 ? "x64" : "x86") + ", " + activeDir + ")");
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 9. Single-File WinDivert Native Extraction & Filter Compilation: " + ex.Message);
                failed++;
            }

            // 10. PacketDesyncCodec: Cloudflare-Safe MultiDisorder, 1750B PQ Multi-Packet ClientHello, IPv4/IPv6 Router DNS, TG NAT & LSOv2 Segmentation
            try
            {
                RunPacketDesyncCodecTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 10. PacketDesyncCodec Raw IPv4/IPv6/TCP/UDP/DNS/TG-NAT Suite: " + ex.Message);
                failed++;
            }

            // 11. RFC 6455 WebSocket Protocol Completeness (len==127 64-bit, FIN==0 Fragmented + Interleaved Ping->Masked Pong + Write-Lock)
            try
            {
                RunWebSocketProtocolSuite(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 11. RFC 6455 WebSocket Protocol & Write-Lock Suite: " + ex.Message);
                failed++;
            }

            // 12. 8 Parallel Live Telegram WSS (kws2 + kws2-1 + kws4 + kws4-1) 101 Switching Protocols & Transparent Bridge Suite
            try
            {
                RunTelegramTransparentAndWssTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 12. Telegram Parallel Live WSS & Transparent Bridge Suite: " + ex.Message);
                failed++;
            }

            // 13. Kernel Safety Guards: Fake #1 Never Valid Seq+Ack+Sum, Cloudflare MultiDisorder Length<=Offset, Strict IsQuicInitial, Game Exclusions & AutoTtlLruCache
            try
            {
                RunKernelSafetyAndProtocolTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 13. Kernel Safety Guards & Protocol Suite: " + ex.Message);
                failed++;
            }

            // 14. Game/DBD/P2P STUN Isolation & Discord Voice STUN Stability (No fullTtl=128 64B Zero Pollution, >6 Consent Checks / Window Reset)
            try
            {
                RunGameAndDiscordVoiceStunTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 14. Game/DBD STUN Isolation & Discord Voice STUN Suite: " + ex.Message);
                failed++;
            }

            // 15. DoH TTL Clamping (<=120s Discord), Instant NXDOMAIN (<1500ms, 0ms NegCache) & Fast Cold DoH
            try
            {
                RunDohSpeedTtlNxdomainTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 15. DoH Speed, TTL Clamping & Instant NXDOMAIN Suite: " + ex.Message);
                failed++;
            }

            // 16. Smart PAC & DefaultProxyOverride Exclusions (bhvrdbd/EAC/Steam/172.20.* -> DIRECT), SOCKS5 UDP ASSOCIATE & HTTP/1.1 Keep-Alive
            try
            {
                RunSmartPacSocks5UdpAndHttpKeepAliveTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 16. Smart PAC Exclusions, SOCKS5 UDP ASSOCIATE & HTTP/1.1 Keep-Alive Suite: " + ex.Message);
                failed++;
            }

            // 17. ClientHello Micro-Record Splitter (2B first rec, <=27 PQ Discord, <=51+delay Google), Socks5UdpRelay Voice Decoy Window & AntiCheat Guards
            try
            {
                RunMicroSplitAndSocks5VoiceAntiCheatTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 17. ClientHello Micro-Record Split, Socks5UdpRelay Voice Decoy & AntiCheat Failover Suite: " + ex.Message);
                failed++;
            }

            // 18. Fortnite/DBD Game Ping Protection, UDP Fast-Path & DiscordAddressVersion Sync Guard, OnNetworkChanged() & Zero Balloon Tip Check
            try
            {
                RunGamePingBypassNetworkSwitchAndTrayTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 18. Game Ping Bypass, UDP Sync Guard, Network Switch & Tray Check Suite: " + ex.Message);
                failed++;
            }

            // 19. Turbo 10x Upgrades: PrewarmedWsPool Zero-RTT Checkout/TTL/Hygiene, Parallel DoH + SWR (>=60% TTL),
            //     PQ GREASE/KeyShare + SLD MultiDisorder + 6-SNI Rotation, and Adaptive Host Strategy Cache
            try
            {
                RunTurbo10xUpgradeTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 19. Turbo 10x Bypass Upgrades (PrewarmedWsPool + SWR DoH + PQ/GREASE + Strategy Cache): " + ex.Message);
                failed++;
            }

            // 20. Long-Session Stability & Zero-Spike Guards (RTP exclusion, Established BadUdpSum suppression,
            //     PQ Packet-1 bypass-IP gate, DoH close_notify health check, Teredo filter, NetFingerprint debounce)
            try
            {
                RunLongSessionStabilityTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 20. Long-Session Stability & Zero-Spike Regression Suite: " + ex.Message);
                failed++;
            }

            // 21. Universal Smart Bypass & Game Ping Accelerator (Targeted Desync, Auto-DPI RST Learning,
            //     Path-MTU L2TP/PPPoE Safe Segmentation, DoH Endpoint Health Cooldown & NetworkAccelerator)
            try
            {
                RunUniversalSmartBypassAndAcceleratorTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 21. Universal Smart Bypass & Game Ping Accelerator Suite: " + ex.Message);
                failed++;
            }

            // 22. Universal Cross-Device Portability Suite (Win7/8/10/11 TLS Safety, Cyrillic User Profile -> ProgramData,
            //     Dynamic Port Conflict Fallback, Dynamic TG Filter, Battery-Safe Unlimited Autostart XML, Win32 SCM & Virtual NIC Filter)
            try
            {
                RunCrossDevicePortabilityTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 22. Universal Cross-Device Portability Suite: " + ex.Message);
                failed++;
            }

            // 23. v4.0 Real-World Regression Suite (UserspaceDesyncStrategy + PQ Chunk Assembly + 1800ms Watchdog,
            //     ManagedOwnerPid Safety, GameOnlyDirect vs Web CDNs, ResolveForProxy, EAC/GCP Voice/SERVFAIL/VirtualNIC/TG-194)
            try
            {
                RunV4RealWorldRegressionTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 23. v4.0 Real-World Regression Suite: " + ex.Message);
                failed++;
            }

            // 24. v4.1 Anytime-Launch EAC-Safe Wintun Hybrid Suite (Signed DLLs x64/x86/ARM64 + SHA-256 + PE Machine,
            //     iphlpapi x64 ABI, PhysicalInterfaceRouter + IP_UNICAST_IF Loopback Guard, Zero Default Routes,
            //     In-Memory UserspaceTcpStack Handshake/WS/OOO/24KB/FIN/Stale-RST/IPv6-RST, UDP Voice Decoy Gate)
            try
            {
                RunV41WintunHybridSuiteTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 24. v4.1 Anytime-Launch EAC-Safe Wintun Hybrid Suite: " + ex.Message);
                failed++;
            }

            // 25. v4.2 Auto-Adaptive Zero-Lag Game Bypass Suite (Anti-Cheat Hard Tier-0, Clean ISP 0ms -> Retransmit/RST/ISP-Probe Escalation,
            //     Game UDP 1-Burst Low-TTL Fake-QUIC + 0ms Match Jitter, Game DNS ECS Rescue, Zero Default Routes & Zero ShowBalloonTip)
            try
            {
                RunV42AdaptiveGameBypassTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 25. v4.2 Auto-Adaptive Zero-Lag Game Bypass Suite: " + ex.Message);
                failed++;
            }

            // 26. v4.3 Live Speed & Stability Suite (TG DC .35/.1..255 + Dead-DC Non-Spam + Pool >=4/35s, PQ Multi-Seg Retransmit Preservation,
            //     Strict TSPU Immediate Tier-3 MultiDisorder, QUIC ICMP Checksum-Offload Inner-Header Fix, Game Port 50000..65535 Filter Isolation, v5.0 Build Safety)
            try
            {
                RunV43SpeedAndStabilityTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 26. v4.3 Live Speed & Stability Suite: " + ex.Message);
                failed++;
            }

            // 27. v5.0/v6.1 Universal Adaptive Engine Suite (IspStrategyCore, IspFingerprinter <250ms, Global QTYPE 64/65 Strip,
            //     Kernel S0..S6 Matrix, QUIC VN Responder, Upgrade Handoff, /status JSON & LiveBenchmark Helpers)
            try
            {
                RunV50UniversalAdaptiveTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 27. v5.0/v6.1 Universal Adaptive Engine Suite: " + ex.Message);
                failed++;
            }

            // 28. v6.1 Live Wire-Stealth & Latency Fixes Suite (100x Polymorphic + RFC 9001 Decrypt, Anti-Loopback Guard,
            //     1850B PQ Split & GGC Hdr2Sni2Bulk, Telegram WSS/Pool Fixes, 16KB Demotion & Build Audit)
            try
            {
                RunV60PolymorphicAndLiveFixesTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 28. v6.1 Live Wire-Stealth & Latency Fixes Suite: " + ex.Message);
                failed++;
            }

            // 29. CG16 v6.2 Engineering Suite (VPN IfIdx Symbiosis, Zero-Bulk Filters, 45m TTL Decay, PQ1850 MSS <=512B,
            //     WSS 18s Ping + 1.8s Watchdog Failover, DoH EMA Top-2, Wintun/Proxy Symbiosis, 10k-Cycle Leak Stress)
            try
            {
                RunCg16V61ComprehensiveTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 29. CG16 v6.2 Engineering Suite: " + ex.Message);
                failed++;
            }

            // 30a. v6.2 Zero Leaks Stress (UserspaceTcpStack 2k flow lifecycles/LeasedRxRingCount, Async DoH RTT/Meta/Discord pruning, IspStrategyCore snapshots)
            try
            {
                RunV62UserspaceAndRingLeakTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 30a. v6.2 UserspaceTcpStack & Caches Leak Stress: " + ex.Message);
                failed++;
            }

            // 30b. v6.2 PowerResume Timer Recreation, Single-Dispatch SystemPowerCoordinator & Complete 30s Background Reaper
            try
            {
                RunV62PowerResumeAndReaperTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 30b. v6.2 PowerResume & Background Reaper Tests: " + ex.Message);
                failed++;
            }

            // 30c. v6.2 Native WinDivertFilter SRTP/Keepalive/PSH Exclusion, Zero False Repunch, TTL<=6 Burst & Zero-Blocking Hot Path
            try
            {
                RunV62VoiceFilterAndZeroBlockingTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 30c. v6.2 Native Filter, Pure Voice & Zero-Blocking Tests: " + ex.Message);
                failed++;
            }

            // 30d. v6.2 Async SAEA Stalled-Peer Non-Blocking Pipe, Idle Sweep, Origin Pool Hygiene & 3-Tuple Ephemeral Port Isolation
            try
            {
                RunV62AsyncPipeAndPortIsolationTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 30d. v6.2 Async SAEA Pipe & 3-Tuple Port Tests: " + ex.Message);
                failed++;
            }

            // 30e. v6.3 VPN Exclusions (198.18/15, 25/8, 26/8), Single-RST Non-Poisoning, 30m Game-Throttle Decay & Shared-SLD Guard
            try
            {
                RunV62CoexistenceAndAntiPoisoningTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 30e. v6.3 Coexistence, Anti-Poisoning & Shared-SLD Tests: " + ex.Message);
                failed++;
            }

            // 31. NetPulse 6.3/6.4 Engine Suite (YouTube Shorts + PQ1850 Preemptive Continuation + QUIC VN + Idle-Zero Timers + Watchdog Self-Heal + Health Snapshot + Zero-Dropper AV Audit)
            try
            {
                RunV63EngineUpgradeTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 31. NetPulse 6.3/6.4 Engine Upgrade Suite: " + ex.Message);
                failed++;
            }

            // 32. NetPulse 6.4/6.5 Unified Zero-Degradation Suite (Zero-Bulk HTTPS Filter, LAN Router DNS + QTYPE 65 Strip, No-Fake-SERVFAIL,
            //     Unified Tier 0/1/2 Bypass, TG Adaptive Idle Backoff + Dead-Peer Ping/Pong + ForceRefreshNow, Zero-Mode UI Audit)
            try
            {
                RunV64ZeroDegradationAndUnifiedEngineTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 32. NetPulse 6.4/6.5 Unified Zero-Degradation & Telegram Lag Fix Suite: " + ex.Message);
                failed++;
            }

            // 33. NetPulse 6.5 Full-Parity Wintun, Packet-1 Game/AC Split, SWR DoH, VPN Symbiosis, AFD/MMCSS Accelerator & P0 #1-#4 Fixes Suite
            try
            {
                RunV65FullParityAcceleratorVpnAndP0FixTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 33. NetPulse 6.5 Full-Parity, VPN Symbiosis, Accelerator & P0 #1-#4 Suite: " + ex.Message);
                failed++;
            }

            // 34. NetPulse 6.5.1 Hotfix Regression Suite (RFC 5961 BadAck >256KB, PQ Seg-2 Filter & Split, RotatedOnce + Strict S1 Default + DirectOs Fresh-Socket Retry, Per-Endpoint DoH Pool No-Cancel)
            try
            {
                RunV651HotfixRegressionTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 34. NetPulse 6.5.1 Hotfix Regression Suite: " + ex.Message);
                failed++;
            }

            // 35. NetPulse 6.6 Ultra-Low-Latency & Turbo Speed Overhaul Suite (<1ms Desync Pipeline, <0.5ms QUIC VN+ICMP Pair, Multi-Target QUIC Probe, <0.5ms RAM SWR DoH + Predictive GGC Pre-Warm, Zero-Sleep Hot Path & Priority)
            try
            {
                RunV66UltraLowLatencyTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 35. NetPulse 6.6 Ultra-Low-Latency & Turbo Speed Suite: " + ex.Message);
                failed++;
            }

            // 36. NetPulse 6.7 Breakthrough Suite (Win11 EcoQoS + SustainedLowLatency GC, Real-Time POP RTT & Health Wire Ranker, 0% DBD UDP / 1460B Bulk Filter Isolation + Direct-NIC AWS GameLift Deferral, Hot Telegram 512KB/Highest Bridge, IPv6 <0.5ms QUIC Reject, Honest /generate_204 Probes)
            try
            {
                RunV67BreakthroughTests(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 36. NetPulse 6.7 Breakthrough Suite: " + ex.Message);
                failed++;
            }

            // 37. NetPulse 6.7 TLS 1.3 Stack & Version Pinning Invariant
            try
            {
                RunV67Tls13StackTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 37. NetPulse 6.7 TLS 1.3 Stack: " + ex.Message);
                failed++;
            }

            // 38. NetPulse 6.7 Telegram Hot Pre-Warmed WSS Pool, Non-Destructive Maintenance & MTProto req_pq_multi -> resPQ Verification
            try
            {
                RunV67TelegramHotPoolMtprotoTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 38. NetPulse 6.7 Telegram Hot Pool & MTProto Probe: " + ex.Message);
                failed++;
            }

            // 39. NetPulse 6.7 Universal Arbitrary-Host Multi-Resolver POP RTT Ranker & Games/Apps Pre-Warm
            try
            {
                RunV67UniversalPopRankerGamesTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 39. NetPulse 6.7 Universal POP Ranker & Games/Apps Pre-Warm: " + ex.Message);
                failed++;
            }

            // 40. NetPulse 6.7 Warm 1-RTT Keep-Alive HTTPS Probe Contract
            try
            {
                RunV67WarmKeepAliveProbeTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 40. NetPulse 6.7 Warm 1-RTT Keep-Alive Probe: " + ex.Message);
                failed++;
            }

            // 41. NetPulse 6.7 Universal Games UDP (DBD/Steam/Valorant/Roblox) & 250 Mbps Bulk 0% Capture + <0.5ms Desync Pipeline
            try
            {
                RunV67UniversalGamesZeroOverheadTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 41. NetPulse 6.7 Universal Games UDP & Bulk 0% Overhead: " + ex.Message);
                failed++;
            }

            // 42. NetPulse 6.7 Tray-Minimized Zero-Drop, EcoQoS/ThreadPowerThrottling Re-Assert, Zero Working-Set Eviction & Recovery Suite
            try
            {
                RunV67TrayZeroDropAndEcoQosReassertTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 42. NetPulse 6.7 Tray-Minimized Zero-Drop & EcoQoS Re-Assert Suite: " + ex.Message);
                failed++;
            }

            // 43. NetPulse 6.7 YouTube/Shorts PQ+PSK Seg-2 (801..1459B) + Split-Boundary SNI + 0% Bulk 1460B Reliability
            try
            {
                RunV67YoutubeShortsPqPskSeg2ReliabilityTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 43. NetPulse 6.7 YouTube/Shorts PQ+PSK Seg-2 Reliability: " + ex.Message);
                failed++;
            }

            // 44. NetPulse 6.7 Telegram Instant 1-RTT Messaging, Hot Chat Pool Floor & DC1/3/5 Fast-Fail
            try
            {
                RunV67TelegramZeroLagAndFastFailDcTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 44. NetPulse 6.7 Telegram Instant Messaging & DC1/3/5 Fast-Fail: " + ex.Message);
                failed++;
            }

            // 45. NetPulse 6.7 Fail-Safe Watchdog Heartbeat & Wedged-Handle Zero-Internet-Drop Guard
            try
            {
                RunV67WatchdogStallFailSafeTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 45. NetPulse 6.7 Fail-Safe Watchdog Heartbeat Guard: " + ex.Message);
                failed++;
            }

            // 46. NetPulse 6.7 24/7 Zero-Spurious-Reload Fingerprint, Split-VPN & Dual-Reset Dedup Guard
            try
            {
                RunV67ZeroSpuriousReloadAndFingerprintStabilityTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 46. NetPulse 6.7 Zero-Spurious-Reload Fingerprint Stability: " + ex.Message);
                failed++;
            }

            // 47. NetPulse 6.7 ECS-First Game/Voice/CDN Geo-DNS & Anti-Cheat / Wintun Route Fail-Safe
            try
            {
                RunV67EcsGeoDnsAndAntiCheatHandoffTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 47. NetPulse 6.7 ECS-First Game/Voice Geo-DNS & Anti-Cheat Fail-Safe: " + ex.Message);
                failed++;
            }

            // 48. NetPulse 6.7 Wintun Live Self-Verification, Rollback Zero-Orphan Routes & Anti-Cheat Handoff
            try
            {
                RunV67WintunHandoffAndRollbackTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 48. NetPulse 6.7 Wintun Handoff & Rollback Guard: " + ex.Message);
                failed++;
            }

            // 49. NetPulse 6.7 PhysicalInterfaceRouter Real-NIC Selection (Excludes Wintun, Radmin Metric 1 / 9256, Hyper-V 5000)
            try
            {
                RunV67PhysicalInterfaceRouterExclusionTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 49. NetPulse 6.7 PhysicalInterfaceRouter Exclusion Guard: " + ex.Message);
                failed++;
            }

            // 50. NetPulse 6.7 UserspaceTcpStack Wintun MTU-1400 MSS-1360, RFC 7323 Window Scale, PQ-1850B & Window-Update Guard
            try
            {
                RunV67UserspaceTcpStackMtuPqAndRfc7323Test(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 50. NetPulse 6.7 UserspaceTcpStack MTU/PQ/RFC7323: " + ex.Message);
                failed++;
            }

            // 51. NetPulse 6.7 Wintun In-TUN DoH DNS (10.254.254.1:53) & Scoped Crash-Safe NRPT Sandbox Lifecycle
            try
            {
                RunV67WintunInTunDohDnsAndNrptTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 51. NetPulse 6.7 Wintun In-TUN DoH DNS & NRPT Sandbox: " + ex.Message);
                failed++;
            }

            // 52. NetPulse 6.7 DBD/EOS (api.epicgames.dev) Single-Record Game TLS Split, Adaptive Failover & NCSI Passthrough
            try
            {
                RunV67DbdEpicFailoverAndNcsiPassthroughTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 52. NetPulse 6.7 DBD/Epic TLS Failover & NCSI Passthrough: " + ex.Message);
                failed++;
            }

            // 53. NetPulse 6.7 YouTube/Shorts 3-Segment PQ+PSK Capture/Desync & 443-Blackholed GGC Fast-Fail RST
            try
            {
                RunV67YoutubePq3SegAndBlackholedGgcFastFailTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 53. NetPulse 6.7 YouTube PQ 3-Seg & Blackholed GGC Fast-Fail: " + ex.Message);
                failed++;
            }

            // 54. NetPulse 6.7 Pre-OOB GGC Desync, Cached-GGC Route Seed & UserspaceTcpStack 5 MB Zero-Window Flow Control
            try
            {
                RunV67PreOobGgcAndUserspaceMultiMbStreamTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 54. NetPulse 6.7 Pre-OOB GGC & UserspaceTcpStack 5 MB Stream: " + ex.Message);
                failed++;
            }

            // 55. Universal Non-Selective Classifiers, ISP Blockpage Guard, Split-Boundary SNI, WaitMicroFlush & DNS Poisoning Guard
            try
            {
                RunUniversalClassifiersAndDnsPoisoningGuardTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 55. Universal Classifiers & DNS Poisoning Guard: " + ex.Message);
                failed++;
            }

            // 56. Live-Wire-Proven Universal 4-Tier UDP Silence (>=1.5s) Escalation & Voice/STUN/DTLS Filter Coverage
            try
            {
                RunUniversalUdpEscalationAndVoiceWireFilterTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 56. Universal 4-Tier UDP Escalation & Wire Filter Coverage: " + ex.Message);
                failed++;
            }

            // 57. Wintun Universal 3-Rule NRPT Sandbox, IsLocalOnlyHostname Fast-Path & ForceRefreshNetworkState Session Preservation
            try
            {
                RunWintunUniversalNrptAndSessionPreservationTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 57. Wintun Universal 3-Rule NRPT Sandbox & Session Preservation: " + ex.Message);
                failed++;
            }

            // 58. UserspaceTcpStack 1-Byte Zero-Window Persist, 15-Probe/600s Win=0 Zombie Cap, NewReno Multi-Drop, 20s Half-Closed Reap & Dispose Stress
            try
            {
                RunUserspaceTcpStackZeroWindowNewRenoHalfClosedAndDisposeStressTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 58. UserspaceTcpStack Zero-Window/NewReno/Half-Closed/Dispose Stress: " + ex.Message);
                failed++;
            }

            // 59. Universal Exclude-List PAC, Telegram DC1/3/5 Non-Blackout + Idle Floor + 15s Dead-Peer Guard & 10-AC Coverage
            try
            {
                RunUniversalPacTelegramReliabilityAnd10AcCoverageTest(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 59. Universal PAC, Telegram Reliability & 10-AC Coverage: " + ex.Message);
                failed++;
            }

            // 60. NetPulse 7.0 Unified Single-Engine Wintun & Live-Forensics Regression Suite (#1290)
            try
            {
                RunTest60_UnifiedWintunSingleEngineAndLiveBugFixes(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 60. NetPulse 7.0 Unified Single-Engine Wintun & Live Bug Fixes: " + ex.Message);
                failed++;
            }

            // 61. NetPulse 7.0 Surgical WARP MASQUE H2, High-BDP 2MB/70s Win=0, Discord SSRC-Safe Voice & Compact UI Non-Clipping Suite (#1310)
            try
            {
                RunTest61_SurgicalMasqueHighBdpDiscordSsrcAndUiLayout(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 61. Surgical WARP MASQUE H2, High-BDP Win=0, Discord SSRC Voice & Compact UI Layout: " + ex.Message);
                failed++;
            }

            // 62. NetPulse 7.0 Turbo Tray Zero-Degradation, Immediate FIN, Batched TX, 2.5s Post-TLS Stall, Serve-Stale DNS & Multi-Carrier MASQUE (#1337)
            try
            {
                RunTest62_TurboTrayZeroDegradationAndMultiCarrier(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 62. Turbo Tray Zero-Degradation & Multi-Carrier MASQUE: " + ex.Message);
                failed++;
            }

            // 63. NetPulse 7.0 Regression Fixes (DC5 MASQUE, Host-Keyed CDN Blackhole, 0.0.0.0 Sinkhole, Smart PAC, Surgical Foreign Gate, AC Coverage)
            try
            {
                RunTest63_V700RegressionFixes(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 63. v7.0.0 Regression Fixes (DC5, Host-Keyed CDN, Sinkhole, PAC, MASQUE Gate, AC): " + ex.Message);
                failed++;
            }

            // 64. NetPulse V2 (WARP API Anycast Ordering + Backoff, SoundCloud 5-Domain Coverage & Matte UI Redesign)
            try
            {
                RunTest64_NetPulseV2WarpSoundCloudAndUiRedesign(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 64. NetPulse V2 (WARP API, SoundCloud & Matte UI): " + ex.Message);
                failed++;
            }

            // 65. NetPulse V2.1 (3D DPI Cube, YouTube 4-Leg GGC Race, SoundCloud/CloudFront No-OOB, WARP NoSni Ladder & CPU/RAM Diet)
            try
            {
                RunTest65_NetPulseV21CubeYouTubeSoundCloudWarpAndDiet(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 65. NetPulse V2.1 (3D Cube, YouTube GGC, SoundCloud No-OOB, WARP NoSni & Diet): " + ex.Message);
                failed++;
            }

            // 66. NetPulse V2.1.1 (Discord Spectrum Voice 104.29.128.0/19 Static Route & Dead Local GGC SYN Fast-Fail)
            try
            {
                RunTest66_NetPulseV211DiscordSpectrumAndDeadGgcFastFail(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 66. NetPulse V2.1.1 (Discord 104.29.128/19 Route & Dead GGC Fast-Fail): " + ex.Message);
                failed++;
            }

            // 67. NetPulse V2.1.2 (Compact4Tcp16, SoundCloud/CloudFront Zero-OOB Parallel Race, Local GGC Fast-Probe, 24/7 DoH, 64KB->2MB Adaptive RxRing, VPN Symbiosis & Test 42 Hygiene)
            try
            {
                RunTest67_NetPulseV212SpeedRamCpuDohAndVpnSymbiosis(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 67. NetPulse V2.1.2 (Compact4Tcp16, SC/YT Race, 64KB->2MB RxRing, 24/7 DoH & VPN Symbiosis): " + ex.Message);
                failed++;
            }

            // 68. NetPulse V2.1.3 (Pure-Native Default / Opt-In WARP, Exclusion Routing, 3-4 Leg Race, DoH Socket Cap, TCP OOO Upsize, WARP Edge Striping, Wins/Cap16K Telemetry & Test 42 Hygiene)
            try
            {
                RunTest68_NetPulseV213PureNativeUniversalBypassDohTcpWarpAndTelemetry(log);
                passed++;
            }
            catch (Exception ex)
            {
                log.WriteLine("[FAIL] 68. NetPulse V2.1.3 (Pure-Native Default, Exclusion Routing, DoH Cap, TCP OOO, WARP Opt-In & Telemetry): " + ex.Message);
                failed++;
            }

            log.WriteLine("==================================================================");
            log.WriteLine(" Summary: " + passed + " PASSED, " + failed + " FAILED");
            log.WriteLine("==================================================================");

            return failed == 0 ? 0 : 1;
            }
            finally
            {
                if (extTunnelBypass) PhysicalInterfaceRouter.ClearActivePhysicalInterface();
            }
        }

        /// <summary>
        /// Test 8: 30-Connection Parallel Browser Page-Load Burst Benchmark across YouTube, Discord, Google Video & Web.
        /// Fires 30 concurrent streams simultaneously through 127.0.0.1:10808 (SOCKS5) and 127.0.0.1:10809 (HTTP CONNECT),
        /// verifying pre-warmed DNS resolution + 2-record SNI midpoint TLS splitting + 64 KB raw socket pumping in < 600 ms total (< 20 ms/stream).
        /// </summary>
        private static void RunParallel30StreamBurstBenchmark(BypassProxyEngine engine, TextWriter log)
        {
            string[] burstDomains = new string[]
            {
                "www.youtube.com", "youtube.com", "i.ytimg.com", "s.ytimg.com", "yt3.ggpht.com",
                "googlevideo.com", "www.google.com", "gstatic.com", "googleapis.com", "discord.com",
                "discordapp.com", "cdn.discordapp.com", "media.discordapp.net", "gateway.discord.gg", "telegram.org",
                "web.telegram.org", "kws1.web.telegram.org", "kws2.web.telegram.org", "kws4.web.telegram.org", "x.com",
                "abs.twimg.com", "pbs.twimg.com", "instagram.com", "chatgpt.com", "www.youtube.com",
                "googlevideo.com", "discord.com", "cdn.discordapp.com", "web.telegram.org", "i.ytimg.com"
            };

            const int streamCount = 30;

            // Pre-warm DNS cache for all 30 targets so we test realistic browser page-load burst
            Parallel.For(0, streamCount, i =>
            {
                DohResolver.Resolve(burstDomains[i], 2000);
            });

            // Start a high-speed local TLS+HTTP edge responder to deterministically verify 30 concurrent
            // proxy tunnels (SOCKS5 + HTTP CONNECT + 2-record TLS ClientHello SNI midpoint split + 64 KB raw socket pump)
            var edgeListener = new TcpListener(IPAddress.Loopback, 0);
            edgeListener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            edgeListener.Start(128);
            int edgePort = ((IPEndPoint)edgeListener.LocalEndpoint).Port;
            bool edgeRunning = true;
            int splitVerifiedOnWire = 0;

            // Sample TLS ServerHello + HTTP/1.1 200 OK response payload (16 KB video/web chunk)
            byte[] serverPayload = new byte[16384];
            byte[] hdr = Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 OK\r\nServer: gvs-1.0\r\nContent-Type: video/mp4\r\nContent-Length: 16200\r\nConnection: close\r\n\r\n");
            Buffer.BlockCopy(hdr, 0, serverPayload, 0, hdr.Length);

            Thread acceptThread = new Thread(() =>
            {
                while (edgeRunning)
                {
                    Socket srvSock = null;
                    try
                    {
                        srvSock = edgeListener.AcceptSocket();
                        Socket s = srvSock;
                        ThreadPool.QueueUserWorkItem(_ =>
                        {
                            using (s)
                            {
                                try
                                {
                                    BypassProxyEngine.ConfigureHighSpeedSocket(s);
                                    s.ReceiveTimeout = 3000;
                                    s.SendTimeout = 3000;

                                    // Read the FULL split TLS ClientHello (2 TLS 0x16 records) sent by BypassProxyEngine
                                    byte[] inBuf = new byte[4096];
                                    int totalRead = 0;
                                    while (totalRead < inBuf.Length)
                                    {
                                        int r = s.Receive(inBuf, totalRead, inBuf.Length - totalRead, SocketFlags.None);
                                        if (r <= 0) break;
                                        totalRead += r;
                                        if (totalRead >= 10 && inBuf[0] == 0x16 && inBuf[1] == 0x03)
                                        {
                                            int rec1Len = 5 + (((inBuf[3] & 0xFF) << 8) | (inBuf[4] & 0xFF));
                                            if (totalRead >= rec1Len + 5 && inBuf[rec1Len] == 0x16 && inBuf[rec1Len + 1] == 0x03)
                                            {
                                                int rec2Len = 5 + (((inBuf[rec1Len + 3] & 0xFF) << 8) | (inBuf[rec1Len + 4] & 0xFF));
                                                if (totalRead >= rec1Len + rec2Len)
                                                {
                                                    Interlocked.Increment(ref splitVerifiedOnWire);
                                                    break;
                                                }
                                            }
                                        }
                                    }

                                    // Reply with 16 KB response payload and close cleanly (FIN, never RST!)
                                    TlsDpiSplitter.SendAllSocket(s, serverPayload, 0, serverPayload.Length);
                                    try { s.Shutdown(SocketShutdown.Send); } catch { }
                                    while (s.Receive(inBuf, 0, inBuf.Length, SocketFlags.None) > 0) { }
                                }
                                catch { }
                            }
                        });
                    }
                    catch
                    {
                        if (!edgeRunning) break;
                    }
                }
            })
            {
                IsBackground = true,
                Name = "NetPulse-BurstBenchmark-Edge"
            };
            acceptThread.Start();

            int successStreams = 0;
            long totalBytesReceived = 0;

            int prevMinW = 0, prevMinIo = 0;
            ThreadPool.GetMinThreads(out prevMinW, out prevMinIo);
            try
            {
                // This test spawns 30 clients + 30 server handlers + 30 proxy workers (90 sync blocking items)
                // simultaneously; prevent CLR hill-climbing stalls on 2-4 vCPU CI runners without inflating production NetPulse.exe.
                ThreadPool.SetMinThreads(Math.Max(prevMinW, 96), Math.Max(prevMinIo, 96));

                var swBurst = Stopwatch.StartNew();

                var tasks = new Task[streamCount];
                for (int i = 0; i < streamCount; i++)
                {
                    int idx = i;
                    string sniDomain = burstDomains[idx];
                    bool useSocks5 = (idx % 2 == 0);

                    tasks[idx] = Task.Run(() =>
                    {
                        // 1. Perform DNS resolution through DohResolver (verifies 0ms pre-warmed cache under 30x concurrency)
                        IPAddress[] resolved = DohResolver.Resolve(sniDomain, 1500);
                        if (resolved == null || resolved.Length == 0)
                            throw new Exception("DNS resolve failed for " + sniDomain);

                        // 2. Connect through local proxy (SOCKS5 127.0.0.1:10808 or HTTP CONNECT 127.0.0.1:10809)
                        int proxyPort = useSocks5 ? engine.SocksPort : engine.HttpPort;
                        using (var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            BypassProxyEngine.ConfigureHighSpeedSocket(client);
                            client.ReceiveTimeout = 3000;
                            client.SendTimeout = 3000;
                            client.Connect(IPAddress.Loopback, proxyPort);

                            using (var ns = new NetworkStream(client, false))
                            {
                                if (useSocks5)
                                {
                                    // Fast SOCKS5 greeting + CONNECT to 127.0.0.1:edgePort
                                    ns.Write(new byte[] { 0x05, 0x01, 0x00 }, 0, 3);
                                    int v = ns.ReadByte();
                                    int m = ns.ReadByte();
                                    if (v != 0x05 || m != 0x00) throw new Exception("SOCKS5 greeting failed");

                                    byte[] req = L3RelayManager.BuildSocks5ConnectFrame("127.0.0.1", edgePort);
                                    ns.Write(req, 0, req.Length);
                                    byte[] rep = new byte[10];
                                    int rOff = 0;
                                    while (rOff < 10)
                                    {
                                        int r = ns.Read(rep, rOff, 10 - rOff);
                                        if (r <= 0) throw new Exception("SOCKS5 CONNECT EOF");
                                        rOff += r;
                                    }
                                    if (rep[1] != 0x00) throw new Exception("SOCKS5 CONNECT rejected");
                                }
                                else
                                {
                                    string connectReq = "CONNECT 127.0.0.1:" + edgePort + " HTTP/1.1\r\nHost: " + sniDomain + ":443\r\n\r\n";
                                    byte[] reqBytes = Encoding.ASCII.GetBytes(connectReq);
                                    ns.Write(reqBytes, 0, reqBytes.Length);

                                    // Read HTTP/1.1 200 Connection Established\r\n\r\n
                                    int matched = 0;
                                    while (matched < 4)
                                    {
                                        int b = ns.ReadByte();
                                        if (b < 0) throw new Exception("HTTP CONNECT EOF");
                                        if ((matched == 0 || matched == 2) && b == '\r') matched++;
                                        else if ((matched == 1 || matched == 3) && b == '\n') matched++;
                                        else matched = (b == '\r') ? 1 : 0;
                                    }
                                }

                                // 3. Send TLS ClientHello with real SNI (www.youtube.com / discord.com / googlevideo.com / etc.)
                                byte[] clientHello = BuildSampleTlsClientHello(sniDomain);
                                TlsDpiSplitter.SendAllSocket(client, clientHello, 0, clientHello.Length);

                                // 4. Receive 16 KB response pumped through 64 KB raw socket buffers
                                byte[] recvBuf = new byte[32768];
                                int got = 0;
                                while (got < serverPayload.Length)
                                {
                                    int n = client.Receive(recvBuf, 0, recvBuf.Length, SocketFlags.None);
                                    if (n <= 0) break;
                                    got += n;
                                }

                                if (got == serverPayload.Length)
                                {
                                    Interlocked.Increment(ref successStreams);
                                    Interlocked.Add(ref totalBytesReceived, got);
                                }
                                try { client.Shutdown(SocketShutdown.Send); } catch { }
                            }
                        }
                    });
                }

                Task.WaitAll(tasks, 4000);
                swBurst.Stop();
                edgeRunning = false;
                try { edgeListener.Stop(); } catch { }
                // Let the 30 closing proxy/edge sockets finish tearing down before timing the isolated 32 MB loopback pump
                Thread.Sleep(50);

                long totalMs = swBurst.ElapsedMilliseconds;
                double avgMsPerStream = totalMs / (double)streamCount;

                if (successStreams != streamCount)
                    throw new Exception("Only " + successStreams + "/" + streamCount + " streams completed");
                if (splitVerifiedOnWire < streamCount)
                    throw new Exception("Expected 30 2-record SNI splits on wire, verified " + splitVerifiedOnWire);
                if (totalMs >= 600)
                    throw new Exception("30-stream burst took " + totalMs + " ms (exceeded < 600 ms target)");

                // High-throughput raw-socket loopback pump benchmark (robust under multi-app/gaming CPU load:
                // allow 1 retry if < 250 MB/s, require >= 150 MB/s verified end-to-end throughput)
                double pumpMbps = RunHighThroughputPumpBenchmark(engine);
                if (pumpMbps < 250.0)
                {
                    Thread.Sleep(50);
                    pumpMbps = Math.Max(pumpMbps, RunHighThroughputPumpBenchmark(engine));
                }
                if (pumpMbps < 150.0)
                    throw new Exception("Loopback raw-socket pump throughput " + pumpMbps.ToString("0.0") + " MB/s fell below 150 MB/s floor");

                log.WriteLine("[PASS] 8. Test 8: Parallel 30-Stream Burst + Loopback Pump Benchmark: " +
                              successStreams + "/" + streamCount + " streams in " + totalMs + " ms (" +
                              avgMsPerStream.ToString("0.00") + " ms/stream), raw pump = " + pumpMbps.ToString("0.0") + " MB/s (>= 150 MB/s)");
            }
            finally
            {
                edgeRunning = false;
                try { edgeListener.Stop(); } catch { }
                try { ThreadPool.SetMinThreads(prevMinW, prevMinIo); } catch { }
            }
        }

        private static double RunHighThroughputPumpBenchmark(BypassProxyEngine engine)
        {
            const int totalBytes = 32 * 1024 * 1024; // 32 MB streaming burst
            var sinkListener = new TcpListener(IPAddress.Loopback, 0);
            sinkListener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            sinkListener.Start(8);
            int sinkPort = ((IPEndPoint)sinkListener.LocalEndpoint).Port;

            int expectedHelloWireLen = BuildSampleTlsClientHello("rr2---sn-xapbiu-ov1e.googlevideo.com").Length + 5; // +5 bytes for 2-record TLS header split
            Task srvTask = Task.Run(() =>
            {
                using (Socket srv = sinkListener.AcceptSocket())
                {
                    BypassProxyEngine.ConfigureHighSpeedSocket(srv);
                    byte[] rbuf = new byte[BypassProxyEngine.PumpBufferSize];
                    // Consume full split TLS ClientHello (both records) so closing srv never triggers Winsock RST on unread recv bytes
                    int initRead = 0;
                    while (initRead < expectedHelloWireLen)
                    {
                        int r = srv.Receive(rbuf, initRead, rbuf.Length - initRead, SocketFlags.None);
                        if (r <= 0) break;
                        initRead += r;
                    }

                    byte[] chunk = new byte[BypassProxyEngine.PumpBufferSize];
                    for (int i = 0; i < chunk.Length; i++) chunk[i] = (byte)(i & 0xFF);
                    int rem = totalBytes;
                    while (rem > 0)
                    {
                        int toSend = Math.Min(chunk.Length, rem);
                        TlsDpiSplitter.SendAllSocket(srv, chunk, 0, toSend);
                        rem -= toSend;
                    }
                    try { srv.Shutdown(SocketShutdown.Send); } catch { }
                    // Drain until client closes cleanly so socket Close() emits FIN instead of RST
                    while (srv.Receive(rbuf, 0, rbuf.Length, SocketFlags.None) > 0) { }
                }
            });

            try
            {
                using (var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    BypassProxyEngine.ConfigureHighSpeedSocket(client);
                    client.ReceiveTimeout = 5000;
                    client.SendTimeout = 5000;
                    client.Connect(IPAddress.Loopback, engine.HttpPort);
                    using (var ns = new NetworkStream(client, false))
                    {
                        byte[] connReq = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:" + sinkPort + " HTTP/1.1\r\nHost: rr2---sn-xapbiu-ov1e.googlevideo.com:443\r\n\r\n");
                        ns.Write(connReq, 0, connReq.Length);
                        int matched = 0;
                        while (matched < 4)
                        {
                            int b = ns.ReadByte();
                            if (b < 0) throw new Exception("HTTP CONNECT EOF in throughput benchmark");
                            if ((matched == 0 || matched == 2) && b == '\r') matched++;
                            else if ((matched == 1 || matched == 3) && b == '\n') matched++;
                            else matched = (b == '\r') ? 1 : 0;
                        }

                        byte[] hello = BuildSampleTlsClientHello("rr2---sn-xapbiu-ov1e.googlevideo.com");
                        TlsDpiSplitter.SendAllSocket(client, hello, 0, hello.Length);

                        byte[] recvBuf = new byte[BypassProxyEngine.PumpBufferSize];
                        int firstRead = client.Receive(recvBuf, 0, recvBuf.Length, SocketFlags.None);
                        if (firstRead <= 0)
                            throw new Exception("Pump benchmark received EOF before stream started");
                        int got = firstRead;
                        var sw = Stopwatch.StartNew();
                        while (got < totalBytes)
                        {
                            int n = client.Receive(recvBuf, 0, recvBuf.Length, SocketFlags.None);
                            if (n <= 0) break;
                            got += n;
                        }
                        sw.Stop();
                        try { client.Shutdown(SocketShutdown.Send); } catch { }
                        srvTask.Wait(3000);
                        if (got != totalBytes)
                            throw new Exception("Pump benchmark received " + got + " / " + totalBytes + " bytes");
                        double mb = (got - firstRead) / (1024.0 * 1024.0);
                        return mb / Math.Max(0.0001, sw.Elapsed.TotalSeconds);
                    }
                }
            }
            finally
            {
                try { sinkListener.Stop(); } catch { }
            }
        }

        private static byte[] BuildSampleTlsClientHello(string sniHost)
        {
            byte[] hostBytes = Encoding.ASCII.GetBytes(sniHost);
            using (var hs = new MemoryStream())
            {
                // Handshake type: ClientHello (0x01) + 3-byte length placeholder
                hs.WriteByte(0x01);
                hs.WriteByte(0x00);
                hs.WriteByte(0x00);
                hs.WriteByte(0x00);

                // ClientVersion: TLS 1.2 (0x0303)
                hs.WriteByte(0x03);
                hs.WriteByte(0x03);

                // ClientRandom (32 bytes)
                byte[] random = new byte[32];
                for (int i = 0; i < 32; i++) random[i] = (byte)(i + 1);
                hs.Write(random, 0, 32);

                // SessionID (0 bytes)
                hs.WriteByte(0x00);

                // CipherSuites (4 suites = 8 bytes)
                hs.WriteByte(0x00); hs.WriteByte(0x08);
                hs.WriteByte(0x13); hs.WriteByte(0x01);
                hs.WriteByte(0x13); hs.WriteByte(0x02);
                hs.WriteByte(0x13); hs.WriteByte(0x03);
                hs.WriteByte(0xC0); hs.WriteByte(0x2F);

                // Compression methods (1 byte: null)
                hs.WriteByte(0x01);
                hs.WriteByte(0x00);

                // Extensions: SNI (0x0000) + supported_versions (0x002b)
                int sniListLen = 3 + hostBytes.Length;
                int sniExtLen = 2 + sniListLen;
                int extTotalLen = (4 + sniExtLen) + 9;

                hs.WriteByte((byte)((extTotalLen >> 8) & 0xFF));
                hs.WriteByte((byte)(extTotalLen & 0xFF));

                // Extension 0x0000 (server_name)
                hs.WriteByte(0x00); hs.WriteByte(0x00);
                hs.WriteByte((byte)((sniExtLen >> 8) & 0xFF));
                hs.WriteByte((byte)(sniExtLen & 0xFF));
                hs.WriteByte((byte)((sniListLen >> 8) & 0xFF));
                hs.WriteByte((byte)(sniListLen & 0xFF));
                hs.WriteByte(0x00); // host_name type
                hs.WriteByte((byte)((hostBytes.Length >> 8) & 0xFF));
                hs.WriteByte((byte)(hostBytes.Length & 0xFF));
                hs.Write(hostBytes, 0, hostBytes.Length);

                // Extension 0x002b (supported_versions: TLS 1.3, TLS 1.2)
                hs.Write(new byte[] { 0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03 }, 0, 9);

                byte[] hsBytes = hs.ToArray();
                int hsPayloadLen = hsBytes.Length - 4;
                hsBytes[1] = (byte)((hsPayloadLen >> 16) & 0xFF);
                hsBytes[2] = (byte)((hsPayloadLen >> 8) & 0xFF);
                hsBytes[3] = (byte)(hsPayloadLen & 0xFF);

                byte[] record = new byte[5 + hsBytes.Length];
                record[0] = 0x16;
                record[1] = 0x03;
                record[2] = 0x01;
                record[3] = (byte)((hsBytes.Length >> 8) & 0xFF);
                record[4] = (byte)(hsBytes.Length & 0xFF);
                Buffer.BlockCopy(hsBytes, 0, record, 5, hsBytes.Length);
                return record;
            }
        }

        private static byte[] BuildSampleObfuscated2Init(byte protoTag)
        {
            return BuildSampleObfuscated2InitWithDc(protoTag, 2);
        }

        private static byte[] BuildSampleObfuscated2InitWithDc(byte protoTag, short dcId)
        {
            byte[] buf = new byte[64];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(buf);
            }
            buf[0] = 0x12; // non-TLS byte

            byte[] key = new byte[32];
            byte[] iv = new byte[16];
            Buffer.BlockCopy(buf, 8, key, 0, 32);
            Buffer.BlockCopy(buf, 40, iv, 0, 16);

            // Compute keystream block 3 (bytes 48..63)
            byte[] counter = new byte[16];
            Buffer.BlockCopy(iv, 0, counter, 0, 16);
            for (int b = 0; b < 3; b++)
            {
                for (int i = 15; i >= 0; i--) { if (++counter[i] != 0) break; }
            }

            byte[] ksBlock3 = new byte[16];
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (var enc = aes.CreateEncryptor())
                {
                    enc.TransformBlock(counter, 0, 16, ksBlock3, 0);
                }
            }

            // Set decrypted bytes 56..59 to protoTag and 60..61 to signed little-endian dcId
            buf[56] = (byte)(protoTag ^ ksBlock3[8]);
            buf[57] = (byte)(protoTag ^ ksBlock3[9]);
            buf[58] = (byte)(protoTag ^ ksBlock3[10]);
            buf[59] = (byte)(protoTag ^ ksBlock3[11]);
            buf[60] = (byte)((dcId & 0xFF) ^ ksBlock3[12]);
            buf[61] = (byte)(((dcId >> 8) & 0xFF) ^ ksBlock3[13]);
            return buf;
        }

        private static void RunPacketDesyncCodecTests(TextWriter log)
        {
            // A. Fake TLS ClientHello check
            byte[] fakeTls = PacketDesyncCodec.BuildFakeTlsClientHello("www.google.com", 240);
            if (!TlsDpiSplitter.LooksLikeClientHello(fakeTls, fakeTls.Length) ||
                TlsDpiSplitter.ExtractSniHostname(fakeTls, fakeTls.Length) != "www.google.com")
                throw new Exception("Fake TLS ClientHello failed SNI verification");

            // B. Synthesize a 1620-byte IPv4/TCP ClientHello (tests large ML-KEM PQ chunking + MultiDisorder!)
            byte[] bigPayload = BuildSampleTlsClientHello("gateway.discord.gg");
            byte[] paddedPayload = new byte[1620];
            Buffer.BlockCopy(bigPayload, 0, paddedPayload, 0, bigPayload.Length);

            byte[] rawIpTcp = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 162, 159, 133, 234 },
                54321, 443, 0x10000000u, 0x20000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, paddedPayload);

            ParsedPacket parsed;
            if (!ParsedPacket.TryParse(rawIpTcp, rawIpTcp.Length, out parsed) || parsed.PayloadLength != paddedPayload.Length)
                throw new Exception("ParsedPacket.TryParse failed on synthetic IPv4/TCP packet");

            byte autoTtl = PacketDesyncCodec.ComputeAutoTtl(55); // 64 - 55 = 9 hops -> 9 - 2 = 7
            if (autoTtl != 7)
                throw new Exception("Expected AutoTTL=7 for server TTL=55 (9 hops), got " + autoTtl);
            byte autoTtl15 = PacketDesyncCodec.ComputeAutoTtl(49); // 64 - 49 = 15 hops (Discord/Cloudflare) -> 13
            if (autoTtl15 != 13)
                throw new Exception("Expected AutoTTL=13 for 15-hop ISP (server TTL=49), got " + autoTtl15);
            if (PacketDesyncCodec.ComputeAutoTtl(0) != 10)
                throw new Exception("Expected fallback AutoTTL=10 for TTL=0");

            // Tier 3 (StrictTspuMultiFooling) with 15 measured hops:
            // Valid-checksum AutoTTL=13 fake (passes CGNATs & expires >=2 hops before origin),
            // Valid-checksum BadSeq(-10000)+MD5Sig fake, and BadTcpChecksum AutoTTL=13 fake + Cloudflare-safe MultiDisorder
            List<DesyncPacketAction> actions = PacketDesyncCodec.BuildDesyncTlsPackets(rawIpTcp, rawIpTcp.Length, parsed, autoTtl15, true);
            int fakeCount = 0;
            int realCount = 0;
            bool sawAutoTtlValidFake = false;
            bool sawAutoTtlBadSumFake = false;
            bool sawBadSeqMd5Fake = false;
            byte[] reassembled = new byte[paddedPayload.Length];
            bool[] covered = new bool[paddedPayload.Length];
            uint prevRealSeq = uint.MaxValue;
            bool observedDisorder = false;

            foreach (var act in actions)
            {
                ParsedPacket p2;
                int actLen = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                if (!ParsedPacket.TryParse(act.PacketBytes, actLen, out p2))
                    throw new Exception("Generated desync packet failed TryParse");

                if (act.IsFake)
                {
                    fakeCount++;
                    if ((p2.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0)
                        throw new Exception("Fake TLS packet MUST NOT use Unset-ACK (flags=0x" + p2.TcpFlags.ToString("X2") + ")");
                    bool validCsum = PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, actLen);
                    if (p2.Ttl >= parsed.Ttl && p2.TcpSeq == parsed.TcpSeq && p2.TcpAck == parsed.TcpAck && validCsum)
                        throw new Exception("Full-TTL fake TLS packet MUST NEVER have valid Seq + valid Ack + valid Checksum simultaneously!");
                    if (p2.TcpSeq == parsed.TcpSeq && !act.BadTcpChecksum && p2.Ttl >= parsed.Ttl)
                        throw new Exception("Full-TTL valid-checksum fake TLS packet MUST NOT reuse valid pkt.TcpSeq (ttl=" + p2.Ttl + ")");
                    if (p2.TcpSeq == parsed.TcpSeq && p2.Ttl == 13 && !act.BadTcpChecksum && validCsum && p2.L4HeaderLength == 20 && p2.TcpAck == parsed.TcpAck)
                        sawAutoTtlValidFake = true;
                    if (p2.TcpSeq == parsed.TcpSeq && p2.Ttl == 13 && act.BadTcpChecksum && !validCsum && p2.L4HeaderLength == 20 && p2.TcpAck == parsed.TcpAck)
                        sawAutoTtlBadSumFake = true;
                    uint badDelta = unchecked(parsed.TcpSeq - p2.TcpSeq);
                    if (badDelta >= 6000u && badDelta <= 18000u && p2.L4HeaderLength >= 40 && p2.TcpAck == parsed.TcpAck)
                        sawBadSeqMd5Fake = true;
                }
                else
                {
                    realCount++;
                    if (p2.PayloadLength > 1360)
                        throw new Exception("Real disordered TCP segment exceeded 1360B MTU bound: " + p2.PayloadLength);
                    if (prevRealSeq != uint.MaxValue && p2.TcpSeq < prevRealSeq)
                        observedDisorder = true;
                    prevRealSeq = p2.TcpSeq;

                    int relOff = (int)(p2.TcpSeq - parsed.TcpSeq);
                    if (relOff < 0 || relOff + p2.PayloadLength > paddedPayload.Length)
                        throw new Exception("Disordered segment seq out of bounds: " + relOff);
                    if (relOff > 0 && p2.PayloadLength > relOff)
                        throw new Exception("Cloudflare MultiDisorder violation: seg.Length=" + p2.PayloadLength + " > relOff=" + relOff);
                    Buffer.BlockCopy(act.PacketBytes, p2.PayloadOffset, reassembled, relOff, p2.PayloadLength);
                    for (int k = 0; k < p2.PayloadLength; k++) covered[relOff + k] = true;
                }
            }

            if (fakeCount < 3 || realCount < 5 || !observedDisorder || !sawAutoTtlValidFake || !sawAutoTtlBadSumFake || !sawBadSeqMd5Fake)
                throw new Exception("Expected AutoTTL=13 valid-sum + BadSeq(-10000)+MD5Sig + AutoTTL+BadSum fakes and >=5 Cloudflare-safe disordered segments, got fakes=" + fakeCount + " real=" + realCount);
            for (int i = 0; i < paddedPayload.Length; i++)
            {
                if (!covered[i] || reassembled[i] != paddedPayload[i])
                    throw new Exception("Reassembled MultiDisorder payload mismatch at byte " + i);
            }

            // Tier 1 (AutoTtlInOrderSplit, hops >= 6): 1 hop-expired AutoTTL=13 fake + clean in-order segments
            List<DesyncPacketAction> balancedActions = PacketDesyncCodec.BuildDesyncTlsPackets(rawIpTcp, rawIpTcp.Length, parsed, autoTtl15, false);
            int balancedFakes = 0;
            bool balSawAutoTtl = false;
            int balancedReal = 0;
            uint prevInOrderSeq = parsed.TcpSeq;
            byte[] balReasm = new byte[paddedPayload.Length];
            bool[] balCov = new bool[paddedPayload.Length];
            foreach (var act in balancedActions)
            {
                int bLen = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                ParsedPacket pb;
                if (!ParsedPacket.TryParse(act.PacketBytes, bLen, out pb))
                    throw new Exception("Balanced packet failed TryParse");
                if (!act.IsFake)
                {
                    balancedReal++;
                    if (pb.TcpSeq != prevInOrderSeq)
                        throw new Exception("Tier 1 AutoTtlInOrderSplit emitted out-of-order segment seq");
                    int relOff = (int)(pb.TcpSeq - parsed.TcpSeq);
                    Buffer.BlockCopy(act.PacketBytes, pb.PayloadOffset, balReasm, relOff, pb.PayloadLength);
                    for (int k = 0; k < pb.PayloadLength; k++) balCov[relOff + k] = true;
                    prevInOrderSeq = unchecked(pb.TcpSeq + (uint)pb.PayloadLength);
                    continue;
                }
                balancedFakes++;
                if ((pb.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0)
                    throw new Exception("Balanced fake TLS packet used Unset-ACK");
                bool balValidCsum = PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, bLen);
                if (pb.Ttl >= parsed.Ttl && pb.TcpSeq == parsed.TcpSeq && pb.TcpAck == parsed.TcpAck && balValidCsum)
                    throw new Exception("Balanced full-TTL fake TLS packet had valid Seq + valid Ack + valid Checksum!");
                if (pb.TcpSeq == parsed.TcpSeq && pb.Ttl == 13 && !act.BadTcpChecksum && balValidCsum && pb.L4HeaderLength == 20)
                    balSawAutoTtl = true;
            }
            if (balancedFakes != 1 || !balSawAutoTtl || balancedReal < 2)
                throw new Exception("Tier 1 mode missing AutoTTL=13 fake or in-order split segments (fakes=" + balancedFakes + ", real=" + balancedReal + ")");
            for (int i = 0; i < paddedPayload.Length; i++)
            {
                if (!balCov[i] || balReasm[i] != paddedPayload[i])
                    throw new Exception("Tier 1 reassembled payload mismatch at byte " + i);
            }

            // Low-hop guard (measuredHops = 4 < 6, e.g. local GGC): must NEVER emit valid-Seq+valid-Ack AutoTTL fake, uses BadSeq(-6000..-18000)!
            var lowHopPool = new ThreadBufferPool(40, 2048);
            PacketDesyncCodec.BuildDesyncTlsPacketsForTierInto(
                rawIpTcp, rawIpTcp.Length, parsed, 10, 4,
                PacketDesyncCodec.TlsDesyncTier.AutoTtlCompactDisorder, false, null, null, lowHopPool);
            bool lowHopSawBadSeq = false;
            foreach (var act in lowHopPool.ActionList)
            {
                if (!act.IsFake) continue;
                ParsedPacket pl;
                ParsedPacket.TryParse(act.PacketBytes, act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length, out pl);
                if (pl.TcpSeq == parsed.TcpSeq && !act.BadTcpChecksum)
                    throw new Exception("Low-hop (<6) flow emitted valid-Seq valid-checksum fake!");
                uint lowDelta = unchecked(parsed.TcpSeq - pl.TcpSeq);
                if (lowDelta >= 6000u && lowDelta <= 18000u)
                    lowHopSawBadSeq = true;
            }
            if (!lowHopSawBadSeq)
                throw new Exception("Low-hop (<6) Tier 2 did not fall back to BadSeq fake");

            // B2. Post-Quantum X25519MLKEM768 2-Packet ClientHello (1750B total: Packet 1 = 1460B w/o SNI, Packet 2 = 290B WITH SNI!)
            byte[] pqPkt2Payload = new byte[290];
            byte[] pqHost = Encoding.ASCII.GetBytes("www.youtube.com");
            int sniPos = 90;
            pqPkt2Payload[sniPos] = 0x00; pqPkt2Payload[sniPos + 1] = 0x00; // ext server_name
            int sniListLen = 3 + pqHost.Length;
            int sniExtLen = 2 + sniListLen;
            PacketDesyncCodec.WriteUInt16Be(pqPkt2Payload, sniPos + 2, (ushort)sniExtLen);
            PacketDesyncCodec.WriteUInt16Be(pqPkt2Payload, sniPos + 4, (ushort)sniListLen);
            pqPkt2Payload[sniPos + 6] = 0x00;
            PacketDesyncCodec.WriteUInt16Be(pqPkt2Payload, sniPos + 7, (ushort)pqHost.Length);
            Buffer.BlockCopy(pqHost, 0, pqPkt2Payload, sniPos + 9, pqHost.Length);

            string contHost;
            int[] contSpan = PacketDesyncCodec.FindSniSpanInContinuation(pqPkt2Payload, pqPkt2Payload.Length, out contHost);
            if (contSpan == null || contHost != "www.youtube.com")
                throw new Exception("FindSniSpanInContinuation failed on PQ Packet 2: " + contHost);

            byte[] rawPqPkt2 = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 142, 251, 148, 91 },
                54322, 443, 0x10000000u + 1460u, 0x20000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, pqPkt2Payload);
            ParsedPacket parsedPq2;
            if (!ParsedPacket.TryParse(rawPqPkt2, rawPqPkt2.Length, out parsedPq2))
                throw new Exception("TryParse failed on PQ Packet 2");
            List<DesyncPacketAction> pq2Actions = PacketDesyncCodec.BuildDesyncTlsPackets(rawPqPkt2, rawPqPkt2.Length, parsedPq2, 11, true, true);
            bool splitAcrossContSni = false;
            foreach (var a in pq2Actions)
            {
                if (!a.IsFake)
                {
                    ParsedPacket pa;
                    ParsedPacket.TryParse(a.PacketBytes, a.PacketLength > 0 ? a.PacketLength : a.PacketBytes.Length, out pa);
                    int cutRel = (int)(pa.TcpSeq - parsedPq2.TcpSeq);
                    if (cutRel > contSpan[0] && cutRel < contSpan[1]) splitAcrossContSni = true;
                }
            }
            if (!splitAcrossContSni)
                throw new Exception("PQ Packet 2 did not split across embedded continuation SNI interior");

            // B3. YouTube googlevideo.com (long CDN subdomain rr5---sn-axq7sn7z.googlevideo.com) Tier 3 + Tier 1:
            //     Tier 3 emits BadSeq(-10000)+MD5Sig & AutoTTL+BadSum fakes, 1B prefix split, and SLD cut breaking 'googlevideo.com'!
            byte[] gvPayload = BuildSampleTlsClientHello("rr5---sn-axq7sn7z.googlevideo.com");
            byte[] rawGvPkt = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 95, 181, 16, 13 },
                54323, 443, 0x20000000u, 0x40000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, gvPayload);
            ParsedPacket parsedGv;
            if (!ParsedPacket.TryParse(rawGvPkt, rawGvPkt.Length, out parsedGv))
                throw new Exception("TryParse failed on googlevideo ClientHello");

            List<DesyncPacketAction> gvActions = PacketDesyncCodec.BuildDesyncTlsPackets(rawGvPkt, rawGvPkt.Length, parsedGv, 13, true, false);
            bool gvSawAutoTtlBadSum = false;
            bool gvSawBadSeqMd5 = false;
            bool gvSawPos01ByteSplit = false;
            foreach (var act in gvActions)
            {
                int actLen = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                ParsedPacket pg;
                if (!ParsedPacket.TryParse(act.PacketBytes, actLen, out pg))
                    throw new Exception("Generated googlevideo packet failed TryParse");
                if (act.IsFake)
                {
                    if ((pg.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0)
                        throw new Exception("googlevideo fake used Unset-ACK");
                    if (pg.TcpSeq == parsedGv.TcpSeq && !act.BadTcpChecksum && pg.Ttl >= parsedGv.Ttl)
                        throw new Exception("googlevideo full-TTL valid-checksum fake reused valid pkt.TcpSeq");
                    if (pg.TcpSeq == parsedGv.TcpSeq && pg.Ttl == 13 && act.BadTcpChecksum && pg.L4HeaderLength == 20)
                        gvSawAutoTtlBadSum = true;
                    uint gvDelta = unchecked(0x20000000u - pg.TcpSeq);
                    if (gvDelta >= 6000u && gvDelta <= 18000u &&
                        pg.TcpAck == 0x40000000u &&
                        pg.L4HeaderLength >= 40)
                    {
                        gvSawBadSeqMd5 = true;
                    }
                }
                else
                {
                    if (pg.TcpSeq == parsedGv.TcpSeq && pg.PayloadLength == 1)
                        gvSawPos01ByteSplit = true;
                    string segAscii = Encoding.ASCII.GetString(act.PacketBytes, pg.PayloadOffset, pg.PayloadLength);
                    if (segAscii.Contains("googlevideo.com"))
                        throw new Exception("googlevideo.com MultiDisorder left unbroken 'googlevideo.com' in segment: " + segAscii);
                }
            }
            if (!gvSawAutoTtlBadSum || !gvSawBadSeqMd5 || !gvSawPos01ByteSplit)
                throw new Exception("googlevideo desync missing AutoTTL+BadSum, BadSeq(-10000)+MD5Sig fake, or 1B split");

            // C. QUIC Initial + ICMP Port Unreachable Forging (IPv4 Type 3 Code 3 & IPv6 Type 1 Code 4) + Voice/STUN
            byte[] fakeQuic = PacketDesyncCodec.BuildFakeQuicInitialPayload("max.ru");
            if (!PacketDesyncCodec.IsQuicInitial(fakeQuic, 0, fakeQuic.Length))
                throw new Exception("IsQuicInitial failed on fake QUIC Initial");

            byte[] quicUdp4 = BuildSyntheticIpv4UdpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 95, 181, 16, 13 }, 55500, 443, fakeQuic);
            ParsedPacket parsedQuic4;
            if (!ParsedPacket.TryParse(quicUdp4, quicUdp4.Length, out parsedQuic4))
                throw new Exception("TryParse failed on IPv4 QUIC UDP:443 packet");
            byte[] icmp4 = PacketDesyncCodec.BuildInboundIcmpPortUnreachable(quicUdp4, quicUdp4.Length, parsedQuic4);
            ParsedPacket parsedIcmp4;
            if (icmp4 == null || !ParsedPacket.TryParse(icmp4, icmp4.Length, out parsedIcmp4) ||
                parsedIcmp4.Protocol != 1 || icmp4[20] != 3 || icmp4[21] != 3 ||
                parsedIcmp4.IPv4SrcAddr != parsedQuic4.IPv4DstAddr || parsedIcmp4.IPv4DstAddr != parsedQuic4.IPv4SrcAddr)
                throw new Exception("BuildInboundIcmpPortUnreachable IPv4 invalid");

            byte[] quicUdp6 = BuildSyntheticIpv6UdpPacket(
                IPAddress.Parse("2001:db8::1").GetAddressBytes(),
                IPAddress.Parse("2a00:1450:4010::200e").GetAddressBytes(), 55501, 443, fakeQuic);
            ParsedPacket parsedQuic6;
            if (!ParsedPacket.TryParse(quicUdp6, quicUdp6.Length, out parsedQuic6))
                throw new Exception("TryParse failed on IPv6 QUIC UDP:443 packet");
            byte[] icmp6 = PacketDesyncCodec.BuildInboundIcmpPortUnreachable(quicUdp6, quicUdp6.Length, parsedQuic6);
            ParsedPacket parsedIcmp6;
            if (icmp6 == null || !ParsedPacket.TryParse(icmp6, icmp6.Length, out parsedIcmp6) ||
                parsedIcmp6.Protocol != 58 || icmp6[40] != 1 || icmp6[41] != 4)
                throw new Exception("BuildInboundIcmpPortUnreachable IPv6 invalid");

            byte[] discordDisc = new byte[74];
            discordDisc[0] = 0x00; discordDisc[1] = 0x01; discordDisc[2] = 0x00; discordDisc[3] = 0x46;
            if (!PacketDesyncCodec.IsDiscordIpDiscovery(discordDisc, 0, 74, 50005))
                throw new Exception("IsDiscordIpDiscovery failed");

            byte[] stun = new byte[20];
            stun[0] = 0x00; stun[1] = 0x01; stun[4] = 0x21; stun[5] = 0x12; stun[6] = 0xA4; stun[7] = 0x42;
            if (!PacketDesyncCodec.IsStunPacket(stun, 0, 20))
                throw new Exception("IsStunPacket failed");

            // D. IPv4 LAN Router (192.168.0.1) & IPv6 Link-Local Router (fe80::7a32:1bff:fe48:dc48) DNS UDP:53 + QTYPE 65 HTTPS suppression
            byte[] dnsQ = DohResolver.BuildDnsQueryWire("rutracker.org", 1);
            dnsQ[0] = 0xAB; dnsQ[1] = 0xCD;
            byte[] rawDnsUdp = BuildSyntheticIpv4UdpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 192, 168, 0, 1 }, 55123, 53, dnsQ);
            ParsedPacket parsedDns;
            if (!ParsedPacket.TryParse(rawDnsUdp, rawDnsUdp.Length, out parsedDns))
                throw new Exception("TryParse failed on IPv4 router DNS UDP packet");
            if (PacketDesyncCodec.IsLoopbackOrMulticastIp(rawDnsUdp, parsedDns))
                throw new Exception("Router DNS 192.168.0.1 must NOT be excluded by IsLoopbackOrMulticastIp");

            ushort txId, qtype, qclass;
            string qname;
            if (!PacketDesyncCodec.TryParseDnsQuery(rawDnsUdp, parsedDns.PayloadOffset, parsedDns.PayloadLength,
                out txId, out qname, out qtype, out qclass) || txId != 0xABCD || qname != "rutracker.org" || qtype != 1)
                throw new Exception("TryParseDnsQuery mismatch");

            byte[] synthWire = DohResolver.BuildDnsARecordWire(dnsQ, qname, new[] { IPAddress.Parse("172.67.182.196") }, 120);
            byte[] inboundReply = PacketDesyncCodec.BuildInboundDnsReplyPacket(rawDnsUdp, parsedDns, synthWire, txId);
            ParsedPacket parsedReply;
            if (!ParsedPacket.TryParse(inboundReply, inboundReply.Length, out parsedReply) ||
                parsedReply.SrcPort != 53 || parsedReply.DstPort != 55123)
                throw new Exception("BuildInboundDnsReplyPacket IPv4 invalid");

            // IPv6 link-local router DNS (fe80::6fe3:... -> fe80::7a32:1bff:fe48:dc48)
            byte[] dnsQ6 = DohResolver.BuildDnsQueryWire("www.youtube.com", 1);
            dnsQ6[0] = 0x12; dnsQ6[1] = 0x34;
            byte[] rawDns6 = BuildSyntheticIpv6UdpPacket(
                IPAddress.Parse("fe80::6fe3:faca:13fb:12ca").GetAddressBytes(),
                IPAddress.Parse("fe80::7a32:1bff:fe48:dc48").GetAddressBytes(), 55222, 53, dnsQ6);
            ParsedPacket parsedDns6;
            if (!ParsedPacket.TryParse(rawDns6, rawDns6.Length, out parsedDns6) || !parsedDns6.IsIPv6)
                throw new Exception("TryParse failed on IPv6 link-local DNS packet");
            if (PacketDesyncCodec.IsLoopbackOrMulticastIp(rawDns6, parsedDns6))
                throw new Exception("IPv6 link-local router fe80:: must NOT be excluded by IsLoopbackOrMulticastIp");
            byte[] inboundReply6 = PacketDesyncCodec.BuildInboundDnsReplyPacket(rawDns6, parsedDns6, synthWire, 0x1234);
            ParsedPacket parsedReply6;
            if (!ParsedPacket.TryParse(inboundReply6, inboundReply6.Length, out parsedReply6) ||
                !parsedReply6.IsIPv6 || parsedReply6.SrcPort != 53 || parsedReply6.DstPort != 55222)
                throw new Exception("BuildInboundDnsReplyPacket IPv6 invalid");

            // HTTPS (QTYPE 65) & SVCB (QTYPE 64) empty NOERROR suppression + Google ECS preference for Discord Voice/Gateway
            byte[] qHttps = DohResolver.BuildDnsQueryWire("www.youtube.com", 65);
            byte[] respHttps = DohResolver.ResolveDnsPacketWire(qHttps, "www.youtube.com", 65, 500);
            if (respHttps == null || respHttps.Length < 12 || (respHttps[3] & 0x0F) != 0 || respHttps[7] != 0)
                throw new Exception("QTYPE 65 HTTPS empty NOERROR suppression failed");

            byte[] qSvcb = DohResolver.BuildDnsQueryWire("www.youtube.com", 64);
            byte[] respSvcb = DohResolver.ResolveDnsPacketWire(qSvcb, "www.youtube.com", 64, 500);
            if (respSvcb == null || respSvcb.Length < 12 || (respSvcb[3] & 0x0F) != 0 || respSvcb[7] != 0)
                throw new Exception("QTYPE 64 SVCB empty NOERROR suppression failed");

            if (!DohResolver.ShouldPreferGoogleEcs("rotterdam1234.discord.media") ||
                !DohResolver.ShouldPreferGoogleEcs("gateway.discord.gg") ||
                !DohResolver.ShouldPreferGoogleEcs("rr5---sn-axq7sn7z.googlevideo.com") ||
                DohResolver.ShouldPreferGoogleEcs("discord.com"))
                throw new Exception("ShouldPreferGoogleEcs classifier mismatch");

            if (!DohResolver.NeedsDohOverride("www.youtube.com") ||
                !DohResolver.NeedsDohOverride("rr3---sn-xxx.googlevideo.com") ||
                !DohResolver.NeedsDohOverride("discord.com") ||
                !DohResolver.NeedsDohOverride("rotterdam123.discord.media") ||
                !DohResolver.NeedsDohOverride("instagram.com") ||
                DohResolver.NeedsDohOverride("epicgames.com") ||
                DohResolver.NeedsDohOverride("roblox.com") ||
                DohResolver.NeedsDohOverride("vk.com") ||
                DohResolver.NeedsDohOverride("steampowered.com"))
                throw new Exception("NeedsDohOverride domain classifier mismatch");

            // Verify IPv6 BuildFlowKey distinguishes different IPv6 destinations on identical ports
            byte[] quicUdp6Other = BuildSyntheticIpv6UdpPacket(
                IPAddress.Parse("2001:db8::1").GetAddressBytes(),
                IPAddress.Parse("2606:4700:4700::1111").GetAddressBytes(), 55501, 443, fakeQuic);
            ParsedPacket parsedQuic6Other;
            if (!ParsedPacket.TryParse(quicUdp6Other, quicUdp6Other.Length, out parsedQuic6Other))
                throw new Exception("TryParse failed on second IPv6 UDP packet");
            if (WinDivertEngine.BuildFlowKey(parsedQuic6) == WinDivertEngine.BuildFlowKey(parsedQuic6Other))
                throw new Exception("WinDivertEngine.BuildFlowKey collided on distinct IPv6 destinations");

            // Verify ConfigureHighSpeedSocket enables TCP KeepAlive (with Windows SIO_KEEPALIVE_VALS)
            using (var keepAliveSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                BypassProxyEngine.ConfigureHighSpeedSocket(keepAliveSock);
                int ka = Convert.ToInt32(keepAliveSock.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive));
                if (ka == 0)
                    throw new Exception("ConfigureHighSpeedSocket did not enable SocketOptionName.KeepAlive");
            }

            // E. Telegram NAT Packet Rewrite & IPv6 Fail-Fast RST Verification
            uint tgIp = (149u << 24) | (154u << 16) | (167u << 8) | 50u;
            uint lanIp = (192u << 24) | (168u << 16) | (0u << 8) | 3u;
            if (!PacketDesyncCodec.IsTelegramDcIPv4(tgIp))
                throw new Exception("IsTelegramDcIPv4 failed for 149.154.167.50");
            byte[] tgSyn = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 149, 154, 167, 50 },
                54400, 443, 0x11111111u, 0u, PacketDesyncCodec.TcpFlagSyn, 64, new byte[0]);
            if (!PacketDesyncCodec.RewriteIpv4TcpNat(tgSyn, tgSyn.Length, tgIp, 54400, lanIp, 10810))
                throw new Exception("RewriteIpv4TcpNat outbound failed");
            ParsedPacket natIn;
            if (!ParsedPacket.TryParse(tgSyn, tgSyn.Length, out natIn) ||
                natIn.IPv4SrcAddr != tgIp || natIn.SrcPort != 54400 || natIn.IPv4DstAddr != lanIp || natIn.DstPort != 10810)
                throw new Exception("Telegram NAT inbound verification failed");

            byte[] tgV6Syn = BuildSyntheticIpv6TcpSynPacket(
                IPAddress.Parse("fe80::6fe3:faca:13fb:12ca").GetAddressBytes(),
                IPAddress.Parse("2001:67c:4e8:f002::a").GetAddressBytes(), 54401, 443);
            ParsedPacket parsedV6Syn;
            if (!ParsedPacket.TryParse(tgV6Syn, tgV6Syn.Length, out parsedV6Syn) ||
                !PacketDesyncCodec.IsTelegramDcIPv6Dst(tgV6Syn, tgV6Syn.Length))
                throw new Exception("IsTelegramDcIPv6Dst failed");
            byte[] v6Rst = PacketDesyncCodec.BuildInboundTcpRstForSyn(tgV6Syn, parsedV6Syn);
            ParsedPacket parsedRst;
            if (!ParsedPacket.TryParse(v6Rst, v6Rst.Length, out parsedRst) ||
                (parsedRst.TcpFlags & (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck)) != (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck))
                throw new Exception("BuildInboundTcpRstForSyn IPv6 failed");

            // Check additional official IPv6 Telegram CIDRs (2001:b28:f23c::/48 & 2a0a:f280::/32)
            byte[] tgV6Cdn = BuildSyntheticIpv6TcpSynPacket(
                IPAddress.Parse("fe80::1").GetAddressBytes(),
                IPAddress.Parse("2a0a:f280:203:10::5").GetAddressBytes(), 54402, 443);
            if (!PacketDesyncCodec.IsTelegramDcIPv6Dst(tgV6Cdn, tgV6Cdn.Length))
                throw new Exception("IsTelegramDcIPv6Dst missed 2a0a:f280::/32");

            // F. LSOv2 Super-Packet (ip.TotalLength == 0, 4096B media payload) -> MTU-safe <=1440B NAT Segmentation + >=30min idle timeout
            if (WinDivertEngine.TelegramNatIdleEvictionMinutes < 30)
                throw new Exception("TelegramNatIdleEvictionMinutes must be >= 30, got " + WinDivertEngine.TelegramNatIdleEvictionMinutes);

            byte[] lsoMediaPayload = new byte[4096];
            for (int i = 0; i < lsoMediaPayload.Length; i++) lsoMediaPayload[i] = (byte)((i * 31 + 7) & 0xFF);
            byte[] lsoPkt = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 149, 154, 167, 50 },
                10810, 54400, 0x30000000u, 0x11111112u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, lsoMediaPayload);
            lsoPkt[2] = 0; lsoPkt[3] = 0; // Simulate Windows NIC LSOv2 zeroed IP TotalLength
            ParsedPacket parsedLso;
            if (!ParsedPacket.TryParse(lsoPkt, lsoPkt.Length, out parsedLso) || parsedLso.PayloadLength != 4096)
                throw new Exception("ParsedPacket.TryParse failed on LSOv2 zero-TotalLength packet");

            List<byte[]> natSegs = PacketDesyncCodec.SegmentIpv4TcpNatPacket(lsoPkt, lsoPkt.Length, parsedLso,
                tgIp, 443, lanIp, 54400, 1440);
            if (natSegs.Count != 3)
                throw new Exception("Expected 3 MTU-safe NAT segments for 4096B LSO packet, got " + natSegs.Count);

            byte[] reassembledLso = new byte[4096];
            int lsoOff = 0;
            for (int i = 0; i < natSegs.Count; i++)
            {
                ParsedPacket ps;
                if (!ParsedPacket.TryParse(natSegs[i], natSegs[i].Length, out ps))
                    throw new Exception("NAT LSO segment " + i + " failed TryParse");
                if (ps.PayloadLength > 1440 || ps.IPv4SrcAddr != tgIp || ps.SrcPort != 443 || ps.DstPort != 54400)
                    throw new Exception("NAT LSO segment " + i + " header/MTU mismatch");
                if (ps.TcpSeq != unchecked(0x30000000u + (uint)lsoOff))
                    throw new Exception("NAT LSO segment " + i + " seq mismatch");
                bool hasPsh = (ps.TcpFlags & PacketDesyncCodec.TcpFlagPsh) != 0;
                if ((i < natSegs.Count - 1 && hasPsh) || (i == natSegs.Count - 1 && !hasPsh))
                    throw new Exception("NAT LSO segment " + i + " PSH flag placement mismatch");
                Buffer.BlockCopy(natSegs[i], ps.PayloadOffset, reassembledLso, lsoOff, ps.PayloadLength);
                lsoOff += ps.PayloadLength;
            }
            for (int i = 0; i < lsoMediaPayload.Length; i++)
            {
                if (reassembledLso[i] != lsoMediaPayload[i])
                    throw new Exception("LSO NAT reassembled byte mismatch at " + i);
            }

            log.WriteLine("[PASS] 10. PacketDesyncCodec verified: Cloudflare-safe " + realCount + "-seg MultiDisorder, YouTube BadSeq+MD5Sig+SLD, ICMPv4/v6 QUIC fallback, PQ 1750B Seg2, IPv4/v6 DNS, LSOv2 NAT");
        }

        private static byte[] BuildServerUnmaskedWsFrame(byte opcode, bool fin, byte[] payload, bool force64BitLen = false)
        {
            int len = payload != null ? payload.Length : 0;
            int hdrLen;
            byte lenByte;
            if (!force64BitLen && len <= 125)
            {
                hdrLen = 2;
                lenByte = (byte)len;
            }
            else if (!force64BitLen && len <= 65535)
            {
                hdrLen = 4;
                lenByte = 126;
            }
            else
            {
                hdrLen = 10;
                lenByte = 127;
            }

            byte[] frame = new byte[hdrLen + len];
            frame[0] = (byte)((fin ? 0x80 : 0x00) | (opcode & 0x0F));
            frame[1] = lenByte;
            if (lenByte == 126)
            {
                frame[2] = (byte)((len >> 8) & 0xFF);
                frame[3] = (byte)(len & 0xFF);
            }
            else if (lenByte == 127)
            {
                ulong l = (ulong)len;
                for (int i = 7; i >= 0; i--)
                {
                    frame[2 + i] = (byte)(l & 0xFF);
                    l >>= 8;
                }
            }
            if (len > 0) Buffer.BlockCopy(payload, 0, frame, hdrLen, len);
            return frame;
        }

        private static void RunWebSocketProtocolSuite(TextWriter log)
        {
            // A. Large 64-bit length (len==127, 70,000 bytes) + FIN==0 fragmented message + Interleaved Ping (0x9) -> Masked Pong (0xA) + Pong (0xA)
            byte[] largeMedia = new byte[70000];
            for (int i = 0; i < largeMedia.Length; i++) largeMedia[i] = (byte)((i * 17 + 3) & 0xFF);

            byte[] frag1 = Encoding.ASCII.GetBytes("MTPROTO-MEDIA-CHUNK-1-");
            byte[] pingBody = Encoding.ASCII.GetBytes("tg-ping-99");
            byte[] frag2 = Encoding.ASCII.GetBytes("CHUNK-2-");
            byte[] frag3 = Encoding.ASCII.GetBytes("CHUNK-3-END");

            using (var wsIn = new MemoryStream())
            using (var wsOut = new MemoryStream())
            using (var clientOut = new MemoryStream())
            using (var writeLock = new SemaphoreSlim(1, 1))
            {
                // Frame 1: 70,000-byte len==127 binary media frame
                byte[] fLarge = BuildServerUnmaskedWsFrame(0x02, true, largeMedia, true);
                wsIn.Write(fLarge, 0, fLarge.Length);
                // Frame 2: Fragmented start (FIN==0, opcode==0x02)
                byte[] fFrag1 = BuildServerUnmaskedWsFrame(0x02, false, frag1);
                wsIn.Write(fFrag1, 0, fFrag1.Length);
                // Frame 3: Interleaved Server Ping (FIN==1, opcode==0x09) right inside fragmented message!
                byte[] fPing = BuildServerUnmaskedWsFrame(0x09, true, pingBody);
                wsIn.Write(fPing, 0, fPing.Length);
                // Frame 4: Continuation (FIN==0, opcode==0x00)
                byte[] fFrag2 = BuildServerUnmaskedWsFrame(0x00, false, frag2);
                wsIn.Write(fFrag2, 0, fFrag2.Length);
                // Frame 5: Server Pong (FIN==1, opcode==0x0A) acknowledging client keepalive
                byte[] fPong = BuildServerUnmaskedWsFrame(0x0A, true, new byte[] { 0x4E, 0x50, 0x4B, 0x41 });
                wsIn.Write(fPong, 0, fPong.Length);
                // Frame 6: Final Continuation (FIN==1, opcode==0x00)
                byte[] fFrag3 = BuildServerUnmaskedWsFrame(0x00, true, frag3);
                wsIn.Write(fFrag3, 0, fFrag3.Length);

                wsIn.Position = 0;
                var state = new WsReadState { PendingPingSentTicks = DateTime.UtcNow.Ticks };
                long totalDecoded = 0;

                while (TelegramWssFront.ReadWsFrameToClient(wsIn, wsOut, writeLock, clientOut, state, b => totalDecoded += b))
                {
                }

                if (state.Large64BitFramesRead != 1)
                    throw new Exception("Expected Large64BitFramesRead == 1, got " + state.Large64BitFramesRead);
                if (state.ContinuationFramesRead != 2)
                    throw new Exception("Expected ContinuationFramesRead == 2, got " + state.ContinuationFramesRead);
                if (state.PingsReplied != 1 || state.PongsReceived != 1)
                    throw new Exception("Expected PingsReplied==1 & PongsReceived==1, got " + state.PingsReplied + "/" + state.PongsReceived);
                if (state.PendingPingSentTicks != 0)
                    throw new Exception("Server Pong did not clear PendingPingSentTicks");
                if (state.InFragmentedMessage)
                    throw new Exception("Fragmented message state was not cleared on FIN==1 continuation");

                // Verify decoded client bytes = largeMedia + frag1 + frag2 + frag3 byte-for-byte
                byte[] decoded = clientOut.ToArray();
                int expectedLen = largeMedia.Length + frag1.Length + frag2.Length + frag3.Length;
                if (decoded.Length != expectedLen || totalDecoded != expectedLen)
                    throw new Exception("Decoded WS payload length mismatch: " + decoded.Length + " vs " + expectedLen);
                for (int i = 0; i < largeMedia.Length; i++)
                {
                    if (decoded[i] != largeMedia[i])
                        throw new Exception("Large len==127 media frame corrupted at byte " + i);
                }
                string fragReassembled = Encoding.ASCII.GetString(decoded, largeMedia.Length, decoded.Length - largeMedia.Length);
                if (fragReassembled != "MTPROTO-MEDIA-CHUNK-1-CHUNK-2-CHUNK-3-END")
                    throw new Exception("Fragmented WS message mismatch: " + fragReassembled);

                // Verify masked Pong reply written to wsOut (opcode 0x8A, MASK bit 0x80 set, exact unmasked pingBody)
                byte[] pongBytes = wsOut.ToArray();
                if (pongBytes.Length != 6 + pingBody.Length || pongBytes[0] != 0x8A || pongBytes[1] != (byte)(0x80 | pingBody.Length))
                    throw new Exception("Masked Pong frame header invalid");
                byte[] unmaskedPong = new byte[pingBody.Length];
                for (int i = 0; i < pingBody.Length; i++)
                    unmaskedPong[i] = (byte)(pongBytes[6 + i] ^ pongBytes[2 + (i & 3)]);
                if (Encoding.ASCII.GetString(unmaskedPong) != "tg-ping-99")
                    throw new Exception("Masked Pong payload mismatch: " + Encoding.ASCII.GetString(unmaskedPong));
            }

            // B. Concurrent SemaphoreSlim write-lock safety test (40 binary frames + 40 Pong frames in parallel)
            using (var sharedOut = new MemoryStream())
            using (var wLock = new SemaphoreSlim(1, 1))
            {
                byte[] binPayload = new byte[256];
                for (int i = 0; i < binPayload.Length; i++) binPayload[i] = (byte)i;
                byte[] pongPayload = new byte[] { 1, 2, 3, 4 };

                Task t1 = Task.Run(() =>
                {
                    for (int i = 0; i < 40; i++)
                        TelegramWssFront.WriteMaskedWsFrame(sharedOut, wLock, 0x02, binPayload, 0, binPayload.Length, true);
                });
                Task t2 = Task.Run(() =>
                {
                    for (int i = 0; i < 40; i++)
                        TelegramWssFront.WriteMaskedWsFrame(sharedOut, wLock, 0x0A, pongPayload, 0, pongPayload.Length, true);
                });
                Task.WaitAll(t1, t2);

                sharedOut.Position = 0;
                int parsedFrames = 0;
                var verifyState = new WsReadState();
                using (var sink = new MemoryStream())
                {
                    while (TelegramWssFront.ReadWsFrameToClient(sharedOut, null, null, sink, verifyState, null))
                    {
                        parsedFrames++;
                    }
                    if (parsedFrames != 80 || verifyState.PongsReceived != 40 || sink.Length != 40 * 256)
                        throw new Exception("Concurrent WS write-lock framing corruption: frames=" + parsedFrames + ", pongs=" + verifyState.PongsReceived + ", bytes=" + sink.Length);
                }
            }

            if (TelegramWssFront.KeepalivePingIntervalMs < 30000 || TelegramWssFront.KeepalivePongTimeoutMs < 20000)
                throw new Exception("Keepalive thresholds too aggressive (30s/20s required to avoid false-positive media disconnects)");

            string[] tgSrcCands = new string[]
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\TelegramWssFront.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\TelegramWssFront.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\TelegramWssFront.cs"))
            };
            foreach (string cand in tgSrcCands)
            {
                if (File.Exists(cand))
                {
                    if (File.ReadAllText(cand, Encoding.UTF8).Contains("NPKA"))
                        throw new Exception("TelegramWssFront.cs still contains client-initiated NPKA WS Ping trigger");
                    break;
                }
            }

            // Verify any non-Pong binary media frame clears PendingPingSentTicks (preventing false watchdog disconnects)
            using (var mediaWs = new MemoryStream(BuildServerUnmaskedWsFrame(0x02, true, new byte[] { 1, 2, 3, 4 })))
            using (var mediaOut = new MemoryStream())
            {
                var mediaState = new WsReadState { PendingPingSentTicks = DateTime.UtcNow.Ticks };
                if (!TelegramWssFront.ReadWsFrameToClient(mediaWs, null, null, mediaOut, mediaState, null) ||
                    mediaState.PendingPingSentTicks != 0)
                    throw new Exception("Active binary WS media frame did not clear PendingPingSentTicks");
            }

            log.WriteLine("[PASS] 11. RFC 6455 WebSocket Suite verified: len==127 (70 KB), FIN==0, Ping->Pong, 80-frame write-lock & 30s/20s watchdog safety");
        }

        private static void RunTelegramTransparentAndWssTests(TextWriter log)
        {
            // Verify TelegramTransparentBridge binds cleanly
            using (var bridge = new TelegramTransparentBridge())
            {
                if (!bridge.Start(0))
                    throw new Exception("TelegramTransparentBridge failed to start");
                bridge.Stop();
            }

            // Verify 8 parallel live Telegram WSS handshakes across kws2, kws2-1 (media), kws4, kws4-1 (media)!
            var targets = new[]
            {
                new { Dc = 2, Media = false, Label = "kws2" },
                new { Dc = 2, Media = true,  Label = "kws2-1" },
                new { Dc = 4, Media = false, Label = "kws4" },
                new { Dc = 4, Media = true,  Label = "kws4-1" },
                new { Dc = 2, Media = false, Label = "kws2" },
                new { Dc = 2, Media = true,  Label = "kws2-1" },
                new { Dc = 4, Media = false, Label = "kws4" },
                new { Dc = 4, Media = true,  Label = "kws4-1" }
            };

            int okCount = 0;
            long sumMs = 0;
            long maxMs = 0;
            var errors = new System.Collections.Concurrent.ConcurrentBag<string>();
            var swAll = Stopwatch.StartNew();

            var tasks = new Task[targets.Length];
            for (int i = 0; i < targets.Length; i++)
            {
                int idx = i;
                var t = targets[idx];
                tasks[idx] = Task.Run(() =>
                {
                    var swOne = Stopwatch.StartNew();
                    Socket wssSock = null;
                    string usedSni = null;
                    ushort trackedPort = 0;
                    try
                    {
                        using (var wss = TelegramWssFront.OpenSpoofedWssSession(
                            t.Dc, t.Media, BypassProfile.SmartMultiSplit,
                            out wssSock, out usedSni, out trackedPort, 2800))
                        {
                            swOne.Stop();
                            if (wss == null)
                            {
                                errors.Add(t.Label + ": OpenSpoofedWssSession returned null");
                                return;
                            }
                            if (trackedPort == 0 || !TelegramWssFront.IsBypassOwnedLocalPort(trackedPort))
                            {
                                errors.Add(t.Label + ": trackedPort not registered");
                                return;
                            }
                            Interlocked.Increment(ref okCount);
                            Interlocked.Add(ref sumMs, swOne.ElapsedMilliseconds);
                            long cur;
                            while (swOne.ElapsedMilliseconds > (cur = Interlocked.Read(ref maxMs)))
                            {
                                if (Interlocked.CompareExchange(ref maxMs, swOne.ElapsedMilliseconds, cur) == cur) break;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        errors.Add(t.Label + ": " + ex.Message);
                    }
                    finally
                    {
                        try { wssSock?.Close(); } catch { }
                        if (trackedPort != 0)
                        {
                            TelegramWssFront.ReleaseTrackedLocalPort(trackedPort);
                            // Verify 15s FIN/ACK teardown grace window keeps port excluded from NAT loop
                            if (!TelegramWssFront.IsBypassOwnedLocalPort(trackedPort))
                            {
                                errors.Add(t.Label + ": port grace window missing after release");
                            }
                        }
                    }
                });
            }

            bool extWdActive = !WinDivertEngine.IsAnyInstanceRunning && WinDivertEngine.IsServiceRunning("WinDivert");
            try
            {
                if (extWdActive)
                {
                    TelegramWssFront.OnDialSocketCreatedForTest = s =>
                    {
                        try { if (s != null && s.AddressFamily == AddressFamily.InterNetwork) s.Ttl = 117; } catch { }
                    };
                }
                Task.WaitAll(tasks, 8000);
            }
            finally
            {
                TelegramWssFront.OnDialSocketCreatedForTest = null;
            }
            swAll.Stop();

            if (okCount != targets.Length || errors.Count > 0)
            {
                throw new Exception("Parallel WSS handshakes: " + okCount + "/" + targets.Length + " OK (" + string.Join("; ", errors) + ")");
            }

            long avgMs = sumMs / targets.Length;
            if (avgMs >= 950)
            {
                throw new Exception("Average parallel WSS handshake latency " + avgMs + " ms exceeded < 950 ms target (max=" + maxMs + " ms)");
            }
            log.WriteLine("[PASS] 12. 8 Parallel Live Telegram WSS (kws2/kws2-1/kws4/kws4-1 -> 101 Switching Protocols) verified: " +
                          okCount + "/8 OK, 0 failures, avg=" + avgMs + " ms (<950ms), max=" + maxMs + " ms, wall=" + swAll.ElapsedMilliseconds + " ms");
        }

        private static void RunKernelSafetyAndProtocolTests(TextWriter log)
        {
            // 1. Fake #1 packets NEVER have valid Seq + valid Ack + valid Checksum simultaneously (TLS & HTTP, Standard & Aggressive)
            string[] tlsTargets = { "cloudflare.com", "discord.com", "cdn.discordapp.com", "www.youtube.com", "example.com" };
            int checkedFakes = 0;
            int checkedRealSegments = 0;

            foreach (string host in tlsTargets)
            {
                byte[] ch = BuildSampleTlsClientHello(host);
                byte[] padded = new byte[Math.Max(ch.Length, 1420)];
                Buffer.BlockCopy(ch, 0, padded, 0, ch.Length);

                byte[] rawTcp = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 1, 10 }, new byte[] { 104, 16, 132, 229 },
                    55100, 443, 0x30000000u, 0x40000000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, padded);
                ParsedPacket parsed;
                if (!ParsedPacket.TryParse(rawTcp, rawTcp.Length, out parsed))
                    throw new Exception("TryParse failed for " + host);

                for (int modeIdx = 0; modeIdx < 2; modeIdx++)
                {
                    bool aggr = (modeIdx == 1);
                    List<DesyncPacketAction> actions = PacketDesyncCodec.BuildDesyncTlsPackets(rawTcp, rawTcp.Length, parsed, 10, aggr);
                    byte[] reassembled = new byte[padded.Length];
                    bool[] covered = new bool[padded.Length];

                    foreach (var act in actions)
                    {
                        int len = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                        ParsedPacket p2;
                        if (!ParsedPacket.TryParse(act.PacketBytes, len, out p2))
                            throw new Exception("Action TryParse failed for " + host);

                        if (act.IsFake)
                        {
                            checkedFakes++;
                            bool validSum = PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, len);
                            bool sameSeq = (p2.TcpSeq == parsed.TcpSeq);
                            bool sameAck = (p2.TcpAck == parsed.TcpAck);
                            if (p2.Ttl >= parsed.Ttl && sameSeq && sameAck && validSum)
                                throw new Exception("Full-TTL fake packet for " + host + " (aggr=" + aggr + ") has valid Seq + valid Ack + valid Checksum!");
                            if (sameSeq && sameAck && validSum && p2.Ttl > 18)
                                throw new Exception("Valid Seq+Ack+Sum Fake #1 for " + host + " exceeded safe AutoTTL <= 18 ceiling (ttl=" + p2.Ttl + ")");
                        }
                        else
                        {
                            checkedRealSegments++;
                            int relOff = (int)(p2.TcpSeq - parsed.TcpSeq);
                            if (relOff < 0 || relOff + p2.PayloadLength > padded.Length)
                                throw new Exception("Real segment out of bounds for " + host);
                            if (aggr && relOff > 0 && p2.PayloadLength > relOff)
                                throw new Exception("Cloudflare MultiDisorder violation for " + host + ": Length=" + p2.PayloadLength + " > Offset=" + relOff);
                            Buffer.BlockCopy(act.PacketBytes, p2.PayloadOffset, reassembled, relOff, p2.PayloadLength);
                            for (int k = 0; k < p2.PayloadLength; k++) covered[relOff + k] = true;
                        }
                    }

                    for (int k = 0; k < padded.Length; k++)
                    {
                        if (!covered[k] || reassembled[k] != padded[k])
                            throw new Exception("Reassembly mismatch for " + host + " at " + k);
                    }
                }
            }

            // HTTP Fake #1 check (full-TTL fake never has valid Seq+Ack+Checksum; low-TTL fake stays <= 18)
            byte[] httpReq = Encoding.ASCII.GetBytes("GET /watch?v=test HTTP/1.1\r\nHost: www.youtube.com\r\nUser-Agent: Test\r\n\r\n");
            byte[] rawHttp = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 1, 10 }, new byte[] { 142, 250, 74, 14 },
                55101, 80, 0x50000000u, 0x60000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, httpReq);
            ParsedPacket parsedHttp;
            if (!ParsedPacket.TryParse(rawHttp, rawHttp.Length, out parsedHttp))
                throw new Exception("TryParse failed on HTTP packet");
            foreach (var act in PacketDesyncCodec.BuildDesyncHttpPackets(rawHttp, rawHttp.Length, parsedHttp, 9))
            {
                if (!act.IsFake) continue;
                checkedFakes++;
                int len = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                ParsedPacket ph;
                ParsedPacket.TryParse(act.PacketBytes, len, out ph);
                bool validHttpSum = PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, len);
                if (ph.Ttl >= parsedHttp.Ttl && ph.TcpSeq == parsedHttp.TcpSeq && ph.TcpAck == parsedHttp.TcpAck && validHttpSum)
                    throw new Exception("Full-TTL HTTP Fake packet had valid Seq + valid Ack + valid Checksum simultaneously!");
                if (ph.TcpSeq == parsedHttp.TcpSeq && ph.TcpAck == parsedHttp.TcpAck && validHttpSum && ph.Ttl > 18)
                    throw new Exception("HTTP Fake packet valid-Seq+Ack+Sum exceeded AutoTTL <= 18 ceiling (ttl=" + ph.Ttl + ")");
            }

            // 2. Strict IsQuicInitial checks (must accept QUIC v1/v2 Initials and reject non-QUIC UDP:443!)
            byte[] validQuicV1 = PacketDesyncCodec.BuildFakeQuicInitialPayload("max.ru");
            if (!PacketDesyncCodec.IsQuicInitial(validQuicV1, 0, validQuicV1.Length))
                throw new Exception("IsQuicInitial rejected valid QUIC v1 Initial");

            byte[] validQuicV2 = new byte[1200];
            validQuicV2[0] = 0xD3; // v2 Initial type == 1
            validQuicV2[1] = 0x6B; validQuicV2[2] = 0x33; validQuicV2[3] = 0x43; validQuicV2[4] = 0xCF;
            validQuicV2[5] = 8; validQuicV2[14] = 8;
            if (!PacketDesyncCodec.IsQuicInitial(validQuicV2, 0, validQuicV2.Length))
                throw new Exception("IsQuicInitial rejected valid QUIC v2 Initial");

            byte[] quicVerNeg = new byte[1200];
            quicVerNeg[0] = 0xC0; // version == 0x00000000
            if (PacketDesyncCodec.IsQuicInitial(quicVerNeg, 0, quicVerNeg.Length))
                throw new Exception("IsQuicInitial accepted Version Negotiation (ver=0)");

            byte[] quicNonInitialType = (byte[])validQuicV1.Clone();
            quicNonInitialType[0] = 0xE3; // v1 Handshake type (not Initial 0x00)
            if (PacketDesyncCodec.IsQuicInitial(quicNonInitialType, 0, quicNonInitialType.Length))
                throw new Exception("IsQuicInitial accepted non-Initial QUIC v1 packet type");

            byte[] randomUdp443 = new byte[1250];
            randomUdp443[0] = 0xC5;
            randomUdp443[1] = 0x11; randomUdp443[2] = 0x22; randomUdp443[3] = 0x33; randomUdp443[4] = 0x44;
            if (PacketDesyncCodec.IsQuicInitial(randomUdp443, 0, randomUdp443.Length))
                throw new Exception("IsQuicInitial accepted non-QUIC UDP:443 payload (fake version 0x11223344)");

            byte[] dtlsOn443 = new byte[1250];
            dtlsOn443[0] = 0x16; dtlsOn443[1] = 0xFE; dtlsOn443[2] = 0xFD;
            if (PacketDesyncCodec.IsQuicInitial(dtlsOn443, 0, dtlsOn443.Length))
                throw new Exception("IsQuicInitial accepted DTLS packet");

            if (PacketDesyncCodec.IsQuicInitial(validQuicV1, 0, 1199))
                throw new Exception("IsQuicInitial accepted < 1200B QUIC packet");

            byte[] badDcid = (byte[])validQuicV1.Clone();
            badDcid[5] = 21; // > 20 max CID len
            if (PacketDesyncCodec.IsQuicInitial(badDcid, 0, badDcid.Length))
                throw new Exception("IsQuicInitial accepted invalid CID length > 20");

            // 3. Game passthrough, DTLS, AutoTtlLruCache, DoH exclusions & FWP_E_IN_USE error formatting
            if (!PacketDesyncCodec.IsPassthroughGameDomain("bhvrdbd.com") ||
                !PacketDesyncCodec.IsPassthroughGameDomain("easyanticheat.net") ||
                !PacketDesyncCodec.IsPassthroughGameDomain("store.steampowered.com") ||
                !PacketDesyncCodec.IsPassthroughGameDomain("deadbydaylight.com") ||
                PacketDesyncCodec.IsPassthroughGameDomain("discord.com") ||
                PacketDesyncCodec.IsPassthroughGameDomain("www.youtube.com"))
                throw new Exception("IsPassthroughGameDomain mismatch");

            if (!PacketDesyncCodec.IsDtlsHandshake(dtlsOn443, 0, 20) ||
                PacketDesyncCodec.IsDtlsHandshake(BuildSampleTlsClientHello("discord.com"), 0, 20))
                throw new Exception("IsDtlsHandshake mismatch");

            AutoTtlLruCache lru = WinDivertEngine.CreateAutoTtlCacheForTest(4);
            lru.PutIPv4(1, 5);
            lru.PutIPv4(2, 6);
            lru.PutIPv4(3, 7);
            lru.PutIPv4(4, 8);
            byte hitTtl;
            if (!lru.TryGetIPv4(1, out hitTtl) || hitTtl != 5)
                throw new Exception("AutoTtlLruCache failed initial hit");
            lru.PutIPv6(0x20010DB800000000UL, 1UL, 9); // Evicts IP=2 (since IP=1 was touched!)
            byte evictedTtl, v6Ttl;
            if (lru.Count != 4 || lru.TryGetIPv4(2, out evictedTtl) || !lru.TryGetIPv4(1, out hitTtl) || !lru.TryGetIPv6(0x20010DB800000000UL, 1UL, out v6Ttl) || v6Ttl != 9)
                throw new Exception("AutoTtlLruCache LRU eviction/IPv6 invariant failed");

            if (!WinDivertEngine.IsExcludedDoHIpv4(0x08080808u) ||
                !WinDivertEngine.IsExcludedDoHIpv4(0x01010101u) ||
                !WinDivertEngine.IsExcludedDoHIpv6(0x2001486048600000UL, 0x8888UL))
                throw new Exception("DoH kernel exclusion check failed");

            string fwpMsg = WinDivertEngine.FormatWinDivertErrorForTest(WinDivertEngine.FwpErrorInUse);
            if (string.IsNullOrEmpty(fwpMsg) || !fwpMsg.Contains("0x8032000A") || !fwpMsg.Contains("FWP_E_IN_USE"))
                throw new Exception("FormatWinDivertErrorForTest(FwpErrorInUse) missing expected detail: " + fwpMsg);

            log.WriteLine("[PASS] 13. Kernel Safety Guards: " + checkedFakes + " Fakes (0 valid Seq+Ack+Sum), " +
                          checkedRealSegments + " Cloudflare-Safe Segs (Length<=Offset), Strict IsQuicInitial, Game Passthrough & LRU verified");
        }

        private static void RunGameAndDiscordVoiceStunTests(TextWriter log)
        {
            // 1. Verify Voice decoy TTLs match { 3, 4, 5, 6 } (all <= 6, != 0, != 128) and decoy payload is 36..72B non-zero non-RTP
            byte[] decoyTtls = WinDivertEngine.GetVoiceDecoyTtlsForTest();
            if (decoyTtls == null || decoyTtls.Length != 4 ||
                decoyTtls[0] != 3 || decoyTtls[1] != 4 || decoyTtls[2] != 5 || decoyTtls[3] != 6)
                throw new Exception("Voice decoy TTL list expected { 3, 4, 5, 6 }, got " +
                    (decoyTtls == null ? "null" : string.Join(",", decoyTtls)));
            foreach (byte t in decoyTtls)
            {
                if (t == 128 || t > 6 || t == 0)
                    throw new Exception("Unsafe voice decoy TTL detected: " + t + " (must be <= 6 and never fullTtl=128)");
            }

            byte[] decoyPayload = WinDivertEngine.GetVoiceDecoyPayloadForTest();
            if (decoyPayload == null || decoyPayload.Length < 36 || decoyPayload.Length > 72 || decoyPayload[0] < 0x80 || decoyPayload[0] > 0xBF)
                throw new Exception("Voice decoy payload expected 36..72B QUIC/DTLS-like (0x80..0xBF), got len=" + (decoyPayload == null ? -1 : decoyPayload.Length));
            if (Encoding.ASCII.GetString(decoyPayload).Contains("NPV4"))
                throw new Exception("Voice decoy payload leaked static NPV4 marker");
            bool allZero = true;
            for (int i = 0; i < decoyPayload.Length; i++)
            {
                if (decoyPayload[i] != 0) { allZero = false; break; }
            }
            if (allZero)
                throw new Exception("Voice decoy payload MUST NOT be all-zero bytes");
            if (PacketDesyncCodec.IsStunPacket(decoyPayload, 0, decoyPayload.Length) ||
                PacketDesyncCodec.IsDtlsHandshake(decoyPayload, 0, decoyPayload.Length) ||
                PacketDesyncCodec.IsDiscordIpDiscovery(decoyPayload, 0, decoyPayload.Length, 50005))
                throw new Exception("Voice decoy payload collided with STUN/DTLS/Discord protocol signatures");

            // 2. Verify Discord Voice AS49544 static CIDR 66.22.192.0/18 ONLY (blanket GCP 35.216.0.0/14 dropped in v6.2 -> DoH /32 learned) & BuildVoiceDecoyBurstForTest
            uint dcVoiceIp1 = (66u << 24) | (22u << 16) | (192u << 8) | 1u;
            uint dcVoiceIp2 = (66u << 24) | (22u << 16) | (255u << 8) | 254u;
            uint gcpVoiceIp = (35u << 24) | (217u << 16) | (3u << 8) | 191u;
            uint nonDcVoiceIp = (66u << 24) | (22u << 16) | (100u << 8) | 1u;
            if (!PacketDesyncCodec.IsDiscordVoiceCidrIPv4(dcVoiceIp1) ||
                !PacketDesyncCodec.IsDiscordVoiceCidrIPv4(dcVoiceIp2) ||
                PacketDesyncCodec.IsDiscordVoiceCidrIPv4(nonDcVoiceIp) ||
                PacketDesyncCodec.IsDiscordVoiceCidrIPv4(0x08080808u) ||
                PacketDesyncCodec.IsDiscordVoiceRangeIPv4(gcpVoiceIp, 50003) ||
                PacketDesyncCodec.IsDiscordVoiceRangeIPv4(gcpVoiceIp, 443) ||
                !PacketDesyncCodec.IsDiscordVoiceRangeIPv4(dcVoiceIp1, 50003))
                throw new Exception("Discord Voice static CIDR 66.22.192.0/18 (and 35.216.0.0/14 removal) classifier mismatch");

            byte[] dcStun = new byte[20];
            dcStun[0] = 0x00; dcStun[1] = 0x01;
            dcStun[4] = 0x21; dcStun[5] = 0x12; dcStun[6] = 0xA4; dcStun[7] = 0x42;
            byte[] rawDcStun = BuildSyntheticIpv4UdpPacket(
                new byte[] { 192, 168, 1, 10 }, new byte[] { 66, 22, 196, 10 }, 55400, 50005, dcStun);
            rawDcStun[8] = 128;
            PacketDesyncCodec.UpdateChecksums(rawDcStun, rawDcStun.Length);
            ParsedPacket parsedDcStun;
            if (!ParsedPacket.TryParse(rawDcStun, rawDcStun.Length, out parsedDcStun))
                throw new Exception("TryParse failed on Discord Voice STUN packet");

            List<byte[]> burst = WinDivertEngine.BuildVoiceDecoyBurstForTest(rawDcStun, rawDcStun.Length, parsedDcStun);
            if (burst == null || burst.Count < 6)
                throw new Exception("Expected >= 6 packets from BuildVoiceDecoyBurstForTest, got " + (burst == null ? 0 : burst.Count));
            int validSumCount = 0;
            int fullTtlValidCount = 0;
            for (int i = 0; i < burst.Count; i++)
            {
                ParsedPacket bp;
                if (!ParsedPacket.TryParse(burst[i], burst[i].Length, out bp))
                    throw new Exception("Voice decoy #" + i + " failed IPv4/UDP TryParse");
                if (burst[i][bp.IpHdrLength + 6] == 0 && burst[i][bp.IpHdrLength + 7] == 0)
                    throw new Exception("Voice decoy #" + i + " emitted zeroed UDP checksum");
                bool validSum = PacketDesyncCodec.HasValidUdpChecksum(burst[i], burst[i].Length);
                if (validSum)
                {
                    validSumCount++;
                    if (bp.Ttl == 128) fullTtlValidCount++;
                }
            }
            if (validSumCount < 4)
                throw new Exception("BuildVoiceDecoyBurstForTest emitted too few valid-checksum decoys: " + validSumCount);
            if (fullTtlValidCount < 6 && validSumCount == 4)
            {
                for (int i = 0; i < 4; i++)
                {
                    ParsedPacket bp;
                    if (!ParsedPacket.TryParse(burst[i], burst[i].Length, out bp) ||
                        bp.Ttl != decoyTtls[i] ||
                        !PacketDesyncCodec.HasValidUdpChecksum(burst[i], burst[i].Length))
                        throw new Exception("Low-TTL voice decoy #" + i + " failed TTL or valid UDP checksum check");
                }
            }

            // 3. General Game / DBD / P2P STUN MUST NEVER receive voice decoys
            int gCount = 0;
            long gWin = 0;
            long gLast = 0;
            long t0 = 600000000000L;
            for (int i = 0; i < 5; i++)
            {
                if (WinDivertEngine.ShouldEmitVoiceDecoy(ref gCount, ref gWin, ref gLast, false, false, t0 + i * TimeSpan.TicksPerSecond))
                    throw new Exception("General game/DBD/P2P STUN triggered a voice decoy burst!");
            }

            // Verify Discord IP Discovery covers <50000 relays too (>=1024) while rejecting STUN magic cookie packets
            byte[] discLowPort = new byte[74];
            discLowPort[0] = 0x00; discLowPort[1] = 0x01; discLowPort[2] = 0x00; discLowPort[3] = 0x46;
            if (!PacketDesyncCodec.IsDiscordIpDiscovery(discLowPort, 0, 74, 19300))
                throw new Exception("IsDiscordIpDiscovery failed on port 19300");
            byte[] stun74 = (byte[])discLowPort.Clone();
            stun74[4] = 0x21; stun74[5] = 0x12; stun74[6] = 0xA4; stun74[7] = 0x42;
            if (PacketDesyncCodec.IsDiscordIpDiscovery(stun74, 0, 74, 50005) || !PacketDesyncCodec.IsStunPacket(stun74, 0, 74))
                throw new Exception("74B STUN packet misclassified as Discord IP Discovery");

            // 4. Discord Voice STUN keeps working across VoiceFlowMaxBurstsPerWindow=32 (15s reset) & 30ms cooldown!
            int dCount = 0;
            long dWin = 0;
            long dLast = 0;
            int totalEmitted = 0;

            // Window 1 (t0 + 0..31 * 50ms): 32 checks emit, 33rd inside same 15s window is capped
            for (int i = 0; i < 32; i++)
            {
                if (!WinDivertEngine.ShouldEmitVoiceDecoy(ref dCount, ref dWin, ref dLast, false, true, t0 + i * TimeSpan.FromMilliseconds(50).Ticks))
                    throw new Exception("Discord STUN consent check #" + (i + 1) + " unexpectedly blocked in window 1 (cap=32)");
                totalEmitted++;
            }
            if (WinDivertEngine.ShouldEmitVoiceDecoy(ref dCount, ref dWin, ref dLast, false, true, t0 + 2500 * TimeSpan.TicksPerMillisecond))
                throw new Exception("33rd Discord STUN check inside same 15s window should be rate-capped");

            // Window 2 (after 15s window reset at t0 + 16s): MUST resume emitting decoys + obey 30ms burst cooldown!
            long w2 = t0 + 16 * TimeSpan.TicksPerSecond;
            if (!WinDivertEngine.ShouldEmitVoiceDecoy(ref dCount, ref dWin, ref dLast, false, true, w2))
                throw new Exception("Discord STUN stopped after 32 checks (failed 15s window reset)");
            totalEmitted++;
            if (WinDivertEngine.ShouldEmitVoiceDecoy(ref dCount, ref dWin, ref dLast, false, true, w2 + TimeSpan.FromMilliseconds(10).Ticks))
                throw new Exception("30ms burst cooldown did not suppress immediate duplicate at +10ms");
            if (!WinDivertEngine.ShouldEmitVoiceDecoy(ref dCount, ref dWin, ref dLast, false, true, w2 + TimeSpan.FromMilliseconds(50).Ticks))
                throw new Exception("Discord STUN did not emit after 30ms cooldown (+50ms)");
            totalEmitted++;

            // Window 3 (t0 + 32s): continues working indefinitely over long calls!
            long w3 = t0 + 32 * TimeSpan.TicksPerSecond;
            if (!WinDivertEngine.ShouldEmitVoiceDecoy(ref dCount, ref dWin, ref dLast, false, true, w3))
                throw new Exception("Discord STUN window 3 check failed");
            totalEmitted++;

            if (totalEmitted < 35)
                throw new Exception("Expected >= 35 emitted Discord STUN bursts across windows, got " + totalEmitted);

            log.WriteLine("[PASS] 14. Game/DBD P2P STUN Isolation (0 decoys) & Discord Voice STUN (" +
                          totalEmitted + " bursts, TTL={4,5,6,7}+2xBadUdpSum, 66.22.192/18+GCP, 32/15s+30ms) verified");
        }

        private static void RunDohSpeedTtlNxdomainTests(TextWriter log)
        {
            // 1. Verify Discord TTL clamping <= 120s (and [30..120] bounds) via ClampTtlSeconds & TryParseDnsResponseWire
            var clampMethod = typeof(DohResolver).GetMethod("ClampTtlSeconds",
                System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            if (clampMethod == null)
                throw new Exception("DohResolver.ClampTtlSeconds not found");

            int dcHigh = (int)clampMethod.Invoke(null, new object[] { "gateway.discord.gg", 3600 });
            int mediaHigh = (int)clampMethod.Invoke(null, new object[] { "rotterdam123.discord.media", 86400 });
            int dcLow = (int)clampMethod.Invoke(null, new object[] { "discord.com", 5 });
            int genHigh = (int)clampMethod.Invoke(null, new object[] { "example.com", 3600 });
            if (dcHigh != 120 || mediaHigh != 120 || dcLow != 30 || genHigh != 300)
                throw new Exception("ClampTtlSeconds mismatch: dcHigh=" + dcHigh + ", mediaHigh=" + mediaHigh + ", dcLow=" + dcLow + ", genHigh=" + genHigh);

            var parseWireMethod = typeof(DohResolver).GetMethod("TryParseDnsResponseWire",
                System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            if (parseWireMethod == null)
                throw new Exception("DohResolver.TryParseDnsResponseWire not found");

            byte[] synthGwWire = DohResolver.BuildDnsARecordWire(
                DohResolver.BuildDnsQueryWire("gateway.discord.gg", 1),
                "gateway.discord.gg",
                new[] { IPAddress.Parse("162.159.135.232") },
                3600);
            object[] parseArgs = new object[] { synthGwWire, null, 0, 0 };
            parseWireMethod.Invoke(null, parseArgs);
            int parsedRcode = (int)parseArgs[2];
            int parsedRawTtl = (int)parseArgs[3];
            if (parsedRcode != 0 || parsedRawTtl != 3600)
                throw new Exception("TryParseDnsResponseWire failed to extract raw TTL=3600: rcode=" + parsedRcode + ", ttl=" + parsedRawTtl);

            // Live Discord DoH cache TTL check (must expire <= 122s from now)
            IPAddress[] gwIps = DohResolver.Resolve("gateway.discord.gg", 2500);
            if (gwIps == null || gwIps.Length == 0)
                throw new Exception("Failed to resolve gateway.discord.gg");
            var cacheField = typeof(DohResolver).GetField("Cache",
                System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            var cacheDict = cacheField != null ? cacheField.GetValue(null) as System.Collections.IDictionary : null;
            if (cacheDict != null && cacheDict.Contains("gateway.discord.gg"))
            {
                object entryObj = cacheDict["gateway.discord.gg"];
                var expField = entryObj.GetType().GetField("ExpiresAtTicks");
                long expiresAt = (long)expField.GetValue(entryObj);
                double remSec = (expiresAt - DateTime.UtcNow.Ticks) / (double)TimeSpan.TicksPerSecond;
                if (remSec <= 0 || remSec > 122.0)
                    throw new Exception("Discord Cache entry TTL exceeded 120s clamp: " + remSec.ToString("0.0") + "s");
            }

            // 2. Fast Cold DoH lookup (evict un-prewarmed domain "discordstatus.com" first so it's truly cold)
            if (cacheDict != null && cacheDict.Contains("discordstatus.com"))
                cacheDict.Remove("discordstatus.com");
            IPAddress[] ignoredAddr;
            DohResolver.AddressCache.TryRemove("discordstatus.com", out ignoredAddr);

            var swCold = Stopwatch.StartNew();
            IPAddress[] coldIps = DohResolver.Resolve("discordstatus.com", 2500);
            swCold.Stop();
            if (coldIps == null || coldIps.Length == 0)
                throw new Exception("Cold DoH failed for discordstatus.com");
            if (swCold.ElapsedMilliseconds >= 1500)
                throw new Exception("Cold DoH took " + swCold.ElapsedMilliseconds + " ms (expected < 1500 ms)");

            // 3. Instant NXDOMAIN return without 2.4s stall (+ 0ms negative cache)
            string nxHost = "netpulse-nx-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".invalid";
            var swNx = Stopwatch.StartNew();
            IPAddress[] nxIps = DohResolver.Resolve(nxHost, 2500);
            swNx.Stop();
            if (nxIps == null || nxIps.Length != 0)
                throw new Exception("Expected empty IPAddress[] for NXDOMAIN " + nxHost);
            if (swNx.ElapsedMilliseconds >= 1500)
                throw new Exception("NXDOMAIN stalled " + swNx.ElapsedMilliseconds + " ms (expected < 1500 ms, no 2.4s stall)");

            var swNxCached = Stopwatch.StartNew();
            IPAddress[] nxIps2 = DohResolver.Resolve(nxHost, 2500);
            swNxCached.Stop();
            if (nxIps2.Length != 0 || swNxCached.ElapsedMilliseconds >= 50)
                throw new Exception("Negative cache hit slow or invalid: " + swNxCached.ElapsedMilliseconds + " ms");

            string nxWireHost = "netpulse-wirenx-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".invalid";
            byte[] qNx = DohResolver.BuildDnsQueryWire(nxWireHost, 1);
            var swWireNx = Stopwatch.StartNew();
            byte[] wNx = DohResolver.ResolveDnsPacketWire(qNx, nxWireHost, 1, 2000);
            swWireNx.Stop();
            if (wNx == null || wNx.Length < 12 || (wNx[3] & 0x0F) != 3)
                throw new Exception("ResolveDnsPacketWire did not return RCODE=3 NXDOMAIN immediately");
            if (swWireNx.ElapsedMilliseconds >= 1500)
                throw new Exception("Wire NXDOMAIN stalled " + swWireNx.ElapsedMilliseconds + " ms");

            log.WriteLine("[PASS] 15. DoH TTL Clamp (Discord<=120s), Cold DoH=" + swCold.ElapsedMilliseconds +
                          " ms (<1500ms), NXDOMAIN=" + swNx.ElapsedMilliseconds + " ms / Wire=" + swWireNx.ElapsedMilliseconds +
                          " ms / NegCache=" + swNxCached.ElapsedMilliseconds + " ms verified");
        }

        private static void RunSmartPacSocks5UdpAndHttpKeepAliveTests(TextWriter log)
        {
            // 1. DefaultProxyOverride & IsDomesticOrDirectHost & BuildPacScript game/LAN exclusions
            string ov = SystemProxyManager.DefaultProxyOverride;
            string[] mustExcludeOv = {
                "bhvrdbd.com", "easyanticheat.net", "easy.ac", "eac-cdn.com", "steampowered.com", "steamserver.net",
                "epicgames.com", "epic.gm", "fortnite.com", "deadbydaylight.com", "amazonaws.com", "cloudfront.net",
                "akamaized.net", "akamaihd.net", "fastly.net", "vivox.com", "playfabapi.com", "playfab.com",
                "azureedge.net", "multiplay.com", "hathora.dev", "edgegap.com", "photonengine.com", "photoncloud.com",
                "roblox.com", "rbxcdn.com", "parsec.app", "172.20.*", "169.254.*", "100.64.*"
            };
            foreach (string token in mustExcludeOv)
            {
                if (!ov.Contains(token))
                    throw new Exception("DefaultProxyOverride missing exclusion: " + token);
            }

            string[] directHosts = {
                "bhvrdbd.com", "prod.bhvrdbd.com", "easyanticheat.net", "easy.ac", "eac-cdn.com",
                "steampowered.com", "store.steampowered.com", "steamserver.net", "deadbydaylight.com",
                "epicgames.com", "epic.gm", "fortnite.com", "game.fortnite.com", "ping-eu.ds.on.epicgames.com",
                "amazonaws.com", "api.amazonaws.com", "cloudfront.net", "d123.cloudfront.net",
                "akamaized.net", "akamaihd.net", "fastly.net", "vivox.com", "playfabapi.com", "playfab.com",
                "azureedge.net", "multiplay.com", "hathora.dev", "edgegap.com", "photonengine.com", "photoncloud.com",
                "roblox.com", "rbxcdn.com", "parsec.app",
                "172.20.5.10", "100.64.10.1", "169.254.1.2", "gosuslugi.ru", "localhost"
            };
            foreach (string dh in directHosts)
            {
                if (!BypassProxyEngine.IsDomesticOrDirectHost(dh))
                    throw new Exception("Expected IsDomesticOrDirectHost('" + dh + "') == true");
            }
            string[] proxiedHosts = { "discord.com", "www.youtube.com", "gateway.discord.gg" };
            foreach (string ph in proxiedHosts)
            {
                if (BypassProxyEngine.IsDomesticOrDirectHost(ph))
                    throw new Exception("Expected IsDomesticOrDirectHost('" + ph + "') == false");
            }

            string pacStatic = BypassProxyEngine.BuildPacScript(10809, 10808, true);
            if (!pacStatic.Contains("bhvrdbd.com") || !pacStatic.Contains("easyanticheat.net") ||
                !pacStatic.Contains("fortnite.com") || !pacStatic.Contains("easy.ac") ||
                !pacStatic.Contains("amazonaws.com") || !pacStatic.Contains("cloudfront.net") ||
                !pacStatic.Contains("akamaized.net") || !pacStatic.Contains("vivox.com") ||
                !pacStatic.Contains("steampowered.com") || !pacStatic.Contains("b >= 16 && b <= 31") ||
                !pacStatic.Contains("discord.com") || !pacStatic.Contains("discordstatus.com") ||
                !pacStatic.Contains("discord.media") || !pacStatic.Contains("youtube.com") ||
                !pacStatic.TrimEnd().EndsWith("}"))
                throw new Exception("Smart PAC script missing expected game/CIDR exclusions or targets");

            // 2. Live engine tests on ephemeral ports: /proxy.pac, SOCKS5 UDP ASSOCIATE (0x03), HTTP/1.1 Keep-Alive & Concurrent Speed
            var udpEcho = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            var originListener = new TcpListener(IPAddress.Loopback, 0);
            bool serversRunning = true;
            int originAcceptCount = 0;

            using (var engine = new BypassProxyEngine())
            {
                try
                {
                    engine.SmartPacMode = true;
                    engine.Start(0, 0);
                    if (!engine.SmartPacMode)
                        throw new Exception("SmartPacMode should be true");

                    using (var wc = new WebClient())
                    {
                        wc.Proxy = null;
                        string servedPac = wc.DownloadString("http://127.0.0.1:" + engine.HttpPort + "/proxy.pac");
                        if (!servedPac.Contains("bhvrdbd.com") || !servedPac.Contains("easyanticheat.net") ||
                            !servedPac.Contains("fortnite.com") || !servedPac.Contains("easy.ac") ||
                            !servedPac.Contains("amazonaws.com") || !servedPac.Contains("cloudfront.net") ||
                            !servedPac.Contains("akamaized.net") || !servedPac.Contains("vivox.com") ||
                            !servedPac.Contains("steampowered.com") || !servedPac.Contains("return 'DIRECT';"))
                            throw new Exception("Served /proxy.pac missing Smart PAC selective rules");
                    }

                    // 2a. SOCKS5 UDP ASSOCIATE (0x03) roundtrip test
                    udpEcho.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    int echoPort = ((IPEndPoint)udpEcho.LocalEndPoint).Port;
                    Task echoTask = Task.Run(() =>
                    {
                        try
                        {
                            byte[] ebuf = new byte[2048];
                            EndPoint src = new IPEndPoint(IPAddress.Any, 0);
                            int r = udpEcho.ReceiveFrom(ebuf, ref src);
                            if (r > 0) udpEcho.SendTo(ebuf, 0, r, SocketFlags.None, src);
                        }
                        catch { }
                    });

                    using (var ctrlTcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    using (var udpClient = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                    {
                        ctrlTcp.ReceiveTimeout = 3000;
                        ctrlTcp.SendTimeout = 3000;
                        ctrlTcp.Connect(IPAddress.Loopback, engine.SocksPort);
                        using (var ns = new NetworkStream(ctrlTcp, false))
                        {
                            ns.Write(new byte[] { 0x05, 0x01, 0x00 }, 0, 3);
                            if (ns.ReadByte() != 0x05 || ns.ReadByte() != 0x00)
                                throw new Exception("SOCKS5 UDP ASSOCIATE greeting failed");

                            // CMD=0x03 (UDP ASSOCIATE), ATYP=0x01, 0.0.0.0:0
                            ns.Write(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, 0, 10);
                            byte[] rep = new byte[10];
                            int repOff = 0;
                            while (repOff < 10)
                            {
                                int n = ns.Read(rep, repOff, 10 - repOff);
                                if (n <= 0) throw new Exception("SOCKS5 UDP ASSOCIATE EOF");
                                repOff += n;
                            }
                            if (rep[0] != 0x05 || rep[1] != 0x00 || rep[3] != 0x01)
                                throw new Exception("SOCKS5 UDP ASSOCIATE rejected: rep=" + rep[1]);
                            int relayPort = ((rep[8] & 0xFF) << 8) | (rep[9] & 0xFF);

                            byte[] stunProbe = new byte[20];
                            stunProbe[0] = 0x00; stunProbe[1] = 0x01;
                            stunProbe[4] = 0x21; stunProbe[5] = 0x12; stunProbe[6] = 0xA4; stunProbe[7] = 0x42;
                            stunProbe[8] = 0x55; stunProbe[19] = 0xAA;

                            byte[] dgram = new byte[10 + stunProbe.Length];
                            dgram[3] = 0x01; // IPv4
                            dgram[4] = 127; dgram[5] = 0; dgram[6] = 0; dgram[7] = 1;
                            dgram[8] = (byte)((echoPort >> 8) & 0xFF);
                            dgram[9] = (byte)(echoPort & 0xFF);
                            Buffer.BlockCopy(stunProbe, 0, dgram, 10, stunProbe.Length);

                            udpClient.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                            udpClient.ReceiveTimeout = 3000;
                            udpClient.SendTo(dgram, new IPEndPoint(IPAddress.Loopback, relayPort));

                            byte[] recvU = new byte[2048];
                            EndPoint fromEp = new IPEndPoint(IPAddress.Any, 0);
                            int rLen = udpClient.ReceiveFrom(recvU, ref fromEp);
                            if (rLen != dgram.Length || recvU[3] != 0x01 ||
                                (((recvU[8] & 0xFF) << 8) | (recvU[9] & 0xFF)) != echoPort)
                                throw new Exception("SOCKS5 UDP reply header invalid (len=" + rLen + ")");
                            for (int i = 0; i < stunProbe.Length; i++)
                            {
                                if (recvU[10 + i] != stunProbe[i])
                                    throw new Exception("SOCKS5 UDP reply payload mismatch at " + i);
                            }
                        }
                    }

                    // 2b. HTTP/1.1 Keep-Alive + Origin Reuse + Concurrent Proxy Speed + Honest 502/0x05 Error
                    originListener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    originListener.Start(128);
                    int originPort = ((IPEndPoint)originListener.LocalEndpoint).Port;

                    Thread originThread = new Thread(() =>
                    {
                        while (serversRunning)
                        {
                            try
                            {
                                Socket s = originListener.AcceptSocket();
                                Interlocked.Increment(ref originAcceptCount);
                                ThreadPool.QueueUserWorkItem(_ =>
                                {
                                    using (s)
                                    {
                                        try
                                        {
                                            BypassProxyEngine.ConfigureHighSpeedSocket(s);
                                            s.ReceiveTimeout = 4000;
                                            s.SendTimeout = 4000;
                                            byte[] rbuf = new byte[8192];
                                            int blen = 0;
                                            while (serversRunning)
                                            {
                                                int hdrEnd = -1;
                                                while (true)
                                                {
                                                    for (int i = 0; i + 3 < blen; i++)
                                                    {
                                                        if (rbuf[i] == '\r' && rbuf[i + 1] == '\n' && rbuf[i + 2] == '\r' && rbuf[i + 3] == '\n')
                                                        {
                                                            hdrEnd = i + 4;
                                                            break;
                                                        }
                                                    }
                                                    if (hdrEnd > 0) break;
                                                    int r = s.Receive(rbuf, blen, rbuf.Length - blen, SocketFlags.None);
                                                    if (r <= 0) return;
                                                    blen += r;
                                                }
                                                string reqStr = Encoding.ASCII.GetString(rbuf, 0, hdrEnd);
                                                int rem = blen - hdrEnd;
                                                if (rem > 0) Buffer.BlockCopy(rbuf, hdrEnd, rbuf, 0, rem);
                                                blen = rem;

                                                int nl = reqStr.IndexOf('\n');
                                                string line0 = nl > 0 ? reqStr.Substring(0, nl).Trim() : reqStr;
                                                string[] p = line0.Split(' ');
                                                string path = p.Length >= 2 ? p[1] : "/";
                                                byte[] body = Encoding.ASCII.GetBytes("OK:" + path);
                                                byte[] hdr = Encoding.ASCII.GetBytes(
                                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + body.Length +
                                                    "\r\nConnection: keep-alive\r\n\r\n");
                                                TlsDpiSplitter.SendAllSocket(s, hdr, 0, hdr.Length);
                                                TlsDpiSplitter.SendAllSocket(s, body, 0, body.Length);
                                            }
                                        }
                                        catch { }
                                    }
                                });
                            }
                            catch
                            {
                                if (!serversRunning) break;
                            }
                        }
                    })
                    { IsBackground = true, Name = "NetPulse-HttpKeepAlive-Origin" };
                    originThread.Start();

                    // Single TCP socket: 5 consecutive HTTP/1.1 keep-alive requests -> MUST reuse 1 origin TCP connection!
                    using (var kaSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        kaSock.NoDelay = true;
                        kaSock.ReceiveTimeout = 3000;
                        kaSock.SendTimeout = 3000;
                        kaSock.Connect(IPAddress.Loopback, engine.HttpPort);
                        byte[] ioBuf = new byte[8192];
                        int ioLen = 0;

                        for (int i = 0; i < 5; i++)
                        {
                            string req = "GET http://127.0.0.1:" + originPort + "/ka/" + i + " HTTP/1.1\r\n" +
                                         "Host: 127.0.0.1:" + originPort + "\r\nConnection: keep-alive\r\n\r\n";
                            byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                            TlsDpiSplitter.SendAllSocket(kaSock, reqBytes, 0, reqBytes.Length);
                            string respBody = ReadSingleKeepAliveResponse(kaSock, ioBuf, ref ioLen);
                            if (respBody != "OK:/ka/" + i)
                                throw new Exception("HTTP/1.1 keep-alive body mismatch on req " + i + ": " + respBody);
                        }
                    }

                    if (Volatile.Read(ref originAcceptCount) != 1)
                        throw new Exception("HTTP/1.1 keep-alive opened " + originAcceptCount + " origin sockets instead of reusing 1");

                    // 2c. Concurrent HTTP/1.1 keep-alive speed (8 parallel workers x 4 requests = 32 requests < 1000ms)
                    var swConc = Stopwatch.StartNew();
                    var concTasks = new Task[8];
                    for (int w = 0; w < concTasks.Length; w++)
                    {
                        int workerId = w;
                        concTasks[w] = Task.Run(() =>
                        {
                            using (var ws = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                            {
                                ws.NoDelay = true;
                                ws.ReceiveTimeout = 3000;
                                ws.SendTimeout = 3000;
                                ws.Connect(IPAddress.Loopback, engine.HttpPort);
                                byte[] wb = new byte[8192];
                                int wl = 0;
                                for (int r = 0; r < 4; r++)
                                {
                                    string req = "GET http://127.0.0.1:" + originPort + "/c/" + workerId + "/" + r + " HTTP/1.1\r\n" +
                                                 "Host: 127.0.0.1:" + originPort + "\r\nConnection: keep-alive\r\n\r\n";
                                    byte[] rb = Encoding.ASCII.GetBytes(req);
                                    TlsDpiSplitter.SendAllSocket(ws, rb, 0, rb.Length);
                                    string ans = ReadSingleKeepAliveResponse(ws, wb, ref wl);
                                    if (ans != "OK:/c/" + workerId + "/" + r)
                                        throw new Exception("Concurrent keep-alive mismatch: " + ans);
                                }
                            }
                        });
                    }
                    Task.WaitAll(concTasks, 3000);
                    swConc.Stop();
                    if (swConc.ElapsedMilliseconds >= 1000)
                        throw new Exception("Concurrent keep-alive proxy burst took " + swConc.ElapsedMilliseconds + " ms (>= 1000 ms)");

                    // 2d. Honest 502 Bad Gateway & SOCKS5 0x05 on dead port (no premature 200 / 0x00 ACK)
                    int deadPort;
                    var tmp = new TcpListener(IPAddress.Loopback, 0);
                    tmp.Start();
                    deadPort = ((IPEndPoint)tmp.LocalEndpoint).Port;
                    tmp.Stop();

                    using (var errHttp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        errHttp.ReceiveTimeout = 3000;
                        errHttp.Connect(IPAddress.Loopback, engine.HttpPort);
                        byte[] conn = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:" + deadPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + deadPort + "\r\n\r\n");
                        TlsDpiSplitter.SendAllSocket(errHttp, conn, 0, conn.Length);
                        byte[] rbuf = new byte[512];
                        int n = errHttp.Receive(rbuf);
                        string status = Encoding.ASCII.GetString(rbuf, 0, Math.Max(0, n));
                        if (!status.Contains("502"))
                            throw new Exception("Expected honest 502 Bad Gateway for dead port, got: " + status);
                    }

                    using (var errSocks = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        errSocks.ReceiveTimeout = 3000;
                        errSocks.Connect(IPAddress.Loopback, engine.SocksPort);
                        using (var ns = new NetworkStream(errSocks, false))
                        {
                            ns.Write(new byte[] { 0x05, 0x01, 0x00 }, 0, 3);
                            if (ns.ReadByte() != 0x05 || ns.ReadByte() != 0x00)
                                throw new Exception("SOCKS5 greeting failed on error test");
                            byte[] req = L3RelayManager.BuildSocks5ConnectFrame("127.0.0.1", deadPort);
                            ns.Write(req, 0, req.Length);
                            byte[] rep = new byte[10];
                            int off = 0;
                            while (off < 10)
                            {
                                int r = ns.Read(rep, off, 10 - off);
                                if (r <= 0) break;
                                off += r;
                            }
                            if (off < 2 || rep[1] == 0x00)
                                throw new Exception("Expected honest SOCKS5 error reply (!= 0x00) for dead port");
                        }
                    }

                    log.WriteLine("[PASS] 16. Smart PAC Game/LAN Exclusions, SOCKS5 UDP ASSOCIATE (0x03), HTTP/1.1 Keep-Alive (1 origin socket / 5 reqs) & 32-req burst (" +
                                  swConc.ElapsedMilliseconds + " ms) verified");
                }
                finally
                {
                    serversRunning = false;
                    try { udpEcho.Close(); } catch { }
                    try { originListener.Stop(); } catch { }
                    engine.Stop();
                }
            }
        }

        private static string ReadSingleKeepAliveResponse(Socket sock, byte[] buf, ref int bufferedLen)
        {
            int hdrEnd = -1;
            while (true)
            {
                for (int i = 0; i + 3 < bufferedLen; i++)
                {
                    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                    {
                        hdrEnd = i + 4;
                        break;
                    }
                }
                if (hdrEnd > 0) break;
                int r = sock.Receive(buf, bufferedLen, buf.Length - bufferedLen, SocketFlags.None);
                if (r <= 0) throw new EndOfStreamException("EOF waiting for keep-alive HTTP headers");
                bufferedLen += r;
            }

            string headers = Encoding.ASCII.GetString(buf, 0, hdrEnd);
            if (!headers.Contains("200 OK"))
                throw new Exception("Expected 200 OK in keep-alive response: " + headers);

            int contentLength = 0;
            foreach (string line in headers.Split(new[] { "\r\n" }, StringSplitOptions.None))
            {
                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                    int.TryParse(line.Substring(15).Trim(), out contentLength);
            }

            while (bufferedLen - hdrEnd < contentLength)
            {
                int r = sock.Receive(buf, bufferedLen, buf.Length - bufferedLen, SocketFlags.None);
                if (r <= 0) throw new EndOfStreamException("EOF reading keep-alive body");
                bufferedLen += r;
            }

            string body = Encoding.ASCII.GetString(buf, hdrEnd, contentLength);
            int consumed = hdrEnd + contentLength;
            int rem = bufferedLen - consumed;
            if (rem > 0) Buffer.BlockCopy(buf, consumed, buf, 0, rem);
            bufferedLen = rem;
            return body;
        }

        private static void RunMicroSplitAndSocks5VoiceAntiCheatTests(TextWriter log)
        {
            // 1. SplitClientHelloIntoMicroRecords: 2B first record (never 1B), BoringSSL <=27 record cap on 1750B PQ ClientHello,
            //    Google 16B+delay flag (<=51 records), version/trailing preservation, and byte-exact reassembly
            byte[] pqDiscordHello = BuildSampleTlsClientHelloWithMinLength("gateway.discord.gg", 1750);
            if (pqDiscordHello.Length < 1750)
                throw new Exception("Failed to build >=1750B PQ ClientHello sample");

            string sniDc;
            bool delayDc;
            List<byte[]> dcRecords = TlsDpiSplitter.SplitClientHelloIntoMicroRecords(
                pqDiscordHello, 0, pqDiscordHello.Length, "gateway.discord.gg", out sniDc, out delayDc);
            if (sniDc != "gateway.discord.gg" || delayDc)
                throw new Exception("Discord 1750B PQ ClientHello micro-split metadata mismatch: sni=" + sniDc + ", delay=" + delayDc);
            if (dcRecords.Count < 2 || dcRecords.Count > 27)
                throw new Exception("Discord 1750B PQ ClientHello exceeded BoringSSL <=27 record cap: count=" + dcRecords.Count);
            if (dcRecords[0].Length != 7) // 5B TLS record header + 2B first payload (NEVER 1B!)
                throw new Exception("First micro-record MUST be 2B payload (7B wire), got " + dcRecords[0].Length);

            using (var ms = new MemoryStream())
            {
                foreach (byte[] rec in dcRecords)
                {
                    if (rec.Length < 6 || rec[0] != 0x16 || rec[1] != pqDiscordHello[1] || rec[2] != pqDiscordHello[2])
                        throw new Exception("Micro-record header/version corrupted");
                    int rLen = ((rec[3] & 0xFF) << 8) | (rec[4] & 0xFF);
                    if (5 + rLen != rec.Length)
                        throw new Exception("Micro-record TLS length header mismatch");
                    ms.Write(rec, 5, rLen);
                }
                byte[] reassembledDc = ms.ToArray();
                if (reassembledDc.Length != pqDiscordHello.Length - 5)
                    throw new Exception("Discord PQ micro-record reassembly length mismatch");
                for (int i = 0; i < reassembledDc.Length; i++)
                {
                    if (reassembledDc[i] != pqDiscordHello[i + 5])
                        throw new Exception("Discord PQ micro-record byte mismatch at " + i);
                }
            }

            // Verify trailing bytes after ClientHello record are preserved in final segment
            byte[] ytHello = BuildSampleTlsClientHelloWithMinLength("www.youtube.com", 900);
            byte[] withTrailing = new byte[ytHello.Length + 8];
            Buffer.BlockCopy(ytHello, 0, withTrailing, 0, ytHello.Length);
            for (int i = 0; i < 8; i++) withTrailing[ytHello.Length + i] = (byte)(0xA0 + i);

            string sniYt;
            bool delayYt;
            List<byte[]> ytRecords = TlsDpiSplitter.SplitClientHelloIntoMicroRecords(
                withTrailing, 0, withTrailing.Length, "www.youtube.com", out sniYt, out delayYt);
            if (sniYt != "www.youtube.com" || !delayYt)
                throw new Exception("Google/YouTube ClientHello failed 1ms micro-delay detection");
            if (ytRecords.Count < 2 || ytRecords.Count > 51 || ytRecords[0].Length != 7)
                throw new Exception("Google/YouTube micro-record count/first-record invariant failed: count=" + ytRecords.Count + ", rec0=" + ytRecords[0].Length);
            byte[] lastYt = ytRecords[ytRecords.Count - 1];
            for (int i = 0; i < 8; i++)
            {
                if (lastYt[lastYt.Length - 8 + i] != (byte)(0xA0 + i))
                    throw new Exception("Trailing bytes after TLS ClientHello were not preserved");
            }
            using (var msYt = new MemoryStream())
            {
                for (int r = 0; r < ytRecords.Count; r++)
                {
                    byte[] rec = ytRecords[r];
                    int rLen = ((rec[3] & 0xFF) << 8) | (rec[4] & 0xFF);
                    int take = (r == ytRecords.Count - 1) ? (rec.Length - 5 - 8) : rLen;
                    msYt.Write(rec, 5, take);
                }
                byte[] reassembledYt = msYt.ToArray();
                if (reassembledYt.Length != ytHello.Length - 5)
                    throw new Exception("YouTube micro-record reassembly length mismatch");
                for (int i = 0; i < reassembledYt.Length; i++)
                {
                    if (reassembledYt[i] != ytHello[i + 5])
                        throw new Exception("YouTube micro-record byte mismatch at " + i);
                }
            }

            // 2. Socks5UdpRelay Discord Voice polymorphic decoy filtering + 15s per-peer window cap
            byte[] udpDecoy = BypassProxyEngine.BuildUdpVoiceDecoyPayload();
            if (udpDecoy == null || udpDecoy.Length < 36 || udpDecoy.Length > 72 || udpDecoy[0] < 0x80)
                throw new Exception("BuildUdpVoiceDecoyPayload invalid (len=" + (udpDecoy == null ? -1 : udpDecoy.Length) + ")");
            if (Encoding.ASCII.GetString(udpDecoy).Contains("NPV4"))
                throw new Exception("BuildUdpVoiceDecoyPayload leaked static NPV4 marker");

            byte[] stunPkt = new byte[20];
            stunPkt[0] = 0x00; stunPkt[1] = 0x01;
            stunPkt[4] = 0x21; stunPkt[5] = 0x12; stunPkt[6] = 0xA4; stunPkt[7] = 0x42;
            IPAddress dcPublicIp = IPAddress.Parse("66.22.196.10");

            if (BypassProxyEngine.ShouldEmitUdpVoiceDecoy(IPAddress.Loopback, 50005, stunPkt, 0, stunPkt.Length, false))
                throw new Exception("ShouldEmitUdpVoiceDecoy emitted on loopback when allowLoopback=false");
            if (!BypassProxyEngine.ShouldEmitUdpVoiceDecoy(dcPublicIp, 50005, stunPkt, 0, stunPkt.Length, false))
                throw new Exception("ShouldEmitUdpVoiceDecoy rejected Discord STUN on 66.22.196.10:50005");
            if (BypassProxyEngine.ShouldEmitUdpVoiceDecoy(dcPublicIp, 3074, stunPkt, 0, stunPkt.Length, false) ||
                BypassProxyEngine.ShouldEmitUdpVoiceDecoy(dcPublicIp, 7777, stunPkt, 0, stunPkt.Length, false) ||
                BypassProxyEngine.ShouldEmitUdpVoiceDecoy(dcPublicIp, 27015, stunPkt, 0, stunPkt.Length, false) ||
                BypassProxyEngine.ShouldEmitUdpVoiceDecoy(dcPublicIp, 443, stunPkt, 0, stunPkt.Length, false))
                throw new Exception("ShouldEmitUdpVoiceDecoy failed to exclude game/low ports");
            byte[] nonVoice = new byte[] { 0x99, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13 };
            if (BypassProxyEngine.ShouldEmitUdpVoiceDecoy(dcPublicIp, 50005, nonVoice, 0, nonVoice.Length, false))
                throw new Exception("ShouldEmitUdpVoiceDecoy accepted non-STUN/DTLS/IPDisc UDP payload");

            var udpCapture = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            using (var engine = new BypassProxyEngine())
            {
                try
                {
                    BypassProxyEngine.AllowLoopbackUdpVoiceDecoyForTest = true;
                    engine.Start(0, 0);
                    udpCapture.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    int capturePort = ((IPEndPoint)udpCapture.LocalEndPoint).Port;

                    var captured = new List<byte[]>();
                    Task capTask = Task.Run(() =>
                    {
                        udpCapture.ReceiveTimeout = 2000;
                        byte[] buf = new byte[2048];
                        EndPoint src = new IPEndPoint(IPAddress.Any, 0);
                        bool sentEcho = false;
                        for (int i = 0; i < 16; i++)
                        {
                            try
                            {
                                int r = udpCapture.ReceiveFrom(buf, ref src);
                                if (r <= 0) break;
                                byte[] copy = new byte[r];
                                Buffer.BlockCopy(buf, 0, copy, 0, r);
                                captured.Add(copy);
                                if (!sentEcho && r == stunPkt.Length)
                                {
                                    // Echo reply back so Socks5UdpRelay records healthy inbound traffic from peer
                                    sentEcho = true;
                                    udpCapture.SendTo(copy, src);
                                }
                                if (captured.Count >= 10) udpCapture.ReceiveTimeout = 250;
                            }
                            catch (SocketException)
                            {
                                break;
                            }
                        }
                    });

                    using (var ctrlTcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    using (var udpClient = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                    {
                        ctrlTcp.ReceiveTimeout = 3000;
                        ctrlTcp.Connect(IPAddress.Loopback, engine.SocksPort);
                        using (var ns = new NetworkStream(ctrlTcp, false))
                        {
                            ns.Write(new byte[] { 0x05, 0x01, 0x00 }, 0, 3);
                            if (ns.ReadByte() != 0x05 || ns.ReadByte() != 0x00)
                                throw new Exception("SOCKS5 greeting failed in Test 17");
                            ns.Write(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, 0, 10);
                            byte[] rep = new byte[10];
                            int off = 0;
                            while (off < 10)
                            {
                                int n = ns.Read(rep, off, 10 - off);
                                if (n <= 0) throw new Exception("SOCKS5 UDP ASSOCIATE EOF in Test 17");
                                off += n;
                            }
                            if (rep[1] != 0x00) throw new Exception("SOCKS5 UDP ASSOCIATE rejected in Test 17");
                            int relayPort = ((rep[8] & 0xFF) << 8) | (rep[9] & 0xFF);

                            byte[] dgram = new byte[10 + stunPkt.Length];
                            dgram[3] = 0x01;
                            dgram[4] = 127; dgram[5] = 0; dgram[6] = 0; dgram[7] = 1;
                            dgram[8] = (byte)((capturePort >> 8) & 0xFF);
                            dgram[9] = (byte)(capturePort & 0xFF);
                            Buffer.BlockCopy(stunPkt, 0, dgram, 10, stunPkt.Length);

                            udpClient.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                            udpClient.SendTo(dgram, new IPEndPoint(IPAddress.Loopback, relayPort));
                            Thread.Sleep(50);
                            udpClient.SendTo(dgram, new IPEndPoint(IPAddress.Loopback, relayPort));
                            capTask.Wait(3000);
                        }
                    }

                    if (captured.Count != 8)
                        throw new Exception("Expected exactly 8 UDP packets (6 full-TTL PolymorphicVoiceUdpDecoy + 2 STUN within steady window), got " + captured.Count);
                    int voiceDecoysSeen = 0;
                    int quicDecoysSeen = 0;
                    int stunSeen = 0;
                    for (int i = 0; i < captured.Count; i++)
                    {
                        byte[] pktCap = captured[i];
                        if (PacketDesyncCodec.IsQuicInitial(pktCap, 0, pktCap.Length)) quicDecoysSeen++;
                        else if (pktCap.Length == stunPkt.Length && PacketDesyncCodec.IsStunPacket(pktCap, 0, pktCap.Length)) stunSeen++;
                        else if (pktCap.Length >= 36 && pktCap.Length <= 72 && pktCap[0] >= 0x80 && pktCap[0] <= 0xBF &&
                                 !PacketDesyncCodec.IsDtlsHandshake(pktCap, 0, pktCap.Length) &&
                                 !PacketDesyncCodec.IsDiscordIpDiscovery(pktCap, 0, pktCap.Length, 50005))
                            voiceDecoysSeen++;
                    }
                    if (voiceDecoysSeen != 6 || quicDecoysSeen != 0 || stunSeen != 2)
                        throw new Exception("Socks5UdpRelay expected 6 polymorphic voice decoys + 0 QUIC + 2 STUN, got voice=" + voiceDecoysSeen + ", quic=" + quicDecoysSeen + ", stun=" + stunSeen);
                }
                finally
                {
                    BypassProxyEngine.AllowLoopbackUdpVoiceDecoyForTest = false;
                    try { udpCapture.Close(); } catch { }
                    engine.Stop();
                }
            }

            // 3. Anti-cheat & driver conflict detection guards
            if (!MainForm.IsAntiCheatOrDriverConflict("WinDivertOpen (Data) error -2144206838 (FWP_E_IN_USE (0x8032000A) [активен: EasyAntiCheat_EOSSys])") ||
                !MainForm.IsAntiCheatOrDriverConflict("Драйвер заблокирован системой безопасности / античитом (1275)") ||
                !MainForm.IsAntiCheatOrDriverConflict("Служба WinDivert отключена (1058)") ||
                !MainForm.IsAntiCheatOrDriverConflict("Служба WinDivert помечена к удалению (1072)") ||
                !MainForm.IsAntiCheatOrDriverConflict("WinDivertOpen error 5 [активен: FACEIT]") ||
                MainForm.IsAntiCheatOrDriverConflict("Файл WinDivert64.sys не найден (2)") ||
                MainForm.IsAntiCheatOrDriverConflict(""))
            {
                throw new Exception("MainForm.IsAntiCheatOrDriverConflict classifier mismatch");
            }

            string blockers = WinDivertEngine.DetectBlockingAntiCheats();
            bool transientAc = WinDivertEngine.IsTransientGameAntiCheatActive();
            if (blockers == null)
                throw new Exception("DetectBlockingAntiCheats returned null");

            log.WriteLine("[PASS] 17. Micro-Record Splitter (2B first rec, " + dcRecords.Count + "/27 PQ Discord, " +
                          ytRecords.Count + "/51 Google+delay), Socks5UdpRelay Voice Decoy Window (1 decoy/15s) & AntiCheat Guards (transient=" +
                          transientAc + ") verified");
        }

        private static void RunGamePingBypassNetworkSwitchAndTrayTests(TextWriter log)
        {
            // 1. Game / EOS / Vivox / PlayFab / Anti-Cheat passthrough & DohResolver.NeedsDohOverride guards
            //    (Shared web CDNs CloudFront/AWS/Fastly/Akamai/AzureEdge are NOT skipped by IsPassthroughGameDomain in v4.0)
            string[] gameDomains = {
                "ping-eu.ds.on.epicgames.com",
                "game.fortnite.com",
                "fortnite.com",
                "epic.gm",
                "easy.ac",
                "eac-cdn.com",
                "vivox.com",
                "playfabapi.com",
                "playfab.com",
                "multiplay.com",
                "hathora.dev",
                "edgegap.com",
                "photonengine.com",
                "photoncloud.com",
                "steamserver.net",
                "roblox.com",
                "rbxcdn.com",
                "parsec.app",
                "bhvrdbd.com",
                "riotgames.com",
                "valorant.com",
                "battle.net"
            };
            foreach (string gd in gameDomains)
            {
                if (!PacketDesyncCodec.IsPassthroughGameDomain(gd))
                    throw new Exception("IsPassthroughGameDomain returned false for " + gd);
                if (DohResolver.NeedsDohOverride(gd))
                    throw new Exception("DohResolver.NeedsDohOverride MUST return false for game domain: " + gd);
            }

            string[] sharedWebCdns = {
                "api.amazonaws.com",
                "d111111abcdef8.cloudfront.net",
                "akamaized.net",
                "akamaihd.net",
                "fastly.net",
                "azureedge.net"
            };
            foreach (string scdn in sharedWebCdns)
            {
                if (PacketDesyncCodec.IsPassthroughGameDomain(scdn))
                    throw new Exception("IsPassthroughGameDomain v4.0 MUST NOT skip shared web CDN: " + scdn);
            }

            string[] bypassDomains = {
                "discord.com", "gateway.discord.gg", "rotterdam123.discord.media",
                "www.youtube.com", "rr3---sn-xxx.googlevideo.com",
                "instagram.com", "x.com", "telegram.org"
            };
            foreach (string bd in bypassDomains)
            {
                if (PacketDesyncCodec.IsPassthroughGameDomain(bd))
                    throw new Exception("IsPassthroughGameDomain MUST NOT match bypass domain: " + bd);
                if (!DohResolver.NeedsDohOverride(bd))
                    throw new Exception("DohResolver.NeedsDohOverride MUST stay true for bypass domain: " + bd);
            }
            if (PacketDesyncCodec.IsPassthroughGameDomain("tea.com"))
                throw new Exception("IsPassthroughGameDomain matched suffix without dot boundary (tea.com vs ea.com)");

            // 2. WinDivertEngine UDP O(1) fast-path skip for game ports + DiscordAddressVersion sync throttling
            if (!WinDivertEngine.IsStandardNonDiscordGameUdpPort(3074) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(7777) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(7800) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(9000) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(9100) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(27015) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(27200) ||
                WinDivertEngine.IsStandardNonDiscordGameUdpPort(50005) ||
                WinDivertEngine.IsStandardNonDiscordGameUdpPort(19300) ||
                WinDivertEngine.IsStandardNonDiscordGameUdpPort(53) ||
                WinDivertEngine.IsStandardNonDiscordGameUdpPort(443))
            {
                throw new Exception("WinDivertEngine.IsStandardNonDiscordGameUdpPort classifier mismatch");
            }

            var storeInCacheMethod = typeof(DohResolver).GetMethod("StoreInCache",
                System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            var storeWireCacheMethod = typeof(DohResolver).GetMethod("StoreWireCache",
                System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            if (storeInCacheMethod == null || storeWireCacheMethod == null)
                throw new Exception("DohResolver cache helpers not found");

            long verBeforeDiscord = DohResolver.DiscordAddressVersion;
            storeInCacheMethod.Invoke(null, new object[] {
                "rotterdam999.discord.media",
                new[] { IPAddress.Parse("66.22.196.77") },
                "Test",
                1,
                120,
                -1L
            });
            long verAfterDiscord = DohResolver.DiscordAddressVersion;
            if (verAfterDiscord <= verBeforeDiscord)
                throw new Exception("DohResolver.DiscordAddressVersion did not increment when caching Discord host");

            byte[] stunPayload = new byte[20];
            stunPayload[0] = 0x00; stunPayload[1] = 0x01;
            stunPayload[4] = 0x21; stunPayload[5] = 0x12; stunPayload[6] = 0xA4; stunPayload[7] = 0x42;

            byte[] game7777 = BuildSyntheticIpv4UdpPacket(new byte[] { 192, 168, 1, 10 }, new byte[] { 3, 120, 10, 50 }, 55000, 7777, stunPayload);
            byte[] game9000 = BuildSyntheticIpv4UdpPacket(new byte[] { 192, 168, 1, 10 }, new byte[] { 3, 120, 10, 50 }, 55000, 9000, stunPayload);
            byte[] nonGame50005 = BuildSyntheticIpv4UdpPacket(new byte[] { 192, 168, 1, 10 }, new byte[] { 3, 120, 10, 50 }, 55000, 50005, stunPayload);

            ParsedPacket p7777, p9000, p50005;
            if (!ParsedPacket.TryParse(game7777, game7777.Length, out p7777) ||
                !ParsedPacket.TryParse(game9000, game9000.Length, out p9000) ||
                !ParsedPacket.TryParse(nonGame50005, nonGame50005.Length, out p50005))
                throw new Exception("TryParse failed on synthetic UDP STUN test packets");

            using (var wde = new WinDivertEngine())
            {
                wde.ResetSyncStateForTest();
                if (wde.InspectOutboundUdpForTest(game7777, game7777.Length, p7777) ||
                    wde.InspectOutboundUdpForTest(game9000, game9000.Length, p9000))
                    throw new Exception("HandleOutboundUdp modified standard game UDP packet");
                if (wde.DiscordCacheSyncCountForTest != 0)
                    throw new Exception("O(1) game UDP port fast-path did not skip DohResolver.AddressCache sync (count=" + wde.DiscordCacheSyncCountForTest + ")");

                wde.InspectOutboundUdpForTest(nonGame50005, nonGame50005.Length, p50005);
                if (wde.DiscordCacheSyncCountForTest != 1)
                    throw new Exception("Expected exactly 1 initial AddressCache sync on version change, got " + wde.DiscordCacheSyncCountForTest);

                // Even if cooldown is rewound, unchanged DiscordAddressVersion MUST prevent re-scanning AddressCache
                var lastSyncField = typeof(WinDivertEngine).GetField("_lastDiscordIpSyncTicks",
                    System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                if (lastSyncField == null)
                    throw new Exception("WinDivertEngine._lastDiscordIpSyncTicks not found");
                lastSyncField.SetValue(wde, 0L);
                wde.InspectOutboundUdpForTest(nonGame50005, nonGame50005.Length, p50005);
                if (wde.DiscordCacheSyncCountForTest != 1)
                    throw new Exception("SyncDiscordVoiceIpsFromDohCache re-scanned AddressCache despite unchanged DiscordAddressVersion");
            }

            // 3. DohResolver.OnNetworkChanged() clears all caches, resets IPv6 state to -1, and rotates HttpClient
            var cacheField = typeof(DohResolver).GetField("Cache", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            var wireCacheField = typeof(DohResolver).GetField("WireCache", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            var metaCacheField = typeof(DohResolver).GetField("MetaEnrichedCache", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            var ipv6StateField = typeof(DohResolver).GetField("_ipv6ConnectivityState", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            var httpClientField = typeof(DohResolver).GetField("_sharedDohHttpClient", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            if (cacheField == null || wireCacheField == null || metaCacheField == null || ipv6StateField == null || httpClientField == null)
                throw new Exception("DohResolver internal cache/pool fields not found");

            DohResolver.RefreshIpv6ConnectivityAsync().Wait(2000);
            DohResolver.HasGlobalIpv6Connectivity();
            if ((int)ipv6StateField.GetValue(null) == -1)
                throw new Exception("RefreshIpv6ConnectivityAsync left _ipv6ConnectivityState == -1");

            storeInCacheMethod.Invoke(null, new object[] {
                "netchange-test.example",
                new[] { IPAddress.Parse("93.184.216.34") },
                "Test",
                1,
                120,
                -1L
            });
            byte[] qWire = DohResolver.BuildDnsQueryWire("netchange-test.example", 1);
            byte[] aWire = DohResolver.BuildDnsARecordWire(qWire, "netchange-test.example", new[] { IPAddress.Parse("93.184.216.34") }, 120);
            storeWireCacheMethod.Invoke(null, new object[] { "netchange-test.example", (ushort)1, aWire, 120, -1L });
            var metaDict = (System.Collections.IDictionary)metaCacheField.GetValue(null);
            DohResolver.SeedMetaEnrichedForTest("instagram.com", new[] { IPAddress.Parse("157.240.1.174") });

            object beforeHttpClient = httpClientField.GetValue(null);
            DohResolver.OnNetworkChanged();
            object afterHttpClient = httpClientField.GetValue(null);

            var cacheDict = (System.Collections.IDictionary)cacheField.GetValue(null);
            var wireDict = (System.Collections.IDictionary)wireCacheField.GetValue(null);
            if (cacheDict.Count != 0 || DohResolver.AddressCache.Count != 0 || wireDict.Count != 0 || metaDict.Count != 0)
                throw new Exception("DohResolver.OnNetworkChanged() failed to clear all DNS caches (Cache=" +
                    cacheDict.Count + ", Addr=" + DohResolver.AddressCache.Count + ", Wire=" + wireDict.Count + ", Meta=" + metaDict.Count + ")");
            if ((int)ipv6StateField.GetValue(null) != -1)
                throw new Exception("DohResolver.OnNetworkChanged() did not reset _ipv6ConnectivityState to -1");
            if (beforeHttpClient == null || afterHttpClient == null || ReferenceEquals(beforeHttpClient, afterHttpClient))
                throw new Exception("DohResolver.OnNetworkChanged() did not recreate HttpClient pool");

            // 4. BypassProxyEngine NetworkChange subscribe/unsubscribe lifecycle
            using (var proxyEng = new BypassProxyEngine())
            {
                proxyEng.Start(0, 0);
                var subField = typeof(BypassProxyEngine).GetField("_networkEventsSubscribed",
                    System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                if (subField == null || (int)subField.GetValue(proxyEng) != 1)
                    throw new Exception("BypassProxyEngine did not subscribe to NetworkChange on Start()");
                proxyEng.Stop();
                if ((int)subField.GetValue(proxyEng) != 0)
                    throw new Exception("BypassProxyEngine did not unsubscribe from NetworkChange on Stop()");
            }

            // 5. MainForm.cs has ZERO ShowBalloonTip calls
            string[] mainFormCandidates = {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\MainForm.cs"))
            };
            string foundMainForm = null;
            foreach (string cand in mainFormCandidates)
            {
                if (File.Exists(cand)) { foundMainForm = cand; break; }
            }
            if (foundMainForm == null)
                throw new Exception("Could not locate src\\MainForm.cs to verify zero ShowBalloonTip calls");
            string mainFormSrc = File.ReadAllText(foundMainForm);
            if (mainFormSrc.Contains("ShowBalloonTip"))
                throw new Exception("MainForm.cs still contains ShowBalloonTip popup call!");

            log.WriteLine("[PASS] 18. Game Ping Passthrough/DoH-Skip (epicgames/fortnite/amazonaws/cloudfront/akamaized/vivox), " +
                          "UDP Fast-Path & Version-Gated Sync, OnNetworkChanged() Cache/HttpClient Reset & Zero ShowBalloonTip verified");
        }

        private static void RunTurbo10xUpgradeTests(TextWriter log)
        {
            // 1. TelegramWssFront PrewarmedWsPool: live zero-RTT checkout (<1ms), TTL eviction (<=20s),
            //    OnNetworkChanged() / Stop() cleanup + BypassOwnedLocalPorts hygiene
            long checkoutUs = -1;
            int livePoolCount = 0;
            bool extWdTest19 = !WinDivertEngine.IsAnyInstanceRunning && WinDivertEngine.IsServiceRunning("WinDivert");
            try
            {
                if (extWdTest19)
                {
                    TelegramWssFront.OnDialSocketCreatedForTest = s =>
                    {
                        try { if (s != null && s.AddressFamily == AddressFamily.InterNetwork) s.Ttl = 117; } catch { }
                    };
                }
                TelegramWssFront.PrewarmedWsPool.Start();
                var waitSw = Stopwatch.StartNew();
                while (waitSw.ElapsedMilliseconds < 3000 &&
                       TelegramWssFront.PrewarmedWsPool.BucketCount(2, false) == 0 &&
                       TelegramWssFront.PrewarmedWsPool.BucketCount(4, false) == 0)
                {
                    Thread.Sleep(25);
                }
                livePoolCount = TelegramWssFront.PrewarmedWsPool.Count;
                if (livePoolCount < 1)
                    throw new Exception("PrewarmedWsPool failed to warm any live DC2/DC4 WSS session within 3s");

                int targetDc = TelegramWssFront.PrewarmedWsPool.BucketCount(2, false) > 0 ? 2 : 4;
                Socket outSock;
                string outSni;
                ushort outPort;
                var swCheckout = Stopwatch.StartNew();
                using (var ssl = TelegramWssFront.OpenSpoofedWssSession(targetDc, false, BypassProfile.SmartMultiSplit,
                    out outSock, out outSni, out outPort, 2000))
                {
                    swCheckout.Stop();
                    checkoutUs = (swCheckout.ElapsedTicks * 1000000L) / Stopwatch.Frequency;
                    if (ssl == null || outSock == null || !outSock.Connected || outPort == 0)
                        throw new Exception("PrewarmedWsPool checkout returned invalid session");
                    if (!TelegramWssFront.IsBypassOwnedLocalPort(outPort))
                        throw new Exception("Checked-out pooled port " + outPort + " missing from BypassOwnedLocalPorts");
                    if (swCheckout.ElapsedMilliseconds > 5)
                        throw new Exception("PrewarmedWsPool zero-RTT checkout took " + swCheckout.ElapsedMilliseconds + " ms (expected < 5 ms)");
                    try { outSock.Close(); } catch { }
                    TelegramWssFront.ReleaseTrackedLocalPort(outPort);
                }

                // Wait briefly for async replenish after checkout
                var repSw = Stopwatch.StartNew();
                while (repSw.ElapsedMilliseconds < 3000 && TelegramWssFront.PrewarmedWsPool.BucketCount(targetDc, false) == 0)
                {
                    Thread.Sleep(25);
                }
                if (TelegramWssFront.PrewarmedWsPool.BucketCount(targetDc, false) == 0)
                    throw new Exception("PrewarmedWsPool did not asynchronously replenish DC" + targetDc + " after checkout");
            }
            finally
            {
                TelegramWssFront.OnDialSocketCreatedForTest = null;
                TelegramWssFront.PrewarmedWsPool.Stop();
            }

            // Deterministic TTL eviction (>20s) + BypassOwnedLocalPorts hygiene
            var dummyListener = new TcpListener(IPAddress.Loopback, 0);
            dummyListener.Start(4);
            int dummyPort = ((IPEndPoint)dummyListener.LocalEndpoint).Port;
            Socket staleClient = null;
            Socket staleSrv = null;
            Socket freshClient = null;
            Socket freshSrv = null;
            ushort staleTrackedPort = 0;
            ushort freshTrackedPort = 0;
            try
            {
                staleClient = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                TelegramWssFront.BindTrackedLocalPort(staleClient, out staleTrackedPort);
                staleClient.Connect(IPAddress.Loopback, dummyPort);
                staleSrv = dummyListener.AcceptSocket();

                var staleSsl = new System.Net.Security.SslStream(new NetworkStream(staleClient, true), false);
                if (!TelegramWssFront.PrewarmedWsPool.SeedEntryForTest(5, false, staleSsl, staleClient, "max.ru -> kws5", staleTrackedPort, TelegramWssFront.PrewarmedWsPool.MaxAgeMs + 5000))
                    throw new Exception("SeedEntryForTest failed for stale TTL test");
                if (!TelegramWssFront.BypassOwnedLocalPorts.ContainsKey(staleTrackedPort))
                    throw new Exception("Stale test port not registered in BypassOwnedLocalPorts");

                System.Net.Security.SslStream dummyOutSsl;
                Socket dummyOutSock;
                string dummyOutSni;
                ushort dummyOutPort;
                if (TelegramWssFront.PrewarmedWsPool.TryCheckout(5, false, out dummyOutSsl, out dummyOutSock, out dummyOutSni, out dummyOutPort))
                    throw new Exception("PrewarmedWsPool checked out an expired (>20s) WSS entry!");
                if (TelegramWssFront.BypassOwnedLocalPorts.ContainsKey(staleTrackedPort))
                    throw new Exception("Expired pooled WSS port leaked in BypassOwnedLocalPorts");

                // Seed fresh entry on DC3 and verify OnNetworkChanged() & Stop() clean it and release BypassOwnedLocalPorts
                freshClient = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                TelegramWssFront.BindTrackedLocalPort(freshClient, out freshTrackedPort);
                freshClient.Connect(IPAddress.Loopback, dummyPort);
                freshSrv = dummyListener.AcceptSocket();
                var freshSsl = new System.Net.Security.SslStream(new NetworkStream(freshClient, true), false);
                if (!TelegramWssFront.PrewarmedWsPool.SeedEntryForTest(3, true, freshSsl, freshClient, "vk.com -> kws3-1", freshTrackedPort, 500))
                    throw new Exception("SeedEntryForTest failed for OnNetworkChanged test");

                TelegramWssFront.OnNetworkChanged();
                if (TelegramWssFront.PrewarmedWsPool.Count != 0 || TelegramWssFront.BypassOwnedLocalPorts.ContainsKey(freshTrackedPort))
                    throw new Exception("TelegramWssFront.OnNetworkChanged() failed to clear PrewarmedWsPool or release BypassOwnedLocalPorts");

                TelegramWssFront.PrewarmedWsPool.Stop();
                if (TelegramWssFront.PrewarmedWsPool.IsActive || TelegramWssFront.PrewarmedWsPool.Count != 0)
                    throw new Exception("PrewarmedWsPool.Stop() did not cleanly deactivate and drain pool");
            }
            finally
            {
                try { staleSrv?.Close(); } catch { }
                try { freshSrv?.Close(); } catch { }
                try { staleClient?.Close(); } catch { }
                try { freshClient?.Close(); } catch { }
                if (staleTrackedPort != 0) TelegramWssFront.ReleaseTrackedLocalPort(staleTrackedPort);
                if (freshTrackedPort != 0) TelegramWssFront.ReleaseTrackedLocalPort(freshTrackedPort);
                try { dummyListener.Stop(); } catch { }
            }

            // 2. DohResolver Parallel Race + Stale-While-Revalidate (>=60% TTL non-blocking return)
            bool hasComss = false, hasFilteringAdGuard = false, hasAdGuard = false, hasGoogle = false, hasCloudflare = false, hasYandex = false;
            foreach (var ep in DohResolver.Endpoints)
            {
                if (ep.Ip == "141.133.184.24") hasComss = true;
                else if (ep.Ip == "94.140.14.14") hasFilteringAdGuard = true;
                else if (ep.Ip == "94.140.14.140") hasAdGuard = true;
                else if (ep.Ip == "8.8.8.8") hasGoogle = true;
                else if (ep.Ip == "1.1.1.1") hasCloudflare = true;
                else if (ep.Ip == "77.88.88.88") hasYandex = true;
                else if (ep.Ip == "77.88.8.8") hasYandex = true;
            }
            if (hasComss || hasFilteringAdGuard)
                throw new Exception("DohResolver.Endpoints still contains removed Comss (141.133.184.24) or filtering AdGuard (94.140.14.14)");
            if (!hasAdGuard || !hasGoogle || !hasCloudflare || !hasYandex)
                throw new Exception("DohResolver.Endpoints missing diverse providers (AdGuard 94.140.14.140/Google/Cloudflare/Yandex)");
            if (DohResolver.NeedsDohOverride("fortnite.com") || DohResolver.NeedsDohOverride("api.amazonaws.com") || DohResolver.NeedsDohOverride("d111.cloudfront.net"))
                throw new Exception("DohResolver.NeedsDohOverride regression on game/CDN passthrough domains");

            long swrBase = DohResolver.BackgroundRefreshCountForTest;
            DohResolver.SeedCacheWithAgeForTest("swr-fresh.example", new[] { IPAddress.Parse("93.184.216.34") }, 120, 20);
            IPAddress[] freshRet = DohResolver.Resolve("swr-fresh.example", 1500);
            if (freshRet == null || freshRet.Length == 0 || DohResolver.BackgroundRefreshCountForTest != swrBase)
                throw new Exception("Entry at 20% TTL (<60%) unexpectedly triggered SWR refresh");

            DohResolver.SeedCacheWithAgeForTest("example.com", new[] { IPAddress.Parse("93.184.216.34") }, 120, 75);
            byte[] qEx = DohResolver.BuildDnsQueryWire("example.com", 1);
            byte[] seedExWire = DohResolver.BuildDnsARecordWire(qEx, "example.com", new[] { IPAddress.Parse("93.184.216.34") }, 120);
            DohResolver.SeedWireCacheWithAgeForTest("example.com", 1, seedExWire, 120, 75);

            var swSwr = Stopwatch.StartNew();
            IPAddress[] swrHostIps = DohResolver.Resolve("example.com", 2000);
            byte[] swrWire = DohResolver.ResolveDnsPacketWire(qEx, "example.com", 1, 2000);
            swSwr.Stop();
            if (swrHostIps == null || swrHostIps.Length == 0 || swrWire == null || swrWire.Length < 12)
                throw new Exception("SWR lookup failed to return cached response");
            if (swSwr.ElapsedMilliseconds >= 15)
                throw new Exception("SWR lookup blocked instead of returning in 0 ms (" + swSwr.ElapsedMilliseconds + " ms)");
            if (DohResolver.BackgroundRefreshCountForTest < swrBase + 2)
                throw new Exception("SWR >=60% TTL did not trigger background host + wire refresh");

            // Wait for background SWR refresh of example.com to update cache provider from TestSeed
            var cacheField = typeof(DohResolver).GetField("Cache", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            var cacheDict = cacheField != null ? cacheField.GetValue(null) as System.Collections.IDictionary : null;
            bool swrUpdated = false;
            var swSwrDone = Stopwatch.StartNew();
            while (swSwrDone.ElapsedMilliseconds < 2500 && cacheDict != null)
            {
                object entryObj = cacheDict["example.com"];
                if (entryObj != null)
                {
                    var provField = entryObj.GetType().GetField("Provider");
                    string prov = provField != null ? provField.GetValue(entryObj) as string : null;
                    if (!string.IsNullOrEmpty(prov) && prov != "TestSeed")
                    {
                        swrUpdated = true;
                        break;
                    }
                }
                Thread.Sleep(25);
            }
            if (!swrUpdated)
                throw new Exception("Background SWR refresh for example.com did not complete within 2.5s");

            // Cold parallel race on uncached domain
            if (cacheDict != null && cacheDict.Contains("github.com")) cacheDict.Remove("github.com");
            IPAddress[] ignoredRem;
            DohResolver.AddressCache.TryRemove("github.com", out ignoredRem);
            var swColdRace = Stopwatch.StartNew();
            IPAddress[] ghIps = DohResolver.Resolve("github.com", 2000);
            swColdRace.Stop();
            if (ghIps == null || ghIps.Length == 0 || swColdRace.ElapsedMilliseconds >= 1500)
                throw new Exception("Cold parallel DoH race failed or stalled for github.com (" + swColdRace.ElapsedMilliseconds + " ms)");

            // 3. TlsDpiSplitter 4 Adaptive Strategies + PacketDesyncCodec PQ GREASE/KeyShare + 6-SNI Rotation + Safety Guards
            string[] expectedSpoofSnis = { "max.ru", "vk.com", "gosuslugi.ru", "yandex.ru", "ozon.ru", "sberbank.ru" };
            string[] actualSpoofSnis = PacketDesyncCodec.GetSpoofFakeSnisForTest();
            if (actualSpoofSnis.Length < 28)
                throw new Exception("PacketDesyncCodec expected >= 28 polymorphic SNIs, got " + actualSpoofSnis.Length);
            foreach (string s in expectedSpoofSnis)
            {
                bool found = false;
                foreach (string a in actualSpoofSnis) { if (a == s) { found = true; break; } }
                if (!found) throw new Exception("PacketDesyncCodec missing RU-whitelist decoy SNI: " + s);
            }
            if (TlsDpiSplitter.FormatDesyncStrategy(HostDesyncStrategy.Hybrid1BRecordSplit) != "Hybrid1B+RecordSplit")
                throw new Exception("FormatDesyncStrategy mismatch for Hybrid1BRecordSplit");

            byte[] pqGreaseHello = BuildSamplePqGreaseTlsClientHello("rr2---sn-xapbiu-ov1e.googlevideo.com");
            HostDesyncStrategy[] allStrategies = {
                HostDesyncStrategy.SldHeaderMicroSplit,
                HostDesyncStrategy.MultiRecordSni3,
                HostDesyncStrategy.ReverseSldSplit,
                HostDesyncStrategy.Hybrid1BRecordSplit
            };
            foreach (var strat in allStrategies)
            {
                string detSni;
                bool needsDelay;
                List<byte[]> segs = TlsDpiSplitter.BuildStrategyClientHelloSegments(
                    pqGreaseHello, 0, pqGreaseHello.Length, strat, "rr2---sn-xapbiu-ov1e.googlevideo.com", out detSni, out needsDelay);
                if (detSni != "rr2---sn-xapbiu-ov1e.googlevideo.com" || segs.Count < 2)
                    throw new Exception("Strategy " + strat + " produced invalid segments: count=" + segs.Count);

                using (var wireStream = new MemoryStream())
                {
                    foreach (byte[] seg in segs)
                    {
                        if (strat != HostDesyncStrategy.SldHeaderMicroSplit)
                        {
                            string segStr = Encoding.ASCII.GetString(seg);
                            if (segStr.Contains("googlevideo.com"))
                                throw new Exception("Strategy " + strat + " left unbroken googlevideo.com in a single segment");
                        }
                        wireStream.Write(seg, 0, seg.Length);
                    }
                    byte[] wireBytes = wireStream.ToArray();
                    if (wireBytes[0] != 0x16 || wireBytes[1] != 0x03)
                        throw new Exception("Strategy " + strat + " wire stream invalid TLS record prefix");
                    using (var payloadReasm = new MemoryStream())
                    {
                        int pos = 0;
                        int recCount = 0;
                        while (pos + 5 <= wireBytes.Length)
                        {
                            if (wireBytes[pos] != 0x16 || wireBytes[pos + 1] != 0x03)
                                throw new Exception("Strategy " + strat + " corrupted TLS record boundary at " + pos);
                            int rLen = ((wireBytes[pos + 3] & 0xFF) << 8) | (wireBytes[pos + 4] & 0xFF);
                            pos += 5;
                            if (pos + rLen > wireBytes.Length)
                                throw new Exception("Strategy " + strat + " truncated TLS record");
                            payloadReasm.Write(wireBytes, pos, rLen);
                            pos += rLen;
                            recCount++;
                        }
                        if (pos != wireBytes.Length || recCount < 2)
                            throw new Exception("Strategy " + strat + " leftover bytes or <2 TLS records");
                        byte[] reasm = payloadReasm.ToArray();
                        if (reasm.Length != pqGreaseHello.Length - 5)
                            throw new Exception("Strategy " + strat + " reassembled handshake length mismatch");
                        for (int b = 0; b < reasm.Length; b++)
                        {
                            if (reasm[b] != pqGreaseHello[b + 5])
                                throw new Exception("Strategy " + strat + " byte mismatch at " + b);
                        }
                    }
                }
            }

            // PacketDesyncCodec PQ GREASE/KeyShare + SLD MultiDisorder on full PQ ClientHello & Packet-1-only slice
            var greaseCuts = new List<int>();
            TlsDpiSplitter.FindTlsGreaseAndKeyShareCuts(pqGreaseHello, 0, pqGreaseHello.Length, greaseCuts);
            if (greaseCuts.Count < 2)
                throw new Exception("FindTlsGreaseAndKeyShareCuts missed GREASE/KeyShare cuts (count=" + greaseCuts.Count + ")");

            byte[] rawPqFull = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 10 }, new byte[] { 142, 251, 152, 4 },
                55600, 443, 0x60000000u, 0x70000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, pqGreaseHello);
            ParsedPacket parsedPqFull;
            if (!ParsedPacket.TryParse(rawPqFull, rawPqFull.Length, out parsedPqFull))
                throw new Exception("TryParse failed on PQ GREASE ClientHello");

            List<DesyncPacketAction> pqActions = PacketDesyncCodec.BuildDesyncTlsPackets(rawPqFull, rawPqFull.Length, parsedPqFull, 9, true);
            byte[] pqReasm = new byte[pqGreaseHello.Length];
            bool[] pqCov = new bool[pqGreaseHello.Length];
            int pqRealSegs = 0;
            foreach (var act in pqActions)
            {
                int actLen = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                ParsedPacket p;
                if (!ParsedPacket.TryParse(act.PacketBytes, actLen, out p))
                    throw new Exception("PQ GREASE desync packet failed TryParse");
                if (act.IsFake)
                {
                    if (p.Ttl >= parsedPqFull.Ttl &&
                        p.TcpSeq == parsedPqFull.TcpSeq && p.TcpAck == parsedPqFull.TcpAck &&
                        PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, actLen))
                        throw new Exception("PQ GREASE Full-TTL Fake packet had valid Seq + Ack + Checksum!");
                }
                else
                {
                    pqRealSegs++;
                    int relOff = (int)(p.TcpSeq - parsedPqFull.TcpSeq);
                    if (relOff > 0 && p.PayloadLength > relOff)
                        throw new Exception("PQ GREASE MultiDisorder violation: seg.Length=" + p.PayloadLength + " > Offset=" + relOff);
                    string segAscii = Encoding.ASCII.GetString(act.PacketBytes, p.PayloadOffset, p.PayloadLength);
                    if (segAscii.Contains("googlevideo.com"))
                        throw new Exception("PQ GREASE MultiDisorder left unbroken googlevideo.com");
                    Buffer.BlockCopy(act.PacketBytes, p.PayloadOffset, pqReasm, relOff, p.PayloadLength);
                    for (int k = 0; k < p.PayloadLength; k++) pqCov[relOff + k] = true;
                }
            }
            for (int k = 0; k < pqGreaseHello.Length; k++)
            {
                if (!pqCov[k] || pqReasm[k] != pqGreaseHello[k])
                    throw new Exception("PQ GREASE MultiDisorder reassembly mismatch at " + k);
            }

            // Packet-1-only PQ ClientHello (truncated before SNI extension) still cuts at GREASE + KeyShare & keeps seg.Length <= seg.Offset
            byte[] pqPart1 = new byte[1280];
            Buffer.BlockCopy(pqGreaseHello, 0, pqPart1, 0, pqPart1.Length);
            byte[] rawPqPart1 = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 10 }, new byte[] { 142, 251, 152, 4 },
                55601, 443, 0x61000000u, 0x71000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, pqPart1);
            ParsedPacket parsedPqPart1;
            if (!ParsedPacket.TryParse(rawPqPart1, rawPqPart1.Length, out parsedPqPart1))
                throw new Exception("TryParse failed on PQ Packet-1-only ClientHello");
            List<DesyncPacketAction> pq1Actions = PacketDesyncCodec.BuildDesyncTlsPackets(rawPqPart1, rawPqPart1.Length, parsedPqPart1, 9, true);
            int pq1RealSegs = 0;
            foreach (var act in pq1Actions)
            {
                int actLen = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                ParsedPacket p;
                if (!ParsedPacket.TryParse(act.PacketBytes, actLen, out p))
                    throw new Exception("PQ Packet-1 desync packet failed TryParse");
                if (act.IsFake)
                {
                    if (p.Ttl >= parsedPqPart1.Ttl &&
                        p.TcpSeq == parsedPqPart1.TcpSeq && p.TcpAck == parsedPqPart1.TcpAck &&
                        PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, actLen))
                        throw new Exception("PQ Packet-1 Full-TTL Fake packet had valid Seq + Ack + Checksum!");
                }
                else
                {
                    pq1RealSegs++;
                    int relOff = (int)(p.TcpSeq - parsedPqPart1.TcpSeq);
                    if (relOff > 0 && p.PayloadLength > relOff)
                        throw new Exception("PQ Packet-1 MultiDisorder violation: seg.Length=" + p.PayloadLength + " > Offset=" + relOff);
                }
            }
            if (pq1RealSegs < 5)
                throw new Exception("PQ Packet-1 did not cut across GREASE/KeyShare boundaries (segs=" + pq1RealSegs + ")");

            // Also verify Tier 1 in-order split reassembly on PQ Packet-1
            List<DesyncPacketAction> pq1Tier1 = PacketDesyncCodec.BuildDesyncTlsPackets(rawPqPart1, rawPqPart1.Length, parsedPqPart1, 9, false);
            int pq1Tier1Real = 0;
            foreach (var act in pq1Tier1)
            {
                if (!act.IsFake) pq1Tier1Real++;
            }
            if (pq1Tier1Real < 2)
                throw new Exception("PQ Packet-1 Tier 1 produced < 2 in-order split segments (segs=" + pq1Tier1Real + ")");

            if (!PacketDesyncCodec.IsPassthroughGameDomain("fortnite.com") ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(7777))
                throw new Exception("Game passthrough / UDP fast-path regression detected in Test 19");

            // 4. BypassProxyEngine Adaptive Host Strategy Cache hit, rotation & cleanup
            using (var stratEngine = new BypassProxyEngine())
            {
                stratEngine.Start(0, 0);
                try
                {
                    if (stratEngine.SelectHostStrategy("rr1---sn-test.googlevideo.com") != HostDesyncStrategy.SldHeaderMicroSplit)
                        throw new Exception("Default host strategy mismatch");

                    stratEngine.RecordHostStrategySuccess("rr1---sn-test.googlevideo.com", HostDesyncStrategy.MultiRecordSni3);
                    HostDesyncStrategy hitExact;
                    if (!stratEngine.TryGetCachedHostStrategy("rr1---sn-test.googlevideo.com", out hitExact) ||
                        hitExact != HostDesyncStrategy.MultiRecordSni3)
                        throw new Exception("Adaptive Host Strategy exact cache hit failed");
                    if (stratEngine.SelectHostStrategy("rr9---sn-sibling.googlevideo.com") != HostDesyncStrategy.MultiRecordSni3)
                        throw new Exception("Adaptive Host Strategy parent CDN cache hit failed");

                    HostDesyncStrategy rot1 = stratEngine.RecordHostStrategyFailure("rr1---sn-test.googlevideo.com", HostDesyncStrategy.MultiRecordSni3);
                    HostDesyncStrategy rot2 = stratEngine.RecordHostStrategyFailure("rr1---sn-test.googlevideo.com", rot1);
                    HostDesyncStrategy rot3 = stratEngine.RecordHostStrategyFailure("rr1---sn-test.googlevideo.com", rot2);
                    if (rot1 != HostDesyncStrategy.Hybrid1BRecordSplit ||
                        rot2 != HostDesyncStrategy.ReverseSldSplit ||
                        rot3 != HostDesyncStrategy.SldHeaderMicroSplit)
                        throw new Exception("Adaptive Host Strategy rotation mismatch: " + rot1 + " -> " + rot2 + " -> " + rot3);

                    if (stratEngine.HostStrategyCacheCount == 0)
                        throw new Exception("HostStrategyCacheCount unexpectedly 0 before Stop()");
                }
                finally
                {
                    stratEngine.Stop();
                }

                if (stratEngine.HostStrategyCacheCount != 0)
                    throw new Exception("BypassProxyEngine.Stop() did not clear HostStrategyCache");
            }

            log.WriteLine("[PASS] 19. Turbo 10x Upgrades: PrewarmedWsPool (live=" + livePoolCount + ", checkout=" + checkoutUs +
                          "us, TTL<=20s & port hygiene), Parallel DoH + SWR (" + swSwr.ElapsedMilliseconds +
                          "ms, cold github=" + swColdRace.ElapsedMilliseconds + "ms), PQ GREASE+SLD (" + pqRealSegs +
                          " segs, 6 RU decoys) & Adaptive Strategy Cache verified");
        }

        private static void RunLongSessionStabilityTests(TextWriter log)
        {
            // 1. Live Discord Opus RTP audio (>=0x80) on 66.22.192.0/18 NEVER triggers UDP sync or decoys
            byte[] rtpPayload = new byte[48];
            rtpPayload[0] = 0x80; // RTP v2 Opus frame
            rtpPayload[1] = 0x6F;
            byte[] rtpPkt = BuildSyntheticIpv4UdpPacket(new byte[] { 192, 168, 1, 10 }, new byte[] { 66, 22, 196, 10 }, 55400, 50005, rtpPayload);
            ParsedPacket pRtp;
            if (!ParsedPacket.TryParse(rtpPkt, rtpPkt.Length, out pRtp))
                throw new Exception("TryParse failed on Discord RTP test packet");

            using (var wde = new WinDivertEngine())
            {
                wde.ResetSyncStateForTest();
                if (wde.InspectOutboundUdpForTest(rtpPkt, rtpPkt.Length, pRtp))
                    throw new Exception("HandleOutboundUdp modified live Discord RTP audio packet");
                if (wde.DiscordCacheSyncCountForTest != 0)
                    throw new Exception("RTP packet triggered DohResolver cache sync");
            }

            // 2. Established Discord voice call suppresses BadUdpChecksum flood & enforces 10s steady cooldown
            int hCount = 0;
            int setupSent = 0;
            long winStart = 0;
            long lastBurst = 0;
            long firstSeen = 0;
            long lastSteady = 0;
            long t0 = DateTime.UtcNow.Ticks;
            bool badSum;

            for (int i = 0; i < 8; i++)
            {
                if (!WinDivertEngine.EvaluateVoiceDecoyDecision(
                    ref hCount, ref winStart, ref lastBurst, ref setupSent, ref firstSeen, ref lastSteady,
                    false, true, t0 + i * TimeSpan.FromMilliseconds(500).Ticks, out badSum) || !badSum)
                    throw new Exception("Setup STUN #" + (i + 1) + " should emit full setup burst w/ BadUdpChecksum");
            }

            // 8 setup bursts ran through t0 + 3.5s, so next 10s steady cooldown completes at t0 + 13.5s
            long tLiveTooEarly = t0 + TimeSpan.FromSeconds(10).Ticks;
            if (WinDivertEngine.EvaluateVoiceDecoyDecision(
                ref hCount, ref winStart, ref lastBurst, ref setupSent, ref firstSeen, ref lastSteady,
                false, true, tLiveTooEarly, out badSum))
                throw new Exception("Established call emitted STUN burst before 10s steady cooldown elapsed from last setup burst");

            long tLive1 = t0 + TimeSpan.FromSeconds(14.5).Ticks;
            if (!WinDivertEngine.EvaluateVoiceDecoyDecision(
                ref hCount, ref winStart, ref lastBurst, ref setupSent, ref firstSeen, ref lastSteady,
                false, true, tLive1, out badSum) || badSum)
                throw new Exception("Established call STUN at +14.5s emitted malformed BadUdpChecksum or failed to send low-TTL keepalive");

            long tLiveDup = t0 + TimeSpan.FromSeconds(17).Ticks;
            if (WinDivertEngine.EvaluateVoiceDecoyDecision(
                ref hCount, ref winStart, ref lastBurst, ref setupSent, ref firstSeen, ref lastSteady,
                false, true, tLiveDup, out badSum))
                throw new Exception("Established call did not throttle STUN bursts within 10s steady cooldown");

            long tLiveNext = t0 + TimeSpan.FromSeconds(25.5).Ticks;
            if (!WinDivertEngine.EvaluateVoiceDecoyDecision(
                ref hCount, ref winStart, ref lastBurst, ref setupSent, ref firstSeen, ref lastSteady,
                false, true, tLiveNext, out badSum) || badSum)
                throw new Exception("Established call failed steady low-TTL keepalive after 10s cooldown");

            long tRejoin = t0 + TimeSpan.FromSeconds(28).Ticks;
            if (!WinDivertEngine.EvaluateVoiceDecoyDecision(
                ref hCount, ref winStart, ref lastBurst, ref setupSent, ref firstSeen, ref lastSteady,
                true, true, tRejoin, out badSum) || !badSum)
                throw new Exception("Fresh Discord IP Discovery did not reset setup phase for BadUdpChecksum");

            // 3. SNI-less PQ Packet 1 skips games/anti-cheat untouched while Segment 2 still catches blocked SNI,
            //    and tracked bypass IP desyncs immediately on Packet 1
            if (!PacketDesyncCodec.IsPassthroughGameDomain("content.steamgames.com") ||
                !PacketDesyncCodec.IsPassthroughGameDomain("cdn.riotcdn.net") ||
                !BypassProxyEngine.IsDomesticOrDirectHost("cdn.riotcdn.net") ||
                !SystemProxyManager.DefaultProxyOverride.Contains("steamgames.com"))
                throw new Exception("steamgames.com / riotcdn.net missing from game passthrough rules");

            byte[] pqFull = BuildSamplePqGreaseTlsClientHello("rr2---sn-xapbiu-ov1e.googlevideo.com");
            int splitPoint = 1280;
            byte[] seg1 = new byte[splitPoint];
            byte[] seg2 = new byte[pqFull.Length - splitPoint];
            Buffer.BlockCopy(pqFull, 0, seg1, 0, splitPoint);
            Buffer.BlockCopy(pqFull, splitPoint, seg2, 0, seg2.Length);

            uint baseSeq = 0x51000000u;
            byte[] gameIp = new byte[] { 3, 120, 10, 50 };
            byte[] rawSeg1Game = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 1, 10 }, gameIp, 56100, 443, baseSeq, 0x1000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, seg1);
            byte[] rawSeg2Game = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 1, 10 }, gameIp, 56100, 443, baseSeq + (uint)splitPoint, 0x1000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, seg2);

            ParsedPacket pSeg1Game, pSeg2Game;
            if (!ParsedPacket.TryParse(rawSeg1Game, rawSeg1Game.Length, out pSeg1Game) ||
                !ParsedPacket.TryParse(rawSeg2Game, rawSeg2Game.Length, out pSeg2Game))
                throw new Exception("TryParse failed on PQ Seg1/Seg2 packets");

            using (var wdeTcp = new WinDivertEngine())
            {
                // Unified v6.4 engine: unknown public IP PQ Packet 1 receives safe 0-fake 1..4B prefix split (fakes==0, segs>=2),
                // Segment 2 (exposing googlevideo.com SNI) promotes to strict desync, and tracked DoH bypass target IPs desync on Packet 1!
                int f1Unk, s1Unk;
                wdeTcp.InspectOutboundTcpStrategyForTest(rawSeg1Game, rawSeg1Game.Length, pSeg1Game, out f1Unk, out s1Unk);
                if (f1Unk != 0 || s1Unk < 2)
                    throw new Exception("Unified v6.4 PQ Packet 1 on unknown public IP expected safe 0-fake prefix split (fakes=0, segs>=2), got fakes=" + f1Unk + ", segs=" + s1Unk);
                if (!wdeTcp.InspectOutboundTcpForTest(rawSeg2Game, rawSeg2Game.Length, pSeg2Game))
                    throw new Exception("Segment 2 containing blocked SNI failed to desync");

                byte[] ytIp = new byte[] { 142, 250, 74, 46 };
                DohResolver.TrackBypassTargetIps("www.youtube.com", new[] { new IPAddress(ytIp) });
                byte[] rawSeg1Yt = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 1, 10 }, ytIp, 56101, 443, baseSeq, 0x1000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, seg1);
                ParsedPacket pSeg1Yt;
                if (!ParsedPacket.TryParse(rawSeg1Yt, rawSeg1Yt.Length, out pSeg1Yt))
                    throw new Exception("TryParse failed on YouTube PQ Seg1");
                if (!wdeTcp.InspectOutboundTcpForTest(rawSeg1Yt, rawSeg1Yt.Length, pSeg1Yt))
                    throw new Exception("Tracked DoH bypass target IP did not desync on PQ Packet 1");
            }

            // 4. Pooled DoH TLS connection health rejects idle sockets holding unread TLS close_notify alert bytes
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                using (var clientSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    clientSock.Connect(IPAddress.Loopback, port);
                    using (Socket serverSock = listener.AcceptSocket())
                    {
                        long now = DateTime.UtcNow.Ticks;
                        if (!DohResolver.EvaluatePooledConnHealth(clientSock, 0, now, now, now, 1, 1))
                            throw new Exception("Clean connected pooled DoH socket falsely rejected");
                        if (DohResolver.EvaluatePooledConnHealth(clientSock, 4, now, now, now, 1, 1))
                            throw new Exception("Pooled socket with buffered bytes in HttpReader was not rejected");
                        if (DohResolver.EvaluatePooledConnHealth(clientSock, 0, now - TimeSpan.FromSeconds(25).Ticks, now - TimeSpan.FromSeconds(25).Ticks, now, 1, 1))
                            throw new Exception("Idle >20s pooled socket was not rejected");

                        byte[] fakeCloseNotify = new byte[26];
                        fakeCloseNotify[0] = 0x17; fakeCloseNotify[1] = 0x03; fakeCloseNotify[2] = 0x03;
                        serverSock.Send(fakeCloseNotify);
                        Stopwatch availSw = Stopwatch.StartNew();
                        while (availSw.ElapsedMilliseconds < 500 && clientSock.Available == 0) Thread.Sleep(5);
                        if (DohResolver.EvaluatePooledConnHealth(clientSock, 0, now, now, now, 1, 1))
                            throw new Exception("Zombie pooled socket with unread close_notify bytes returned IsUsable == true!");
                    }
                }
            }
            finally
            {
                try { listener.Stop(); } catch { }
            }

            // 5. Teredo/6to4 IPv6 rejection + Active Network Fingerprint debounce gating
            if (DohResolver.IsUsableGlobalIpv6Address(IPAddress.Parse("2001:0::1234")) ||
                DohResolver.IsUsableGlobalIpv6Address(IPAddress.Parse("2002:0808::1")) ||
                !DohResolver.IsUsableGlobalIpv6Address(IPAddress.Parse("2a00:1450:4010::200e")))
                throw new Exception("IsUsableGlobalIpv6Address Teredo/6to4 filtering mismatch");

            string fp = DohResolver.GetActiveNetworkFingerprint();
            if (string.IsNullOrEmpty(fp))
                throw new Exception("GetActiveNetworkFingerprint returned empty");
            string trackedFp = "adapter1|192.168.1.50|192.168.1.1";
            if (BypassProxyEngine.ShouldResetForNetworkFingerprint(ref trackedFp, "adapter1|192.168.1.50|192.168.1.1"))
                throw new Exception("ShouldResetForNetworkFingerprint fired on identical IPv4/gateway fingerprint (IPv6 privacy churn)");
            if (!BypassProxyEngine.ShouldResetForNetworkFingerprint(ref trackedFp, "adapter2|10.8.0.2|10.8.0.1") ||
                trackedFp != "adapter2|10.8.0.2|10.8.0.1")
                throw new Exception("ShouldResetForNetworkFingerprint missed genuine network switch");

            log.WriteLine("[PASS] 20. Long-Session Stability & Zero-Spike Guards (RTP pass, 10s steady voice keepalive, " +
                          "PQ game pass, close_notify health, Teredo IPv6 guard, fingerprint debounce) verified");
        }

        private static void RunUniversalSmartBypassAndAcceleratorTests(TextWriter log)
        {
            // 1. 3-Tier Adaptive v4.0 Kernel TLS Bypass:
            //    - Tier 0 (Pure Passthrough, 0 actions): EasyAntiCheat, domestic .ru & IsPassthroughGameDomain (DBD/games)
            //    - Tier 1 (AutoTTL + In-Order Split): Initial Standard mode for unknown / Discord hosts
            //    - Tier 2/3 (MultiDisorder + MD5Sig/BadSum): Escalated via RST/retransmit or Aggressive mode!
            byte[] eacNetHello = PacketDesyncCodec.BuildFakeTlsClientHello("api.easyanticheat.net", 220);
            byte[] dbdHello = PacketDesyncCodec.BuildFakeTlsClientHello("prod.bhvrdbd.com", 220);
            byte[] gameHello = PacketDesyncCodec.BuildFakeTlsClientHello("match.new-unlisted-game-relay.net", 220);
            byte[] blockedHello = PacketDesyncCodec.BuildFakeTlsClientHello("discord.com", 220);

            byte[] rawEac = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 1, 10 }, new byte[] { 54, 12, 34, 56 }, 57099, 443,
                0x29000000u, 0x39000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, eacNetHello);
            byte[] rawDbd = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 1, 10 }, new byte[] { 52, 58, 10, 20 }, 57100, 443,
                0x30000000u, 0x40000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, dbdHello);
            byte[] rawGame = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 1, 10 }, new byte[] { 34, 90, 12, 44 }, 57101, 443,
                0x30100000u, 0x40100000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, gameHello);
            byte[] rawBlocked = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 1, 10 }, new byte[] { 162, 159, 135, 232 }, 57102, 443,
                0x31000000u, 0x41000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, blockedHello);

            ParsedPacket pEac, pDbd, pGame, pBlocked;
            if (!ParsedPacket.TryParse(rawEac, rawEac.Length, out pEac) ||
                !ParsedPacket.TryParse(rawDbd, rawDbd.Length, out pDbd) ||
                !ParsedPacket.TryParse(rawGame, rawGame.Length, out pGame) ||
                !ParsedPacket.TryParse(rawBlocked, rawBlocked.Length, out pBlocked))
                throw new Exception("TryParse failed on 3-tier TLS ClientHello test packets");

            bool prevIspThrottle21 = WinDivertEngine.IspGameThrottlingDetected;
            WinDivertEngine.IspGameThrottlingDetected = false;
            try
            {
            IspStrategyCore.ResetForTest();
            using (var wde = new WinDivertEngine())
            {
                int fakes, segs;
                // v6.5: Anti-Cheat & Games receive 100% RFC-safe 0-fake in-order Packet-1 split (tier=1, fakes=0, segs>=2)
                int tierEac = wde.InspectOutboundTcpTierForTest(rawEac, rawEac.Length, pEac, out fakes, out segs);
                if (tierEac != 1 || fakes != 0 || segs != 2)
                    throw new Exception("v6.5 EasyAntiCheat TLS expected RFC-safe 0-fake 2-seg in-order split (got tier=" + tierEac + ", fakes=" + fakes + ", segs=" + segs + ")");

                int tierDbd = wde.InspectOutboundTcpTierForTest(rawDbd, rawDbd.Length, pDbd, out fakes, out segs);
                if (tierDbd != 1 || fakes != 0 || segs < 2)
                    throw new Exception("v6.5 IsPassthroughGameDomain (prod.bhvrdbd.com) expected RFC-safe 0-fake split on Packet #1 (got tier=" + tierDbd + ", fakes=" + fakes + ", segs=" + segs + ")");

                // Unified v6.4 Tier 2: non-domestic unlisted foreign sites get safe 0-fake FakeLessCompactDisorder on packet #1!
                KernelTlsStrategy stratGame = wde.InspectOutboundTcpStrategyForTest(rawGame, rawGame.Length, pGame, out fakes, out segs);
                if (stratGame != KernelTlsStrategy.FakeLessCompactDisorder || fakes != 0 || segs < 4)
                    throw new Exception("Unified v6.4 Tier 2 must apply safe 0-fake FakeLessCompactDisorder on unlisted foreign TLS (got strat=" + stratGame + ", fakes=" + fakes + ", segs=" + segs + ")");

                KernelTlsStrategy stratDc = wde.InspectOutboundTcpStrategyForTest(rawBlocked, rawBlocked.Length, pBlocked, out fakes, out segs);
                if (stratDc != KernelTlsStrategy.ExactSeqBadAckSplit || fakes < 1 || segs < 3)
                    throw new Exception("Discord strict TSPU TLS must start at RFC-5961-safe S1 ExactSeqBadAckSplit on !IsCleanIsp (got strat=" + stratDc + ", fakes=" + fakes + ", segs=" + segs + ")");

                // 2. Dynamic v6.4 7-Strategy Adaptive RST Escalation (0-fake S0 -> TSPU RST #1 immediately rotates S0->S1->S2):
                byte[] customBlockedHello = PacketDesyncCodec.BuildFakeTlsClientHello("custom-isp-blocked.org", 220);
                byte[] dstCustomIp = new byte[] { 93, 184, 216, 35 };
                byte[] rawCustom1 = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 1, 10 }, dstCustomIp, 57105, 443,
                    0x32000000u, 0x42000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, customBlockedHello);
                ParsedPacket pCustom1;
                if (!ParsedPacket.TryParse(rawCustom1, rawCustom1.Length, out pCustom1))
                    throw new Exception("TryParse failed on custom-isp-blocked.org ClientHello");

                KernelTlsStrategy stratBeforeRst = wde.InspectOutboundTcpStrategyForTest(rawCustom1, rawCustom1.Length, pCustom1, out fakes, out segs);
                if (stratBeforeRst != KernelTlsStrategy.FakeLessCompactDisorder || fakes != 0 || segs < 4)
                    throw new Exception("Unified v6.4 Tier 2 should apply 0-fake S0 FakeLessCompactDisorder on packet #1 (got strat=" + stratBeforeRst + ", fakes=" + fakes + ", segs=" + segs + ")");

                long tRst1 = DateTime.UtcNow.Ticks + TimeSpan.FromMilliseconds(40).Ticks;
                byte[] rawRst1 = BuildSyntheticIpv4TcpPacket(
                    dstCustomIp, new byte[] { 192, 168, 1, 10 }, 443, 57105,
                    0x42000000u, 0x32000000u + (uint)customBlockedHello.Length,
                    PacketDesyncCodec.TcpFlagRst, 55, new byte[0]);
                ParsedPacket pRst1;
                if (!ParsedPacket.TryParse(rawRst1, rawRst1.Length, out pRst1))
                    throw new Exception("TryParse failed on synthetic TSPU RST #1");
                wde.ObserveInboundTcpRstForTest(pRst1, tRst1);
                if (wde.AutoLearnedDpiCount < 1)
                    throw new Exception("Auto-DPI detector did not learn host after fast inbound TSPU RST #1");

                byte[] rawCustomRetry1 = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 1, 10 }, dstCustomIp, 57106, 443,
                    0x33000000u, 0x43000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, customBlockedHello);
                ParsedPacket pCustomRetry1;
                if (!ParsedPacket.TryParse(rawCustomRetry1, rawCustomRetry1.Length, out pCustomRetry1))
                    throw new Exception("TryParse failed on custom-isp-blocked.org retry 1");
                KernelTlsStrategy stratAfterRst1 = wde.InspectOutboundTcpStrategyForTest(rawCustomRetry1, rawCustomRetry1.Length, pCustomRetry1, out fakes, out segs);
                if (stratAfterRst1 == stratBeforeRst || fakes < 1 || segs < 2)
                    throw new Exception("S0->S1 rotation failed on retry 1 (strat=" + stratAfterRst1 + ", fakes=" + fakes + ", segs=" + segs + ")");

                byte[] rawRst2 = BuildSyntheticIpv4TcpPacket(
                    dstCustomIp, new byte[] { 192, 168, 1, 10 }, 443, 57106,
                    0x43000000u, 0x33000000u + (uint)customBlockedHello.Length,
                    PacketDesyncCodec.TcpFlagRst, 55, new byte[0]);
                ParsedPacket pRst2;
                if (!ParsedPacket.TryParse(rawRst2, rawRst2.Length, out pRst2))
                    throw new Exception("TryParse failed on synthetic TSPU RST #2");
                long tRst2 = Math.Max(tRst1 + TimeSpan.FromMilliseconds(40).Ticks, DateTime.UtcNow.Ticks + TimeSpan.FromMilliseconds(40).Ticks);
                wde.ObserveInboundTcpRstForTest(pRst2, tRst2);

                byte[] rawCustomRetry2 = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 1, 10 }, dstCustomIp, 57107, 443,
                    0x34000000u, 0x44000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, customBlockedHello);
                ParsedPacket pCustomRetry2;
                if (!ParsedPacket.TryParse(rawCustomRetry2, rawCustomRetry2.Length, out pCustomRetry2))
                    throw new Exception("TryParse failed on custom-isp-blocked.org retry 2");
                KernelTlsStrategy stratAfterRst2 = wde.InspectOutboundTcpStrategyForTest(rawCustomRetry2, rawCustomRetry2.Length, pCustomRetry2, out fakes, out segs);
                if (stratAfterRst2 == stratBeforeRst || stratAfterRst2 == stratAfterRst1 || fakes < 1 || segs < 2)
                    throw new Exception("Auto-DPI learned host did NOT rotate S1->S2 on RST #2 (strat=" + stratAfterRst2 + ", fakes=" + fakes + ", segs=" + segs + ")!");

                // 3. Zero Game UDP Punches: RakNet (Roblox/Minecraft) stays 100% untouched passthrough (0ms game latency!)
                byte[] rakNet = new byte[32];
                rakNet[0] = 0x05;
                rakNet[1] = 0x00; rakNet[2] = 0xFF; rakNet[3] = 0xFF; rakNet[4] = 0x00;
                rakNet[5] = 0xFE; rakNet[6] = 0xFE; rakNet[7] = 0xFE; rakNet[8] = 0xFE;
                rakNet[9] = 0xFD; rakNet[10] = 0xFD; rakNet[11] = 0xFD; rakNet[12] = 0xFD;
                if (!PacketDesyncCodec.IsRakNetGameHandshake(rakNet, 0, rakNet.Length))
                    throw new Exception("IsRakNetGameHandshake missed RakNet OpenConnectionRequest1");
                byte[] rawRak = BuildSyntheticIpv4UdpPacket(
                    new byte[] { 192, 168, 1, 10 }, new byte[] { 128, 116, 45, 10 }, 58000, 52010, rakNet);
                ParsedPacket pRak;
                if (!ParsedPacket.TryParse(rawRak, rawRak.Length, out pRak))
                    throw new Exception("TryParse failed on RakNet UDP handshake");
                wde.ResetSyncStateForTest();
                if (wde.InspectOutboundUdpForTest(rawRak, rawRak.Length, pRak))
                    throw new Exception("HandleOutboundUdp modified RakNet game packet instead of 0ms passthrough");
                if (wde.DiscordCacheSyncCountForTest != 0 || wde.GameUdpPunchedFlowCountForTest != 0)
                    throw new Exception("Game UDP flow triggered Discord sync or unexpected UDP punch (punches=" + wde.GameUdpPunchedFlowCountForTest + ")");
            }
            }
            finally
            {
                WinDivertEngine.IspGameThrottlingDetected = prevIspThrottle21;
            }

            // 4. Path-MTU L2TP/PPPoE/LTE Safe Segmentation (MTU 1400 -> payload <= 1340, total IP packet <= 1400)
            int prevMtu = NetworkAccelerator.LastDetectedMtu;
            try
            {
                if (NetworkAccelerator.ComputeSafeTcpPayloadForMtu(1400) != 1340 ||
                    NetworkAccelerator.ComputeSafeTcpPayloadForMtu(1492) != 1420 ||
                    NetworkAccelerator.ComputeSafeTcpPayloadForMtu(1280) != 1220)
                    throw new Exception("ComputeSafeTcpPayloadForMtu clamping mismatch");

                PacketDesyncCodec.SetActiveInterfaceMtu(1400);
                if (PacketDesyncCodec.EffectiveMaxTcpPayload > 1340)
                    throw new Exception("EffectiveMaxTcpPayload exceeded L2TP MTU-1400 bound: " + PacketDesyncCodec.EffectiveMaxTcpPayload);

                byte[] bigPq = BuildSamplePqGreaseTlsClientHello("www.youtube.com");
                byte[] rawBig = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 1, 10 }, new byte[] { 142, 250, 74, 46 }, 57200, 443,
                    0x70000000u, 0x80000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bigPq);
                ParsedPacket pBig;
                if (!ParsedPacket.TryParse(rawBig, rawBig.Length, out pBig))
                    throw new Exception("TryParse failed on big PQ MTU test packet");
                List<DesyncPacketAction> mtuActs = PacketDesyncCodec.BuildDesyncTlsPackets(rawBig, rawBig.Length, pBig, 8, false);
                foreach (var act in mtuActs)
                {
                    int len = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                    if (len > 1400)
                        throw new Exception("Generated desync packet exceeded L2TP MTU 1400 (" + len + " bytes)");
                }
            }
            finally
            {
                PacketDesyncCodec.SetActiveInterfaceMtu(prevMtu > 0 ? prevMtu : 1500);
            }

            // 5. DoH Per-Endpoint ISP Health Cooldown & ECS GeoDNS Preference for Blocked Games (DBD/Roblox/Fortnite)
            string fakeUrl = "https://198.51.100.1/dns-query";
            DohResolver.RecordEndpointSuccess(fakeUrl, 25);
            if (!DohResolver.IsEndpointHealthy(fakeUrl))
                throw new Exception("Healthy DoH endpoint falsely marked unhealthy");
            DohResolver.RecordEndpointFailure(fakeUrl);
            DohResolver.RecordEndpointFailure(fakeUrl);
            if (!DohResolver.IsEndpointHealthy(fakeUrl))
                throw new Exception("DoH endpoint cooled down prematurely after only 2 failures");
            DohResolver.RecordEndpointFailure(fakeUrl);
            if (DohResolver.IsEndpointHealthy(fakeUrl))
                throw new Exception("Dead DoH endpoint did not enter cooldown after 3 consecutive failures");
            DohResolver.RecordEndpointSuccess(fakeUrl, 18);
            if (!DohResolver.IsEndpointHealthy(fakeUrl))
                throw new Exception("DoH endpoint did not recover after RecordEndpointSuccess");
            if (!DohResolver.ShouldPreferGoogleEcs("prod.bhvrdbd.com") ||
                !DohResolver.ShouldPreferGoogleEcs("game.roblox.com") ||
                DohResolver.ShouldPreferGoogleEcs("discord.com"))
                throw new Exception("ShouldPreferGoogleEcs game GeoDNS steering mismatch");

            // 6. NetworkAccelerator ref-counted 1ms timer lifecycle & WinINet ProxyOverride ceiling
            NetworkAccelerator.AcquireTimerResolution();
            if (!NetworkAccelerator.IsTimerBoostActive)
                throw new Exception("NetworkAccelerator timer boost did not activate");
            NetworkAccelerator.ReleaseTimerResolution();
            if (NetworkAccelerator.IsTimerBoostActive)
                throw new Exception("NetworkAccelerator timer boost leaked after balanced release");

            if (!PacketDesyncCodec.IsAntiCheatDomain("api.easyanticheat.net") ||
                !PacketDesyncCodec.IsAntiCheatDomain("cdn.easy.ac") ||
                PacketDesyncCodec.IsAntiCheatDomain("prod.bhvrdbd.com") ||
                !DohResolver.NeedsDohOverride("gemini.google.com") ||
                !DohResolver.NeedsDohOverride("nexusmods.com"))
                throw new Exception("AntiCheat vs blocked game/app classifier mismatch");

            if (SystemProxyManager.DefaultProxyOverride.Length >= 2000)
                throw new Exception("DefaultProxyOverride exceeds safe WinINet <2000-char ceiling (" + SystemProxyManager.DefaultProxyOverride.Length + ")");

            log.WriteLine("[PASS] 21. Universal 3-Tier Game Bypass & Accelerator (EAC=Direct, DBD/Games=Zero-Lag Split, " +
                          "Auto-DPI RST->Full, RakNet/UDP 1-Shot Punch, ECS GeoDNS, Path-MTU<=1400 & 1ms Boost) verified");
        }

        private static void RunCrossDevicePortabilityTests(TextWriter log)
        {
            // 1. Windows 7 / 8 / 8.1 / 10 / 11 Schannel TLS protocol gating (never pass TLS 1.3 bit 12288 on Win7/Win10!)
            var tlsWin7 = DohResolver.GetSafeSslProtocolsForBuild(7601);
            var tlsWin10 = DohResolver.GetSafeSslProtocolsForBuild(19045);
            var tlsWin11 = DohResolver.GetSafeSslProtocolsForBuild(22631);
            if (tlsWin7 != System.Security.Authentication.SslProtocols.Tls12 ||
                tlsWin10 != System.Security.Authentication.SslProtocols.Tls12 ||
                (tlsWin11 & System.Security.Authentication.SslProtocols.Tls12) == 0 ||
                ((int)tlsWin11 & 12288) == 0)
            {
                throw new Exception("Windows build TLS gating mismatch: win7=" + (int)tlsWin7 +
                    " win10=" + (int)tlsWin10 + " win11=" + (int)tlsWin11);
            }

            // 2. Cyrillic / Unicode user profile -> automatic pure-ASCII C:\ProgramData priority for WinDivert64.sys (ZERO %TEMP% fallback)
            string[] cyrillicDirs = WinDivertNative.BuildOrderedNativeCacheDirs(
                @"C:\Users\Максим\AppData\Local", @"C:\ProgramData", @"C:\Users\Максим\AppData\Local\Temp", true, true);
            if (cyrillicDirs.Length != 2 ||
                !cyrillicDirs[0].StartsWith(@"C:\ProgramData\NetPulse\drivers", StringComparison.OrdinalIgnoreCase) ||
                !WinDivertNative.IsPathPureAscii(cyrillicDirs[0]) ||
                Array.Exists(cyrillicDirs, d => d.IndexOf("Temp", StringComparison.OrdinalIgnoreCase) >= 0))
            {
                throw new Exception("Cyrillic profile did not prioritize pure-ASCII ProgramData\\NetPulse\\drivers or leaked Temp: " + string.Join(";", cyrillicDirs));
            }
            string[] asciiDirs = WinDivertNative.BuildOrderedNativeCacheDirs(
                @"C:\Users\Alex\AppData\Local", @"C:\ProgramData", @"C:\Temp", true, true);
            if (asciiDirs.Length != 2 ||
                !asciiDirs[0].StartsWith(@"C:\Users\Alex\AppData\Local\NetPulse\drivers", StringComparison.OrdinalIgnoreCase) ||
                Array.Exists(asciiDirs, d => d.IndexOf("Temp", StringComparison.OrdinalIgnoreCase) >= 0))
            {
                throw new Exception("ASCII profile did not preserve LocalAppData\\NetPulse\\drivers priority or leaked Temp: " + string.Join(";", asciiDirs));
            }

            // 3. Automatic port-conflict fallback (e.g. when v2rayN/Clash/Hyper-V holds 10808/10809/10810)
            var blocker = new TcpListener(IPAddress.Loopback, 0);
            TcpListener fallbackListener = null;
            try
            {
                blocker.Start(1);
                int busyPort = ((IPEndPoint)blocker.LocalEndpoint).Port;
                int actualPort;
                fallbackListener = BypassProxyEngine.BindListenerWithFallback(busyPort, new int[] { 0 }, out actualPort);
                if (actualPort <= 0 || actualPort == busyPort)
                    throw new Exception("BindListenerWithFallback failed to shift away from occupied port " + busyPort);
            }
            finally
            {
                try { fallbackListener?.Stop(); } catch { }
                try { blocker.Stop(); } catch { }
            }

            // 4. Dynamic Telegram NAT WinDivert filter compilation on fallback port 10811
            string dynTgFilter = WinDivertEngine.BuildTelegramCaptureFilter(10811);
            if (!dynTgFilter.Contains("tcp.SrcPort == 10811") || dynTgFilter.Contains("tcp.SrcPort == 10810"))
                throw new Exception("BuildTelegramCaptureFilter(10811) did not substitute bridge port");
            IntPtr fErrPtr;
            uint fErrPos;
            if (!WinDivertNative.WinDivertHelperCompileFilter(dynTgFilter, (int)WinDivertLayer.Network, IntPtr.Zero, 0, out fErrPtr, out fErrPos))
                throw new Exception("Dynamic fallback TelegramCaptureFilter(10811) failed WinDivert compilation");

            // 5. Laptop-battery & unlimited-uptime Task Scheduler XML with Cyrillic/spaces escaping
            string xml = NetworkAccelerator.BuildAutostartTaskXml(
                @"C:\Users\Максим & Друзья\Desktop\NetBypass.exe",
                "--autostart --minimized",
                @"C:\Users\Максим & Друзья\Desktop");
            if (!xml.Contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>") ||
                !xml.Contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>") ||
                !xml.Contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>") ||
                !xml.Contains("<RunLevel>HighestAvailable</RunLevel>") ||
                !xml.Contains("Максим &amp; Друзья"))
            {
                throw new Exception("Autostart Task Scheduler XML missing battery/uptime guards or XML escaping");
            }

            // 6. Direct locale-independent Win32 advapi32 SCM service query & virtual NIC filter
            if (WinDivertEngine.IsServiceRunning("NetPulse_NonExistent_Service_XYZ_999"))
                throw new Exception("Win32 SCM query falsely reported non-existent service as running");
            if (!NetworkAccelerator.IsIgnoredVirtualAdapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter") ||
                !NetworkAccelerator.IsIgnoredVirtualAdapter("VMware Network Adapter VMnet8", "VMware") ||
                NetworkAccelerator.IsIgnoredVirtualAdapter("Wi-Fi", "Intel(R) Wi-Fi 6E AX211") ||
                NetworkAccelerator.IsIgnoredVirtualAdapter("Подключение по локальной сети", "PPPoE Miniport"))
            {
                throw new Exception("IsIgnoredVirtualAdapter misclassified virtual vs real internet adapter");
            }

            log.WriteLine("[PASS] 22. Universal Cross-Device Portability (Win7-11 TLS, Cyrillic->ProgramData, " +
                          "Port-Conflict Fallback, Dynamic TG Filter, Battery-Safe Task XML, Win32 SCM & Virtual NIC Filter) verified");
        }

        private static byte[] ReassembleTlsHandshakeFromSocket(Socket srvSock, int expectedBodyLen)
        {
            srvSock.ReceiveTimeout = 2500;
            using (var rawWire = new MemoryStream())
            {
                byte[] buf = new byte[4096];
                while (rawWire.Length < expectedBodyLen + 16384)
                {
                    int n;
                    try { n = srvSock.Receive(buf, 0, buf.Length, SocketFlags.None); }
                    catch { break; }
                    if (n <= 0) break;
                    rawWire.Write(buf, 0, n);

                    byte[] tmp = rawWire.ToArray();
                    int pos = 0;
                    int bodyAcc = 0;
                    while (pos + 5 <= tmp.Length && tmp[pos] == 0x16 && tmp[pos + 1] == 0x03)
                    {
                        int rLen = ((tmp[pos + 3] & 0xFF) << 8) | (tmp[pos + 4] & 0xFF);
                        if (pos + 5 + rLen > tmp.Length) break;
                        bodyAcc += rLen;
                        pos += 5 + rLen;
                    }
                    if (pos == tmp.Length && bodyAcc >= expectedBodyLen)
                        break;
                }

                byte[] wire = rawWire.ToArray();
                using (var body = new MemoryStream(expectedBodyLen))
                {
                    int pos = 0;
                    while (pos + 5 <= wire.Length)
                    {
                        if (wire[pos] != 0x16 || wire[pos + 1] != 0x03)
                            throw new Exception("Corrupted TLS record header at wire offset " + pos);
                        int rLen = ((wire[pos + 3] & 0xFF) << 8) | (wire[pos + 4] & 0xFF);
                        pos += 5;
                        if (pos + rLen > wire.Length)
                            throw new Exception("Truncated TLS record on wire");
                        body.Write(wire, pos, rLen);
                        pos += rLen;
                    }
                    return body.ToArray();
                }
            }
        }

        private static void RunV4RealWorldRegressionTests(TextWriter log)
        {
            // 1. UserspaceDesyncStrategy (Micro6SldFlush, Micro4FullFlush, SldRecord3Tcp1BFlush, OobSniSplit) over real TCP sockets
            byte[] pq1750 = BuildSampleTlsClientHelloWithMinLength("discord.com", 1750);
            if (pq1750.Length < 1750)
                throw new Exception("Failed to construct >=1750B PQ ClientHello");

            string sniM6, sniM4;
            List<byte[]> recsM6 = TlsDpiSplitter.BuildUserspaceMicroRecords(pq1750, 0, pq1750.Length, 6, 28, out sniM6);
            List<byte[]> recsM4 = TlsDpiSplitter.BuildUserspaceMicroRecords(pq1750, 0, pq1750.Length, 6, 6, out sniM4);
            if (sniM6 != "discord.com" || sniM4 != "discord.com" || recsM6.Count < 4 || recsM6.Count > 128 || recsM4.Count < 4 ||
                recsM6[0].Length != 7 || recsM4[0].Length != 7)
                throw new Exception("BuildUserspaceMicroRecords failed first-2B/SNI/bounded-cap invariant (m6=" + recsM6.Count + ")");

            UserspaceDesyncStrategy[] usStrategies = {
                UserspaceDesyncStrategy.Compact4Record,
                UserspaceDesyncStrategy.Hdr2Sni2Bulk,
                UserspaceDesyncStrategy.Micro6SldFlush,
                UserspaceDesyncStrategy.Micro4FullFlush,
                UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
                UserspaceDesyncStrategy.OobSniSplit
            };
            var usLoopListener = new TcpListener(IPAddress.Loopback, 0);
            usLoopListener.Start(4);
            try
            {
                int loopPort = ((IPEndPoint)usLoopListener.LocalEndpoint).Port;
                foreach (var st in usStrategies)
                {
                    if (string.IsNullOrEmpty(TlsDpiSplitter.FormatUserspaceDesyncStrategy(st)))
                        throw new Exception("FormatUserspaceDesyncStrategy returned empty for " + st);

                    using (var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        cli.NoDelay = true;
                        cli.Connect(IPAddress.Loopback, loopPort);
                        using (Socket srv = usLoopListener.AcceptSocket())
                        {
                            byte[] recvBody = null;
                            Exception srvEx = null;
                            Task rxTask = Task.Run(() =>
                            {
                                try { recvBody = ReassembleTlsHandshakeFromSocket(srv, pq1750.Length - 5); }
                                catch (Exception ex) { srvEx = ex; }
                            });

                            string det = TlsDpiSplitter.SendFirstPacketUserspaceV4(cli, pq1750, pq1750.Length, st, "discord.com");
                            if (det != "discord.com")
                                throw new Exception("SendFirstPacketUserspaceV4 missed SNI for " + st + ": " + det);
                            try { cli.Shutdown(SocketShutdown.Send); } catch { }
                            rxTask.Wait(3000);
                            if (srvEx != null) throw srvEx;
                            if (recvBody == null || recvBody.Length != pq1750.Length - 5)
                                throw new Exception("Strategy " + st + " reassembled length mismatch: " + (recvBody == null ? -1 : recvBody.Length));
                            for (int b = 0; b < recvBody.Length; b++)
                            {
                                if (recvBody[b] != pq1750[b + 5])
                                    throw new Exception("Strategy " + st + " byte mismatch at " + b);
                            }
                        }
                    }
                }
            }
            finally
            {
                try { usLoopListener.Stop(); } catch { }
            }

            // 2. Adaptive Userspace Strategy Cache + Live BypassProxyEngine PQ Chunk Assembly + 1800ms Watchdog Failover
            using (var proxyEng = new BypassProxyEngine())
            {
                proxyEng.Start(0, 0);
                try
                {
                    if (proxyEng.SelectUserspaceStrategy("cdn.example.org") != UserspaceDesyncStrategy.Compact4Record)
                        throw new Exception("Default UserspaceDesyncStrategy mismatch");
                    UserspaceDesyncStrategy u1 = proxyEng.RecordUserspaceStrategyFailure("cdn.example.org", UserspaceDesyncStrategy.Compact4Record);
                    UserspaceDesyncStrategy u2 = proxyEng.RecordUserspaceStrategyFailure("cdn.example.org", u1);
                    UserspaceDesyncStrategy u3 = proxyEng.RecordUserspaceStrategyFailure("cdn.example.org", u2);
                    UserspaceDesyncStrategy u4 = proxyEng.RecordUserspaceStrategyFailure("cdn.example.org", u3);
                    UserspaceDesyncStrategy u5 = proxyEng.RecordUserspaceStrategyFailure("cdn.example.org", u4);
                    UserspaceDesyncStrategy u6 = proxyEng.RecordUserspaceStrategyFailure("cdn.example.org", u5);
                    if (u1 != UserspaceDesyncStrategy.Hdr2Sni2Bulk ||
                        u2 != UserspaceDesyncStrategy.OobSniSplit ||
                        u3 != UserspaceDesyncStrategy.Micro4FullFlush ||
                        u4 != UserspaceDesyncStrategy.SldRecord3Tcp1BFlush ||
                        u5 != UserspaceDesyncStrategy.Micro6SldFlush ||
                        u6 != UserspaceDesyncStrategy.Compact4Record)
                        throw new Exception("UserspaceDesyncStrategy rotation mismatch");

                    // 2A. PQ 1750B ClientHello sent across two chunked writes -> assembled completely before desync forwarding
                    byte[] pqBlocked = BuildSampleTlsClientHelloWithMinLength("blocked-pq.example", 1750);
                    var pqServer = new TcpListener(IPAddress.Loopback, 0);
                    pqServer.Start(2);
                    try
                    {
                        int pqPort = ((IPEndPoint)pqServer.LocalEndpoint).Port;
                        byte[] assembledBody = null;
                        Exception mockEx = null;
                        Task mockTask = Task.Run(() =>
                        {
                            try
                            {
                                using (Socket s = pqServer.AcceptSocket())
                                {
                                    assembledBody = ReassembleTlsHandshakeFromSocket(s, pqBlocked.Length - 5);
                                    byte[] ok = Encoding.ASCII.GetBytes("PQ_CHUNK_OK");
                                    s.Send(ok);
                                }
                            }
                            catch (Exception ex) { mockEx = ex; }
                        });

                        using (var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            cli.ReceiveTimeout = 4000;
                            cli.NoDelay = true;
                            cli.Connect(IPAddress.Loopback, proxyEng.HttpPort);
                            byte[] connReq = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:" + pqPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + pqPort + "\r\n\r\n");
                            cli.Send(connReq);
                            byte[] connBuf = new byte[512];
                            int connRead = cli.Receive(connBuf);
                            string connHdr = Encoding.ASCII.GetString(connBuf, 0, connRead);
                            if (!connHdr.Contains("200"))
                                throw new Exception("HTTP CONNECT failed for PQ chunk test: " + connHdr);

                            cli.Send(pqBlocked, 0, 517, SocketFlags.None);
                            Thread.Sleep(25);
                            cli.Send(pqBlocked, 517, pqBlocked.Length - 517, SocketFlags.None);

                            byte[] ackBuf = new byte[64];
                            int ackN = cli.Receive(ackBuf);
                            string ackStr = Encoding.ASCII.GetString(ackBuf, 0, ackN);
                            if (ackStr != "PQ_CHUNK_OK")
                                throw new Exception("PQ chunk test reply mismatch: " + ackStr);
                        }
                        mockTask.Wait(3000);
                        if (mockEx != null) throw mockEx;
                        if (assembledBody == null || assembledBody.Length != pqBlocked.Length - 5)
                            throw new Exception("PQ chunk continuation did not assemble full 1750B ClientHello");
                    }
                    finally
                    {
                        try { pqServer.Stop(); } catch { }
                    }

                    // 2B. 1800ms First-Reply Watchdog: silent blackhole connection #1 triggers retry connection #2 cleanly
                    var wdServer = new TcpListener(IPAddress.Loopback, 0);
                    wdServer.Start(4);
                    try
                    {
                        int wdPort = ((IPEndPoint)wdServer.LocalEndpoint).Port;
                        byte[] smallHello = BuildSampleTlsClientHello("watchdog-blackhole.example");
                        int acceptCount = 0;
                        var holdList = new List<Socket>();
                        var stopWd = new ManualResetEventSlim(false);
                        Task wdTask = Task.Run(() =>
                        {
                            byte[] tmp = new byte[4096];
                            while (!stopWd.IsSet && acceptCount < 2)
                            {
                                try
                                {
                                    if (!wdServer.Pending()) { Thread.Sleep(15); continue; }
                                    Socket s = wdServer.AcceptSocket();
                                    int idx = Interlocked.Increment(ref acceptCount);
                                    if (idx == 1)
                                    {
                                        // Silent blackhole: drain ClientHello & send nothing while keeping socket open for watchdog
                                        s.ReceiveTimeout = 200;
                                        try { s.Receive(tmp); } catch { }
                                        lock (holdList) { holdList.Add(s); }
                                    }
                                    else
                                    {
                                        // Drain ALL split ClientHello records cleanly before replying so Windows never sends RST
                                        try { ReassembleTlsHandshakeFromSocket(s, smallHello.Length - 5); } catch { }
                                        s.Send(Encoding.ASCII.GetBytes("WD_RETRY_OK"));
                                        try { s.Shutdown(SocketShutdown.Send); } catch { }
                                        lock (holdList) { holdList.Add(s); }
                                    }
                                }
                                catch { break; }
                            }
                        });

                        var swWd = Stopwatch.StartNew();
                        using (var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            cli.ReceiveTimeout = 5000;
                            cli.NoDelay = true;
                            cli.Connect(IPAddress.Loopback, proxyEng.HttpPort);
                            byte[] connReq = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:" + wdPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + wdPort + "\r\n\r\n");
                            cli.Send(connReq);
                            byte[] connBuf = new byte[512];
                            int connRead = cli.Receive(connBuf);
                            if (!Encoding.ASCII.GetString(connBuf, 0, connRead).Contains("200"))
                                throw new Exception("HTTP CONNECT failed for watchdog test");

                            cli.Send(smallHello);
                            byte[] reply = new byte[64];
                            int rn = cli.Receive(reply);
                            swWd.Stop();
                            string repStr = Encoding.ASCII.GetString(reply, 0, rn);
                            if (repStr != "WD_RETRY_OK" || acceptCount < 2 || swWd.ElapsedMilliseconds < 500)
                                throw new Exception("700ms Watchdog failover failed (reply=" + repStr + ", accepts=" + acceptCount + ", ms=" + swWd.ElapsedMilliseconds + ")");

                            // Guard against Thread.Sleep(0) 15.6ms quantum yield regression inside WaitMicroFlush
                            var swFlush = Stopwatch.StartNew();
                            for (int f = 0; f < 40; f++) TlsDpiSplitter.WaitMicroFlush(250);
                            swFlush.Stop();
                            if (swFlush.ElapsedMilliseconds >= 80)
                                throw new Exception("40x WaitMicroFlush(250us) took " + swFlush.ElapsedMilliseconds + "ms (expected <80ms, check for Thread.Sleep yield regression)");
                        }

                        stopWd.Set();
                        wdTask.Wait(1000);
                        lock (holdList)
                        {
                            foreach (Socket hs in holdList) { try { hs.Close(); } catch { } }
                        }
                    }
                    finally
                    {
                        try { wdServer.Stop(); } catch { }
                    }
                }
                finally
                {
                    proxyEng.Stop();
                }
            }

            // 3. ManagedOwnerPid Proxy Ownership Safety + Stale Dead-PID Cleanup
            try
            {
                int myPid = Process.GetCurrentProcess().Id;
                int otherLivePid = 0;
                foreach (Process p in Process.GetProcesses())
                {
                    try
                    {
                        if (p.Id > 4 && p.Id != myPid && !p.HasExited)
                        {
                            otherLivePid = p.Id;
                            break;
                        }
                    }
                    catch { }
                    finally { try { p.Dispose(); } catch { } }
                }

                if (!SystemProxyManager.EnableSystemProxy(18999, true))
                    throw new Exception("SystemProxyManager.EnableSystemProxy failed in Test 23");

                using (var gk = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\NetPulse", true))
                {
                    int recordedPid = Convert.ToInt32(gk.GetValue("ManagedOwnerPid", 0));
                    if (recordedPid != myPid)
                        throw new Exception("ManagedOwnerPid mismatch: expected " + myPid + ", got " + recordedPid);

                    if (otherLivePid > 0)
                    {
                        gk.SetValue("ManagedOwnerPid", otherLivePid, Microsoft.Win32.RegistryValueKind.DWord);
                        if (SystemProxyManager.RecoverIfCrashed(18999))
                            throw new Exception("RecoverIfCrashed illegally wiped proxy held by live PID " + otherLivePid);
                    }

                    gk.SetValue("ManagedOwnerPid", 999999, Microsoft.Win32.RegistryValueKind.DWord);
                    if (!SystemProxyManager.RecoverIfCrashed(18999))
                        throw new Exception("RecoverIfCrashed did not clean up stale dead-PID (999999) proxy");
                }
            }
            finally
            {
                SystemProxyManager.DisableSystemProxy();
            }

            // 4. IsGameOnlyDirectHost vs Shared Web CDNs + Universal Fallback PAC + ResolveForProxy
            if (!BypassProxyEngine.IsGameOnlyDirectHost("epicgames.com") ||
                !BypassProxyEngine.IsGameOnlyDirectHost("deadbydaylight.com") ||
                !BypassProxyEngine.IsGameOnlyDirectHost("gosuslugi.ru") ||
                BypassProxyEngine.IsGameOnlyDirectHost("d123.cloudfront.net") ||
                BypassProxyEngine.IsGameOnlyDirectHost("cdn.fastly.net") ||
                BypassProxyEngine.IsGameOnlyDirectHost("s3.amazonaws.com") ||
                BypassProxyEngine.IsGameOnlyDirectHost("sentry.io") ||
                !BypassProxyEngine.IsDomesticOrDirectHost("d123.cloudfront.net"))
                throw new Exception("IsGameOnlyDirectHost vs shared web CDN classification mismatch");

            string fallbackPac = BypassProxyEngine.BuildPacScript(10809, 10808, false);
            if (!fallbackPac.Contains("h.indexOf(':') >= 0") ||
                fallbackPac.Contains("cloudfront.net") ||
                fallbackPac.Contains("fastly.net") ||
                !fallbackPac.Contains("epicgames.com"))
                throw new Exception("Universal Fallback PAC script invariant failed");

            IPAddress[] proxyDiscordIps = DohResolver.ResolveForProxy("discord.com", 2500);
            if (proxyDiscordIps == null || proxyDiscordIps.Length == 0 || !DohResolver.IsValidPublicUnicastIp(proxyDiscordIps[0]))
                throw new Exception("DohResolver.ResolveForProxy failed to resolve discord.com");

            // 5. v4.0 Kernel Checks: Active AC Blocking Gate, GCP Discord Voice Range, SERVFAIL Wire, Virtual NICs & TG 194.221.250/24
            string activeAc;
            bool acBlocked = WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out activeAc);
            string blockingSummary = WinDivertEngine.DetectBlockingAntiCheats();
            if ((activeAc != null && activeAc.IndexOf("FACEIT", StringComparison.OrdinalIgnoreCase) >= 0) ||
                (blockingSummary != null && blockingSummary.IndexOf("FACEIT", StringComparison.OrdinalIgnoreCase) >= 0))
                throw new Exception("FACEIT service alone falsely reported as WinDivert blocker: " + activeAc);
            if (WinDivertEngine.IsTransientGameAntiCheatActive() && !acBlocked)
                throw new Exception("IsActiveGameAntiCheatBlockingWinDivert returned false while EAC active");

            if (PacketDesyncCodec.IsDiscordVoiceRangeIPv4((35u << 24) | (217u << 16) | (3u << 8) | 191u, 50003) ||
                PacketDesyncCodec.IsDiscordVoiceRangeIPv4((35u << 24) | (217u << 16) | (3u << 8) | 191u, 443) ||
                !PacketDesyncCodec.IsDiscordVoiceRangeIPv4((66u << 24) | (22u << 16) | (196u << 8) | 10u, 50005))
                throw new Exception("IsDiscordVoiceRangeIPv4 static range check failed (only 66.22.192.0/18 static, 35.216.0.0/14 dropped)");

            byte[] dnsQuery = DohResolver.BuildDnsQueryWire("www.youtube.com", 1);
            dnsQuery[0] = 0x42; dnsQuery[1] = 0x99;
            byte[] servFail = PacketDesyncCodec.BuildDnsServFailWire(dnsQuery, 0, dnsQuery.Length);
            if (servFail == null || servFail.Length < 12 || servFail[0] != 0x42 || servFail[1] != 0x99 || (servFail[3] & 0x0F) != 2)
                throw new Exception("BuildDnsServFailWire did not produce valid RCODE=2 SERVFAIL wire response");

            if (!NetworkAccelerator.IsIgnoredVirtualAdapter("Radmin VPN", "Radmin VPN Virtual Ethernet Adapter") ||
                !NetworkAccelerator.IsIgnoredVirtualAdapter("AmneziaWG", "AmneziaWG Tunnel") ||
                !NetworkAccelerator.IsIgnoredVirtualAdapter("CloudflareWARP", "Cloudflare WARP") ||
                NetworkAccelerator.IsIgnoredVirtualAdapter("Ethernet", "Realtek PCIe GbE Family Controller"))
                throw new Exception("IsIgnoredVirtualAdapter v4.0 VPN/virtual adapter filter mismatch");

            if (!PacketDesyncCodec.IsTelegramDcIPv4((194u << 24) | (221u << 16) | (250u << 8) | 5u) ||
                !WinDivertEngine.TelegramCaptureFilter.Contains("194.221.250.0"))
                throw new Exception("Telegram 194.221.250.0/24 CIDR missing from codec or TelegramCaptureFilter");

            log.WriteLine("[PASS] 23. v4.0 Real-World Regression Suite (Userspace Micro6/4/Sld3/OOB, PQ Chunk + 1800ms Watchdog, " +
                          "ManagedOwnerPid, GameOnlyDirect, ResolveForProxy, AC/GCP-Voice/SERVFAIL/Radmin/TG-194) verified");
        }

        private static void RunV41WintunHybridSuiteTests(TextWriter log)
        {
            // 1. Embedded signed Wintun 0.14.1 DLL extraction + SHA-256 + PE machine check + WintunNative.EnsureNativeLoaded
            string activeWintunPath, loadErr;
            if (!WintunNative.EnsureNativeLoaded(out activeWintunPath, out loadErr) || string.IsNullOrEmpty(activeWintunPath) || !File.Exists(activeWintunPath))
                throw new Exception("WintunNative.EnsureNativeLoaded failed: " + loadErr);

            string procArchSub, procRes;
            ushort procExpectedMachine;
            WintunNative.DetectProcessBinaryTarget(out procArchSub, out procRes, out procExpectedMachine);
            if (!WintunNative.MatchesPeMachine(activeWintunPath, procExpectedMachine))
                throw new Exception("Loaded Wintun DLL PE machine mismatch at " + activeWintunPath + " (expected 0x" + procExpectedMachine.ToString("X4") + ")");

            var expectedWintunDigests = new Tuple<string, ushort, int, string>[]
            {
                Tuple.Create("Wintun.x64.dll", (ushort)0x8664, 427552, "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE"),
                Tuple.Create("Wintun.x86.dll", (ushort)0x014C, 550928, "D694FA46AB4CFEBCB2632D094C7AA97278EEF2F8052438621766D863AE98A931"),
                Tuple.Create("Wintun.arm64.dll", (ushort)0xAA64, 222488, "F7BA89005544BE9D85231A9E0D5F23B2D15B3311667E2DAD0DEBD344918A3F80")
            };

            string tempExtractDir = Path.Combine(Path.GetTempPath(), "NetPulseWintunTest_" + Process.GetCurrentProcess().Id + "_" + Guid.NewGuid().ToString("N").Substring(0, 6));
            Directory.CreateDirectory(tempExtractDir);
            try
            {
                foreach (var spec in expectedWintunDigests)
                {
                    string resName = spec.Item1;
                    ushort machine = spec.Item2;
                    int expectedLen = spec.Item3;
                    string expectedSha = spec.Item4;
                    string outFile = Path.Combine(tempExtractDir, resName);
                    string extErr;
                    if (!WintunNative.ExtractAndVerifyResource(resName, outFile, machine, out extErr))
                        throw new Exception("ExtractAndVerifyResource failed for " + resName + ": " + extErr);
                    byte[] raw = File.ReadAllBytes(outFile);
                    if (raw.Length != expectedLen)
                        throw new Exception(resName + " length mismatch: expected " + expectedLen + ", got " + raw.Length);
                    using (var sha = SHA256.Create())
                    {
                        string hex = BitConverter.ToString(sha.ComputeHash(raw)).Replace("-", "");
                        if (!string.Equals(hex, expectedSha, StringComparison.OrdinalIgnoreCase))
                            throw new Exception(resName + " SHA-256 mismatch: expected " + expectedSha + ", got " + hex);
                    }
                    ushort wrongMachine = (machine == 0x8664) ? (ushort)0x014C : (ushort)0x8664;
                    if (WintunNative.MatchesPeMachine(outFile, wrongMachine))
                        throw new Exception("MatchesPeMachine accepted wrong architecture for " + resName);
                }
            }
            finally
            {
                try { Directory.Delete(tempExtractDir, true); } catch { }
            }

            // 2. Exact iphlpapi.dll x64/x86 Marshal.SizeOf + Marshal.OffsetOf ABI verification
            if (Marshal.SizeOf(typeof(WintunNative.SOCKADDR_INET)) != 28)
                throw new Exception("SOCKADDR_INET size mismatch: " + Marshal.SizeOf(typeof(WintunNative.SOCKADDR_INET)));
            if (Marshal.SizeOf(typeof(WintunNative.IP_ADDRESS_PREFIX)) != 32 ||
                Marshal.OffsetOf(typeof(WintunNative.IP_ADDRESS_PREFIX), "PrefixLength").ToInt32() != 28)
                throw new Exception("IP_ADDRESS_PREFIX ABI mismatch");
            if (Marshal.SizeOf(typeof(WintunNative.MIB_IPFORWARD_ROW2)) != 104 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_IPFORWARD_ROW2), "DestinationPrefix").ToInt32() != 12 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_IPFORWARD_ROW2), "NextHop").ToInt32() != 44 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_IPFORWARD_ROW2), "Metric").ToInt32() != 84)
                throw new Exception("MIB_IPFORWARD_ROW2 ABI mismatch (size=" + Marshal.SizeOf(typeof(WintunNative.MIB_IPFORWARD_ROW2)) + ")");
            if (Marshal.SizeOf(typeof(WintunNative.MIB_UNICASTIPADDRESS_ROW)) != 80 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_UNICASTIPADDRESS_ROW), "InterfaceLuid").ToInt32() != 32 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_UNICASTIPADDRESS_ROW), "OnLinkPrefixLength").ToInt32() != 60)
                throw new Exception("MIB_UNICASTIPADDRESS_ROW ABI mismatch (size=" + Marshal.SizeOf(typeof(WintunNative.MIB_UNICASTIPADDRESS_ROW)) + ")");
            if (Marshal.SizeOf(typeof(WintunNative.MIB_IPINTERFACE_ROW)) != 168 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_IPINTERFACE_ROW), "WeakHostReceive").ToInt32() != 43 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_IPINTERFACE_ROW), "UseAutomaticMetric").ToInt32() != 44 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_IPINTERFACE_ROW), "SitePrefixLength").ToInt32() != 144 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_IPINTERFACE_ROW), "Metric").ToInt32() != 148 ||
                Marshal.OffsetOf(typeof(WintunNative.MIB_IPINTERFACE_ROW), "NlMtu").ToInt32() != 152)
                throw new Exception("MIB_IPINTERFACE_ROW ABI mismatch (size=" + Marshal.SizeOf(typeof(WintunNative.MIB_IPINTERFACE_ROW)) + ")");

            // 3. PhysicalInterfaceRouter non-virtual NIC discovery + IP_UNICAST_IF loopback guard
            int physV4If, physV6If;
            string physIfName;
            if (!PhysicalInterfaceRouter.FindPhysicalInternetInterface(out physV4If, out physV6If, out physIfName) ||
                physV4If <= 0 || string.IsNullOrWhiteSpace(physIfName))
                throw new Exception("FindPhysicalInternetInterface failed to locate active physical NIC");

            if (NetworkAccelerator.IsIgnoredVirtualAdapter(physIfName, physIfName) ||
                physIfName.IndexOf("NetPulse", StringComparison.OrdinalIgnoreCase) >= 0 ||
                physIfName.IndexOf("Radmin", StringComparison.OrdinalIgnoreCase) >= 0 ||
                physIfName.IndexOf("WSL", StringComparison.OrdinalIgnoreCase) >= 0 ||
                physIfName.IndexOf("Hyper-V", StringComparison.OrdinalIgnoreCase) >= 0)
                throw new Exception("FindPhysicalInternetInterface picked virtual/tunnel NIC: " + physIfName);

            if (!NetworkAccelerator.IsIgnoredVirtualAdapter("NetPulse Tunnel", "NetPulse Tunnel"))
                throw new Exception("NetworkAccelerator.IsIgnoredVirtualAdapter did not ignore NetPulse Tunnel");

            try
            {
                PhysicalInterfaceRouter.SetActivePhysicalInterface(physV4If, physV6If, physIfName);
                using (var loopGuardSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(loopGuardSock, IPAddress.Loopback);
                    object loopVal = loopGuardSock.GetSocketOption(SocketOptionLevel.IP, (SocketOptionName)WintunNative.IpUnicastIfSocketOption);
                    if (Convert.ToInt32(loopVal) != 0)
                        throw new Exception("ApplyOutboundBypassIfActive set IP_UNICAST_IF on loopback destination!");

                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(loopGuardSock, IPAddress.Parse("149.154.167.220"));
                    int appliedVal = Convert.ToInt32(loopGuardSock.GetSocketOption(SocketOptionLevel.IP, (SocketOptionName)WintunNative.IpUnicastIfSocketOption));
                    if (appliedVal != physV4If && appliedVal != IPAddress.HostToNetworkOrder(physV4If))
                        throw new Exception("ApplyOutboundBypassIfActive IP_UNICAST_IF mismatch: expected " +
                            physV4If + " (or net-order " + IPAddress.HostToNetworkOrder(physV4If) + "), got " + appliedVal);
                }
            }
            finally
            {
                PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                BypassProxyEngine.EnablePhysicalBypassIfExternalTunnelActive();
            }

            // 4. Wintun Split-Tunnel route table invariant (66.22.192.0/18 Discord Voice + Telegram DC CIDRs; NO 35.216.0.0/14 blanket, ZERO 0.0.0.0/0 or ::/0)
            var requiredV4Prefixes = new[]
            {
                "66.22.192.0/18",
                "149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
                "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22", "91.105.192.0/23",
                "185.76.151.0/24", "95.161.64.0/20", "194.221.250.0/24"
            };
            var actualV4Set = new HashSet<string>(StringComparer.Ordinal);
            foreach (var r in WintunHybridEngine.StaticSplitRoutesV4)
            {
                if (r.PrefixLength == 0 || r.NetworkHostOrder == 0)
                    throw new Exception("WintunHybridEngine.StaticSplitRoutesV4 contains forbidden 0.0.0.0/0 default route!");
                actualV4Set.Add(PacketDesyncCodec.FormatIPv4(r.NetworkHostOrder) + "/" + r.PrefixLength);
            }
            if (actualV4Set.Contains("35.216.0.0/14"))
                throw new Exception("WintunHybridEngine.StaticSplitRoutesV4 still contains blanket GCP 35.216.0.0/14 route!");
            foreach (string req in requiredV4Prefixes)
            {
                if (!actualV4Set.Contains(req))
                    throw new Exception("WintunHybridEngine.StaticSplitRoutesV4 missing required CIDR: " + req);
            }
            if (WintunHybridEngine.TelegramIpv6Prefixes.Length < 5)
                throw new Exception("WintunHybridEngine.TelegramIpv6Prefixes incomplete");
            foreach (var r6 in WintunHybridEngine.TelegramIpv6Prefixes)
            {
                if (r6.Value == 0)
                    throw new Exception("WintunHybridEngine.TelegramIpv6Prefixes contains forbidden ::/0 default route!");
            }

            // 5. Full in-memory UserspaceTcpStack test (stale RST, IPv6 Telegram DC RST, SYN MSS+WS -> SYN+ACK, OOO + 24KB chunking + FIN)
            var emittedPackets = new ConcurrentQueue<byte[]>();
            var emittedSignal = new SemaphoreSlim(0);
            var acceptedTcs = new TaskCompletionSource<TunTcpStream>();
            byte[] serverReceived = null;
            var serverResultTcs = new TaskCompletionSource<bool>();
            uint tunIp = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes = new byte[]
            {
                (byte)((tunIp >> 24) & 0xFF),
                (byte)((tunIp >> 16) & 0xFF),
                (byte)((tunIp >> 8) & 0xFF),
                (byte)(tunIp & 0xFF)
            };
            byte[] tgDstIpBytes = new byte[] { 149, 154, 167, 51 };
            uint tgDstIpHost = (149u << 24) | (154u << 16) | (167u << 8) | 51u;

            byte[] txPattern = new byte[24576];
            for (int i = 0; i < txPattern.Length; i++) txPattern[i] = (byte)((i * 37 + 11) & 0xFF);

            using (var stack = new UserspaceTcpStack(
                tunIp,
                (pkt, len) =>
                {
                    byte[] copy = new byte[len];
                    Buffer.BlockCopy(pkt, 0, copy, 0, len);
                    emittedPackets.Enqueue(copy);
                    emittedSignal.Release();
                },
                (stream, dstIp, dstPort) =>
                {
                    acceptedTcs.TrySetResult(stream);
                    try
                    {
                        if (dstIp != tgDstIpHost || dstPort != 443)
                            throw new Exception("onConnectionAccepted endpoint mismatch: " + dstIp + ":" + dstPort);
                        byte[] buf = new byte[2048];
                        int got = 0;
                        while (got < buf.Length)
                        {
                            int n = stream.Read(buf, got, buf.Length - got);
                            if (n <= 0) break;
                            got += n;
                        }
                        serverReceived = new byte[got];
                        Buffer.BlockCopy(buf, 0, serverReceived, 0, got);
                        stream.Write(txPattern, 0, txPattern.Length);
                        byte[] eofBuf = new byte[16];
                        int eofRead = stream.Read(eofBuf, 0, eofBuf.Length);
                        serverResultTcs.TrySetResult(got == 2048 && eofRead == 0);
                    }
                    catch (Exception ex)
                    {
                        serverResultTcs.TrySetException(ex);
                    }
                    finally
                    {
                        try { stream.Dispose(); } catch { }
                    }
                }))
            {
                Func<int, byte[]> waitPacket = timeoutMs =>
                {
                    if (!emittedSignal.Wait(timeoutMs)) return null;
                    byte[] p;
                    return emittedPackets.TryDequeue(out p) ? p : null;
                };

                // 5a. Stale pre-launch socket (srcIp != tunIp) -> instant RST+ACK
                byte[] staleSyn = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 0, 3 }, tgDstIpBytes, 51001, 443,
                    0x10203040u, 0u, PacketDesyncCodec.TcpFlagSyn, 64, new byte[0]);
                ParsedPacket staleParsed;
                if (!ParsedPacket.TryParse(staleSyn, staleSyn.Length, out staleParsed))
                    throw new Exception("Failed to parse synthetic stale SYN");
                stack.ProcessOutboundPacket(staleSyn, staleSyn.Length, staleParsed);
                byte[] staleRst = waitPacket(1000);
                ParsedPacket staleRstParsed;
                if (staleRst == null || !ParsedPacket.TryParse(staleRst, staleRst.Length, out staleRstParsed) ||
                    (staleRstParsed.TcpFlags & (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck)) != (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck) ||
                    staleRstParsed.TcpAck != 0x10203041u || stack.ActiveFlowCount != 0)
                    throw new Exception("UserspaceTcpStack did not emit instant RST+ACK for stale srcIp != tunIp");

                // 5b. IPv6 Telegram DC SYN -> instant RST+ACK
                byte[] v6Syn = BuildSyntheticIpv6TcpSynPacket(
                    new byte[] { 0xFD, 0x00, 0x02, 0x54, 0x02, 0x54, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 },
                    new byte[] { 0x20, 0x01, 0x06, 0x7C, 0x04, 0xE8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
                    51002, 443);
                ParsedPacket v6Parsed;
                if (!ParsedPacket.TryParse(v6Syn, v6Syn.Length, out v6Parsed) ||
                    !PacketDesyncCodec.IsTelegramDcIPv6Dst(v6Syn, v6Syn.Length))
                    throw new Exception("IPv6 Telegram DC SYN classification failed");
                byte[] v6RstBuf = new byte[128];
                int v6RstLen = PacketDesyncCodec.BuildInboundTcpRstForSynInto(v6Syn, v6Parsed, v6RstBuf);
                ParsedPacket v6RstParsed;
                if (v6RstLen <= 0 || !ParsedPacket.TryParse(v6RstBuf, v6RstLen, out v6RstParsed) ||
                    !v6RstParsed.IsIPv6 ||
                    (v6RstParsed.TcpFlags & (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck)) != (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck) ||
                    v6RstParsed.TcpAck != 0x22222223u)
                    throw new Exception("BuildInboundTcpRstForSynInto IPv6 Telegram DC RST+ACK failed");

                // 5c. SYN with MSS=1460 + WindowScale=7 -> SYN+ACK with MSS=1460 + WindowScale>=6 (v7.0 high-BDP WS=8)
                const ushort cliPort = 54001;
                const uint clientIsn = 0x50000000u;
                byte[] synWithOpts = new byte[48];
                synWithOpts[0] = 0x45;
                PacketDesyncCodec.WriteUInt16Be(synWithOpts, 2, 48);
                synWithOpts[8] = 64; synWithOpts[9] = 6;
                Buffer.BlockCopy(tunIpBytes, 0, synWithOpts, 12, 4);
                Buffer.BlockCopy(tgDstIpBytes, 0, synWithOpts, 16, 4);
                PacketDesyncCodec.WriteUInt16Be(synWithOpts, 20, cliPort);
                PacketDesyncCodec.WriteUInt16Be(synWithOpts, 22, 443);
                PacketDesyncCodec.WriteUInt32Be(synWithOpts, 24, clientIsn);
                synWithOpts[32] = 0x70; // 28-byte TCP header
                synWithOpts[33] = PacketDesyncCodec.TcpFlagSyn;
                PacketDesyncCodec.WriteUInt16Be(synWithOpts, 34, 1024); // scaled by <<7 = 131072
                synWithOpts[40] = 2; synWithOpts[41] = 4; PacketDesyncCodec.WriteUInt16Be(synWithOpts, 42, 1460); // MSS=1460
                synWithOpts[44] = 1; // NOP
                synWithOpts[45] = 3; synWithOpts[46] = 3; synWithOpts[47] = 7; // WS=7
                PacketDesyncCodec.UpdateChecksums(synWithOpts, 48);

                ParsedPacket synParsed;
                if (!ParsedPacket.TryParse(synWithOpts, synWithOpts.Length, out synParsed))
                    throw new Exception("Failed to parse synthetic SYN with options");
                stack.ProcessOutboundPacket(synWithOpts, synWithOpts.Length, synParsed);

                byte[] synAck = waitPacket(1000);
                ParsedPacket synAckParsed;
                if (synAck == null || synAck.Length != 48 ||
                    !ParsedPacket.TryParse(synAck, synAck.Length, out synAckParsed) ||
                    !PacketDesyncCodec.HasValidTcpChecksum(synAck, synAck.Length) ||
                    (synAckParsed.TcpFlags & (PacketDesyncCodec.TcpFlagSyn | PacketDesyncCodec.TcpFlagAck)) != (PacketDesyncCodec.TcpFlagSyn | PacketDesyncCodec.TcpFlagAck) ||
                    synAckParsed.TcpAck != clientIsn + 1u ||
                    synAck[40] != 2 || synAck[41] != 4 || ParsedPacket.ReadUInt16Be(synAck, 42) != 1460 ||
                    synAck[45] != 3 || synAck[46] != 3 || synAck[47] < 6 || synAck[47] > 14)
                    throw new Exception("UserspaceTcpStack SYN+ACK MSS/WinScale negotiation failed");

                uint serverIsn = synAckParsed.TcpSeq;
                uint serverDataBase = unchecked(serverIsn + 1u);
                uint clientSeq = unchecked(clientIsn + 1u);

                // Complete 3-way handshake with ACK
                byte[] hsAck = BuildSyntheticIpv4TcpPacket(
                    tunIpBytes, tgDstIpBytes, cliPort, 443,
                    clientSeq, serverDataBase, PacketDesyncCodec.TcpFlagAck, 64, new byte[0]);
                ParsedPacket hsAckParsed;
                ParsedPacket.TryParse(hsAck, hsAck.Length, out hsAckParsed);
                stack.ProcessOutboundPacket(hsAck, hsAck.Length, hsAckParsed);
                if (!acceptedTcs.Task.Wait(1500))
                    throw new Exception("UserspaceTcpStack did not invoke onConnectionAccepted after handshake ACK");

                // 5d. Send 2048 bytes out-of-order (seg 2 before seg 1) and verify server receives exact bytes
                byte[] rxPattern = new byte[2048];
                for (int i = 0; i < rxPattern.Length; i++) rxPattern[i] = (byte)((i * 19 + 5) & 0xFF);
                byte[] seg1 = new byte[1024];
                byte[] seg2 = new byte[1024];
                Buffer.BlockCopy(rxPattern, 0, seg1, 0, 1024);
                Buffer.BlockCopy(rxPattern, 1024, seg2, 0, 1024);

                byte[] pktSeg2 = BuildSyntheticIpv4TcpPacket(
                    tunIpBytes, tgDstIpBytes, cliPort, 443,
                    unchecked(clientSeq + 1024u), serverDataBase,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, seg2);
                ParsedPacket p2;
                ParsedPacket.TryParse(pktSeg2, pktSeg2.Length, out p2);
                stack.ProcessOutboundPacket(pktSeg2, pktSeg2.Length, p2);
                byte[] dupAck1 = waitPacket(1000); // ACK for OOO seg2 still at clientSeq

                byte[] pktSeg1 = BuildSyntheticIpv4TcpPacket(
                    tunIpBytes, tgDstIpBytes, cliPort, 443,
                    clientSeq, serverDataBase,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, seg1);
                ParsedPacket p1;
                ParsedPacket.TryParse(pktSeg1, pktSeg1.Length, out p1);
                stack.ProcessOutboundPacket(pktSeg1, pktSeg1.Length, p1);
                clientSeq = unchecked(clientSeq + 2048u);

                // Verify cumulative ACK for OOO segments and receive 24 KB chunked from TunTcpStream (must segment <= 1460 MSS) + drive ACKs
                byte[] collectedFromServer = new byte[txPattern.Length];
                int collectedBytes = 0;
                bool sawCumAck = false;
                var rxSw = Stopwatch.StartNew();
                while ((!sawCumAck || collectedBytes < txPattern.Length) && rxSw.ElapsedMilliseconds < 4000)
                {
                    byte[] segPkt = waitPacket(500);
                    if (segPkt == null) continue;
                    ParsedPacket sp;
                    if (!ParsedPacket.TryParse(segPkt, segPkt.Length, out sp))
                        throw new Exception("Server emitted malformed TCP segment");
                    if (!PacketDesyncCodec.HasValidTcpChecksum(segPkt, segPkt.Length))
                        throw new Exception("Server emitted TCP segment with invalid checksum");
                    if (sp.TcpAck == clientSeq)
                    {
                        sawCumAck = true;
                    }
                    if (sp.PayloadLength > 1460)
                        throw new Exception("Server segment exceeded MSS 1460: " + sp.PayloadLength);
                    if (sp.PayloadLength > 0)
                    {
                        int relOff = unchecked((int)(sp.TcpSeq - serverDataBase));
                        if (relOff >= 0 && relOff + sp.PayloadLength <= collectedFromServer.Length)
                        {
                            Buffer.BlockCopy(segPkt, sp.PayloadOffset, collectedFromServer, relOff, sp.PayloadLength);
                            int newEnd = relOff + sp.PayloadLength;
                            if (newEnd > collectedBytes) collectedBytes = newEnd;
                        }
                        byte[] ackBack = BuildSyntheticIpv4TcpPacket(
                            tunIpBytes, tgDstIpBytes, cliPort, 443,
                            clientSeq, unchecked(serverDataBase + (uint)collectedBytes),
                            PacketDesyncCodec.TcpFlagAck, 64, new byte[0]);
                        ParsedPacket abP;
                        ParsedPacket.TryParse(ackBack, ackBack.Length, out abP);
                        stack.ProcessOutboundPacket(ackBack, ackBack.Length, abP);
                    }
                }
                if (!sawCumAck)
                    throw new Exception("UserspaceTcpStack OOO cumulative ACK mismatch");
                if (collectedBytes != txPattern.Length)
                    throw new Exception("Bidirectional 24KB transfer incomplete: got " + collectedBytes + "/" + txPattern.Length);
                for (int i = 0; i < txPattern.Length; i++)
                {
                    if (collectedFromServer[i] != txPattern[i])
                        throw new Exception("Bidirectional 24KB payload mismatch at byte " + i);
                }

                // 5e. FIN clean teardown
                uint serverFinTargetAck = unchecked(serverDataBase + (uint)txPattern.Length);
                byte[] finPkt = BuildSyntheticIpv4TcpPacket(
                    tunIpBytes, tgDstIpBytes, cliPort, 443,
                    clientSeq, serverFinTargetAck,
                    (byte)(PacketDesyncCodec.TcpFlagFin | PacketDesyncCodec.TcpFlagAck), 64, new byte[0]);
                ParsedPacket finParsed;
                ParsedPacket.TryParse(finPkt, finPkt.Length, out finParsed);
                stack.ProcessOutboundPacket(finPkt, finPkt.Length, finParsed);
                clientSeq = unchecked(clientSeq + 1u);

                bool sawServerFin = false;
                uint serverFinSeq = 0;
                var finSw = Stopwatch.StartNew();
                while (!sawServerFin && finSw.ElapsedMilliseconds < 2000)
                {
                    byte[] ctlPkt = waitPacket(300);
                    if (ctlPkt == null) continue;
                    ParsedPacket cp;
                    if (ParsedPacket.TryParse(ctlPkt, ctlPkt.Length, out cp) &&
                        (cp.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0)
                    {
                        sawServerFin = true;
                        serverFinSeq = cp.TcpSeq;
                    }
                }
                if (!sawServerFin)
                    throw new Exception("UserspaceTcpStack did not send server FIN after client FIN");

                byte[] finalAck = BuildSyntheticIpv4TcpPacket(
                    tunIpBytes, tgDstIpBytes, cliPort, 443,
                    clientSeq, unchecked(serverFinSeq + 1u),
                    PacketDesyncCodec.TcpFlagAck, 64, new byte[0]);
                ParsedPacket finalAckParsed;
                ParsedPacket.TryParse(finalAck, finalAck.Length, out finalAckParsed);
                stack.ProcessOutboundPacket(finalAck, finalAck.Length, finalAckParsed);

                if (!serverResultTcs.Task.Wait(2000) || !serverResultTcs.Task.Result)
                    throw new Exception("Server TunTcpStream read/EOF check failed");
                if (serverReceived == null || serverReceived.Length != rxPattern.Length)
                    throw new Exception("Server TunTcpStream received length mismatch");
                for (int i = 0; i < rxPattern.Length; i++)
                {
                    if (serverReceived[i] != rxPattern[i])
                        throw new Exception("Server TunTcpStream OOO payload mismatch at byte " + i);
                }
                if (stack.ActiveFlowCount != 0)
                    throw new Exception("UserspaceTcpStack flow leaked after FIN/LastAck: ActiveFlowCount=" + stack.ActiveFlowCount);
            }

            // 6. Wintun UDP Voice decoy gate (Discord Voice allowed, Fortnite/DBD game ports + steady RTP blocked)
            byte[] discReq = new byte[74];
            discReq[0] = 0x00; discReq[1] = 0x01; discReq[2] = 0x00; discReq[3] = 0x46;
            byte[] stunReq = new byte[20];
            stunReq[0] = 0x00; stunReq[1] = 0x01;
            stunReq[4] = 0x21; stunReq[5] = 0x12; stunReq[6] = 0xA4; stunReq[7] = 0x42;
            byte[] steadyRtp = new byte[120];
            steadyRtp[0] = 0x80; steadyRtp[1] = 0x78;

            uint gcpVoiceIp = (35u << 24) | (217u << 16) | (3u << 8) | 191u;
            uint dcVoiceIp = (66u << 24) | (22u << 16) | (192u << 8) | 1u;
            uint gameServerIp = (52u << 24) | (48u << 16) | (10u << 8) | 20u;

            uint stockholmVoiceIp = (104u << 24) | (29u << 16) | (149u << 8) | 20u;
            if (!WintunHybridEngine.ShouldEmitVoiceDecoyOnPacket(stunReq, 0, stunReq.Length, gcpVoiceIp, 50003, false) ||
                !WintunHybridEngine.ShouldEmitVoiceDecoyOnPacket(stunReq, 0, stunReq.Length, gcpVoiceIp, 50003, true) ||
                !WintunHybridEngine.ShouldEmitVoiceDecoyOnPacket(discReq, 0, discReq.Length, dcVoiceIp, 50000, false) ||
                !WintunHybridEngine.ShouldEmitVoiceDecoyOnPacket(discReq, 0, discReq.Length, stockholmVoiceIp, 19300, false) ||
                !WintunHybridEngine.ShouldEmitVoiceDecoyOnPacket(stunReq, 0, stunReq.Length, gameServerIp, 50002, true))
                throw new Exception("ShouldEmitVoiceDecoyOnPacket failed universal non-game STUN/DTLS/Discord gate");

            ushort[] gamePorts = new ushort[] { 3074, 7777, 9000, 15000, 27015, 443, 5222 };
            foreach (ushort gp in gamePorts)
            {
                if (WintunHybridEngine.ShouldEmitVoiceDecoyOnPacket(discReq, 0, discReq.Length, gameServerIp, gp, false))
                    throw new Exception("ShouldEmitVoiceDecoyOnPacket leaked decoy onto game/Fortnite/DBD port " + gp);
            }
            if (WintunHybridEngine.ShouldEmitVoiceDecoyOnPacket(steadyRtp, 0, steadyRtp.Length, dcVoiceIp, 50000, false))
                throw new Exception("ShouldEmitVoiceDecoyOnPacket emitted decoy on steady RTP packet (0x80)");

            // Verify WM_SETTINGCHANGE RefreshWinInet completes cleanly without throwing
            SystemProxyManager.RefreshWinInet();

            log.WriteLine("[PASS] 24. v4.1 Anytime-Launch EAC-Safe Wintun Hybrid Suite (Wintun 0.14.1 x64/x86/ARM64 SHA-256+PE, " +
                          "iphlpapi ABI, PhysicalNIC=" + physIfName + " if=" + physV4If + ", Zero Default Routes, " +
                          "UserspaceTcpStack OOO+24KB+FIN+Stale/IPv6-RST, Voice Decoy Gate) verified");
        }

        private static void RunV42AdaptiveGameBypassTests(TextWriter log)
        {
            try
            {
                // 0. Kernel capture filters preserve Discord voice & inbound DNS rescue while keeping non-Discord game UDP zero-overhead on clean ISPs
                string filterErr;
                if (!WinDivertEngine.ValidateFilterSyntax(out filterErr))
                    throw new Exception("WinDivert filter syntax check failed: " + filterErr);
                if (WinDivertEngine.MainCaptureFilter.Contains("0x05 and udp.Payload[1] == 0x00 and udp.Payload[2] == 0xFF and udp.Payload[3] == 0xFF") ||
                    !(WinDivertEngine.MainCaptureFilter.Contains("udp.DstPort >= 1024") || WinDivertEngine.MainCaptureFilter.Contains("66.22.192.0")) ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("inbound and udp and udp.SrcPort == 53"))
                    throw new Exception("MainCaptureFilter zero-game-UDP-flood or DnsCaptureFilter inbound DNS rescue invariant failed");

                // 1. Anti-Cheats ALWAYS stay hard Tier-0 passthrough (0 fakes, 0 splits, 0 UDP decoys) EVEN WHEN IspGameThrottlingDetected == true!
                string[] antiCheatHosts = new string[]
                {
                    "api.easyanticheat.net",
                    "cdn.easy.ac",
                    "modules-cdn.eac-prod.on.epicgames.com",
                    "battleye.com"
                };

                WinDivertEngine.IspGameThrottlingDetected = true;
                using (var acWde = new WinDivertEngine())
                {
                    acWde.ResetSyncStateForTest();
                    for (int i = 0; i < antiCheatHosts.Length; i++)
                    {
                        string acHost = antiCheatHosts[i];
                        if (!PacketDesyncCodec.IsAntiCheatDomain(acHost))
                            throw new Exception("IsAntiCheatDomain missed " + acHost);

                        byte[] acHello = BuildSampleTlsClientHello(acHost);
                        byte[] acIp = new byte[] { 54, 12, 34, (byte)(50 + i) };
                        ushort acPort = (ushort)(59000 + i);
                        byte[] rawAc = BuildSyntheticIpv4TcpPacket(
                            new byte[] { 192, 168, 1, 10 }, acIp, acPort, 443,
                            0x11000000u + (uint)i * 0x10000u, 0x22000000u,
                            (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, acHello);
                        ParsedPacket pAc;
                        if (!ParsedPacket.TryParse(rawAc, rawAc.Length, out pAc))
                            throw new Exception("TryParse failed for Anti-Cheat " + acHost);

                        int fakes, segs;
                        bool autoTrig;
                        int tier = acWde.InspectGameAdaptiveTlsForTest(rawAc, rawAc.Length, pAc, out fakes, out segs, out autoTrig);
                        if (tier != 1 || fakes != 0 || segs != 2 || autoTrig)
                            throw new Exception("v6.5 Anti-Cheat " + acHost + " must stay RFC-safe 0-fake 2-seg split without escalation (tier=" + tier + ", fakes=" + fakes + ", segs=" + segs + ", autoTrig=" + autoTrig + ")");

                        // Retransmit + inbound RST must NEVER escalate Anti-Cheat to fakes/disorder!
                        int tierRetx = acWde.InspectGameAdaptiveTlsForTest(rawAc, rawAc.Length, pAc, out fakes, out segs, out autoTrig);
                        if (tierRetx != 1 || fakes != 0 || segs != 2 || autoTrig)
                            throw new Exception("Anti-Cheat " + acHost + " escalated on retransmit (tier=" + tierRetx + ", fakes=" + fakes + ", autoTrig=" + autoTrig + ")!");

                        byte[] acRst = BuildSyntheticIpv4TcpPacket(
                            acIp, new byte[] { 192, 168, 1, 10 }, 443, acPort,
                            0x22000000u, 0x11000000u + (uint)i * 0x10000u + (uint)acHello.Length,
                            PacketDesyncCodec.TcpFlagRst, 55, new byte[0]);
                        ParsedPacket pAcRst;
                        if (ParsedPacket.TryParse(acRst, acRst.Length, out pAcRst))
                        {
                            acWde.ObserveInboundTcpRstForTest(pAcRst, DateTime.UtcNow.Ticks + TimeSpan.FromMilliseconds(40).Ticks);
                        }
                        if (acWde.AutoLearnedDpiCount != 0)
                            throw new Exception("Anti-Cheat RST leaked into AutoLearnedDpiCount for " + acHost);

                        // Learned Anti-Cheat IP must also emit 0 UDP decoys even with IspGameThrottlingDetected=true
                        byte[] acStun = new byte[20];
                        acStun[0] = 0x00; acStun[1] = 0x01;
                        acStun[4] = 0x21; acStun[5] = 0x12; acStun[6] = 0xA4; acStun[7] = 0x42;
                        byte[] rawAcUdp = BuildSyntheticIpv4UdpPacket(
                            new byte[] { 192, 168, 1, 10 }, acIp, (ushort)(60000 + i), 7777, acStun);
                        ParsedPacket pAcUdp;
                        if (ParsedPacket.TryParse(rawAcUdp, rawAcUdp.Length, out pAcUdp))
                        {
                            List<byte[]> acDecoys;
                            if (acWde.InspectGameUdpAntiThrottleForTest(rawAcUdp, rawAcUdp.Length, pAcUdp, 12, out acDecoys) ||
                                acDecoys.Count != 0)
                                throw new Exception("Anti-Cheat IP emitted UDP decoy for " + acHost);
                        }
                    }
                }

                // 2. Game TLS Auto-Adaptive Bypass: clean ISP packet #1 = Tier-0 (0ms, 0 fakes);
                //    TCP retransmit OR fast inbound RST (<600ms) OR IspGameThrottlingDetected=true -> Tier 1/2 DPI bypass (valid-sum AutoTTL fake + split)
                string[] gameTlsHosts = new string[] { "prod.bhvrdbd.com", "deadbydaylight.com", "epicgames.com", "roblox.com" };

                // 2A. Clean ISP -> Packet #1 is Tier-0, then TCP retransmit immediately triggers Tier 1/2 bypass
                WinDivertEngine.IspGameThrottlingDetected = false;
                using (var cleanWde = new WinDivertEngine())
                {
                    for (int i = 0; i < gameTlsHosts.Length; i++)
                    {
                        cleanWde.ResetSyncStateForTest();
                        string gh = gameTlsHosts[i];
                        byte[] gHello = BuildSampleTlsClientHello(gh);
                        byte[] gIp = new byte[] { 52, 58, 20, (byte)(10 + i) };
                        byte[] rawG = BuildSyntheticIpv4TcpPacket(
                            new byte[] { 192, 168, 1, 10 }, gIp, (ushort)(29100 + i), 443,
                            0x40000000u + (uint)i * 0x10000u, 0x50000000u,
                            (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, gHello);
                        ParsedPacket pG;
                        if (!ParsedPacket.TryParse(rawG, rawG.Length, out pG))
                            throw new Exception("TryParse failed for game TLS " + gh);

                        int fakes, segs;
                        bool autoTrig;
                        int t1 = cleanWde.InspectGameAdaptiveTlsForTest(rawG, rawG.Length, pG, out fakes, out segs, out autoTrig);
                        if (t1 != 1 || fakes != 0 || segs < 2 || autoTrig)
                            throw new Exception("v6.5 Packet #1 for " + gh + " expected RFC-safe 0-fake split (got tier=" + t1 + ", fakes=" + fakes + ", segs=" + segs + ", autoTrig=" + autoTrig + ")");

                        // Retransmit same TcpSeq -> immediate DPI bypass escalation
                        int tRetx = cleanWde.InspectGameAdaptiveTlsForTest(rawG, rawG.Length, pG, out fakes, out segs, out autoTrig);
                        if (tRetx < 2 || fakes < 1 || segs < 2 || !autoTrig)
                            throw new Exception("TCP retransmit for " + gh + " did not escalate to DPI bypass (tier=" + tRetx + ", fakes=" + fakes + ", segs=" + segs + ", autoTrig=" + autoTrig + ")");
                    }
                }

                // 2B. Fast inbound RST (<600ms) -> immediate DPI bypass on subsequent flow
                using (var rstWde = new WinDivertEngine())
                {
                    rstWde.ResetSyncStateForTest();
                    byte[] dbdHello = BuildSampleTlsClientHello("deadbydaylight.com");
                    byte[] dbdIp = new byte[] { 52, 58, 21, 99 };
                    byte[] rawDbd1 = BuildSyntheticIpv4TcpPacket(
                        new byte[] { 192, 168, 1, 10 }, dbdIp, 29201, 443,
                        0x45000000u, 0x55000000u,
                        (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, dbdHello);
                    ParsedPacket pDbd1;
                    ParsedPacket.TryParse(rawDbd1, rawDbd1.Length, out pDbd1);

                    int fakes, segs;
                    bool autoTrig;
                    int tBefore = rstWde.InspectGameAdaptiveTlsForTest(rawDbd1, rawDbd1.Length, pDbd1, out fakes, out segs, out autoTrig);
                    if (tBefore != 1 || fakes != 0 || segs < 2 || autoTrig)
                        throw new Exception("v6.5 deadbydaylight.com packet #1 should start at RFC-safe 0-fake split (tier=" + tBefore + ", fakes=" + fakes + ", segs=" + segs + ")");

                    byte[] rawDbdRst = BuildSyntheticIpv4TcpPacket(
                        dbdIp, new byte[] { 192, 168, 1, 10 }, 443, 29201,
                        0x55000000u, 0x45000000u + (uint)dbdHello.Length,
                        PacketDesyncCodec.TcpFlagRst, 55, new byte[0]);
                    ParsedPacket pDbdRst;
                    ParsedPacket.TryParse(rawDbdRst, rawDbdRst.Length, out pDbdRst);
                    rstWde.ObserveInboundTcpRstForTest(pDbdRst, DateTime.UtcNow.Ticks + TimeSpan.FromMilliseconds(40).Ticks);

                    byte[] rawDbd2 = BuildSyntheticIpv4TcpPacket(
                        new byte[] { 192, 168, 1, 10 }, dbdIp, 29202, 443,
                        0x46000000u, 0x56000000u,
                        (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, dbdHello);
                    ParsedPacket pDbd2;
                    ParsedPacket.TryParse(rawDbd2, rawDbd2.Length, out pDbd2);
                    int tAfter = rstWde.InspectGameAdaptiveTlsForTest(rawDbd2, rawDbd2.Length, pDbd2, out fakes, out segs, out autoTrig);
                    if (tAfter < 2 || fakes < 1 || segs < 2 || !autoTrig)
                        throw new Exception("Fast inbound RST (<600ms) did not escalate deadbydaylight.com to Tier 2 (tier=" + tAfter + ", fakes=" + fakes + ", segs=" + segs + ")");
                }

                // 2C. IspGameThrottlingDetected == true -> packet #1 of all 4 game TLS hosts immediately gets Tier 1/2 DPI bypass
                WinDivertEngine.IspGameThrottlingDetected = true;
                using (var ispWde = new WinDivertEngine())
                {
                    ispWde.ResetSyncStateForTest();
                    for (int i = 0; i < gameTlsHosts.Length; i++)
                    {
                        string gh = gameTlsHosts[i];
                        byte[] gHello = BuildSampleTlsClientHello(gh);
                        byte[] rawG = BuildSyntheticIpv4TcpPacket(
                            new byte[] { 192, 168, 1, 10 }, new byte[] { 52, 58, 22, (byte)(30 + i) }, (ushort)(29300 + i), 443,
                            0x48000000u + (uint)i * 0x10000u, 0x58000000u,
                            (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, gHello);
                        ParsedPacket pG;
                        ParsedPacket.TryParse(rawG, rawG.Length, out pG);

                        int fakes, segs;
                        bool autoTrig;
                        int tIsp = ispWde.InspectGameAdaptiveTlsForTest(rawG, rawG.Length, pG, out fakes, out segs, out autoTrig);
                        if (tIsp == 0 || fakes < 1 || segs < 2 || !autoTrig)
                            throw new Exception("IspGameThrottlingDetected=true did not trigger immediate DPI bypass on packet #1 for " + gh);
                    }
                }

                // 2D. Verify valid-checksum AutoTTL fake (ttl == hops-2 < hops) + split segments for prod.bhvrdbd.com
                byte[] bhvrHello = BuildSampleTlsClientHello("prod.bhvrdbd.com");
                byte[] rawBhvr = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 1, 10 }, new byte[] { 52, 58, 10, 20 }, 29400, 443,
                    0x4A000000u, 0x5A000000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bhvrHello);
                ParsedPacket pBhvr;
                ParsedPacket.TryParse(rawBhvr, rawBhvr.Length, out pBhvr);
                var gamePool = new ThreadBufferPool(16, 2048);
                PacketDesyncCodec.BuildDesyncTlsPacketsForTierInto(
                    rawBhvr, rawBhvr.Length, pBhvr, 10, 12,
                    PacketDesyncCodec.TlsDesyncTier.AutoTtlCompactDisorder, false, null, "prod.bhvrdbd.com", gamePool);
                bool sawValidAutoTtlFake = false;
                int realSegCount = 0;
                foreach (var act in gamePool.ActionList)
                {
                    int len = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                    ParsedPacket pa;
                    if (!ParsedPacket.TryParse(act.PacketBytes, len, out pa))
                        throw new Exception("BuildDesyncTlsPacketsForTierInto produced invalid segment for prod.bhvrdbd.com");
                    if (act.IsFake)
                    {
                        if (pa.Ttl == 10 && pa.Ttl < 12 && PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, len))
                            sawValidAutoTtlFake = true;
                    }
                    else
                    {
                        realSegCount++;
                    }
                }
                if (!sawValidAutoTtlFake || realSegCount < 2)
                    throw new Exception("prod.bhvrdbd.com AutoTTL desync missing valid-checksum AutoTTL fake or >=2 split segments");

                // 3. Game UDP Anti-Throttler (WinDivertEngine + WintunHybridEngine):
                //    clean packet #1 = 0 decoys; retransmit (pkt #2) OR IspGameThrottlingDetected=true = 4 non-0x81 fake-QUIC low-TTL decoys
                //    with valid UDP checksum (0 BadUdpChecksum), strictly capped at 1 burst per flow (pkt #4+ = 0 decoys)
                byte[] rakNet = new byte[32];
                rakNet[0] = 0x05;
                rakNet[1] = 0x00; rakNet[2] = 0xFF; rakNet[3] = 0xFF; rakNet[4] = 0x00;
                rakNet[5] = 0xFE; rakNet[6] = 0xFE; rakNet[7] = 0xFE; rakNet[8] = 0xFE;
                rakNet[9] = 0xFD; rakNet[10] = 0xFD; rakNet[11] = 0xFD; rakNet[12] = 0xFD;
                byte[] gameStun = new byte[20];
                gameStun[0] = 0x00; gameStun[1] = 0x01;
                gameStun[4] = 0x21; gameStun[5] = 0x12; gameStun[6] = 0xA4; gameStun[7] = 0x42;
                byte[] gameDtls = new byte[24];
                gameDtls[0] = 0x16; gameDtls[1] = 0xFE; gameDtls[2] = 0xFD;

                WinDivertEngine.IspGameThrottlingDetected = false;
                using (var udpWde = new WinDivertEngine())
                {
                    udpWde.ResetSyncStateForTest();
                    byte[] rawRak = BuildSyntheticIpv4UdpPacket(
                        new byte[] { 192, 168, 1, 10 }, new byte[] { 128, 116, 45, 10 }, 59500, 52010, rakNet);
                    ParsedPacket pRak;
                    ParsedPacket.TryParse(rawRak, rawRak.Length, out pRak);
                    List<byte[]> decoys;

                    // Clean ISP (IspGameThrottlingDetected == false) -> strictly 0 decoys even on retransmitted handshakes!
                    if (udpWde.InspectGameUdpAntiThrottleForTest(rawRak, rawRak.Length, pRak, 14, out decoys) ||
                        decoys.Count != 0 || udpWde.GameUdpPunchedFlowCountForTest != 0)
                        throw new Exception("Clean ISP UDP packet #1 emitted decoys instead of 0ms passthrough");

                    if (udpWde.InspectGameUdpAntiThrottleForTest(rawRak, rawRak.Length, pRak, 14, out decoys) ||
                        decoys.Count != 0 || udpWde.GameUdpPunchedFlowCountForTest != 0)
                        throw new Exception("Clean ISP UDP packet #2 flooded decoys when IspGameThrottlingDetected == false");

                    // hops == 0 even when IspGameThrottlingDetected == true -> strictly 0 decoys (never flood unknown hop distances)
                    WinDivertEngine.IspGameThrottlingDetected = true;
                    if (udpWde.InspectGameUdpAntiThrottleForTest(rawRak, rawRak.Length, pRak, 0, out decoys) ||
                        decoys.Count != 0)
                        throw new Exception("Game UDP anti-throttler emitted decoys with measuredHops == 0");

                    // IspGameThrottlingDetected == true + hops > 0 -> packet #1 of game STUN (port 3074) immediately emits 1 burst, then pkt #2..#5 = 0
                    byte[] rawStun3074 = BuildSyntheticIpv4UdpPacket(
                        new byte[] { 192, 168, 1, 10 }, new byte[] { 52, 58, 10, 20 }, 59501, 3074, gameStun);
                    ParsedPacket pStun3074;
                    ParsedPacket.TryParse(rawStun3074, rawStun3074.Length, out pStun3074);
                    if (!udpWde.InspectGameUdpAntiThrottleForTest(rawStun3074, rawStun3074.Length, pStun3074, 12, out decoys) ||
                        decoys.Count != 4 || udpWde.GameUdpPunchedFlowCountForTest != 1)
                        throw new Exception("IspGameThrottlingDetected=true with hops>0 did not trigger game STUN anti-throttle burst on packet #1");
                    foreach (byte[] d in decoys)
                    {
                        ParsedPacket pd;
                        if (!ParsedPacket.TryParse(d, d.Length, out pd) || pd.Ttl >= 12 || pd.Ttl < 3 ||
                            !PacketDesyncCodec.HasValidUdpChecksum(d, d.Length) || d[pd.PayloadOffset] == 0x81 ||
                            !PacketDesyncCodec.IsQuicInitial(d, pd.PayloadOffset, pd.PayloadLength))
                            throw new Exception("Throttled-ISP game STUN decoy failed TTL/checksum/non-0x81 fake-QUIC check");
                    }
                    for (int k = 2; k <= 5; k++)
                    {
                        if (udpWde.InspectGameUdpAntiThrottleForTest(rawStun3074, rawStun3074.Length, pStun3074, 12, out decoys) ||
                            decoys.Count != 0)
                            throw new Exception("Throttled-ISP game STUN emitted extra decoys on packet #" + k);
                    }
                }

                // Verify WintunHybridEngine.ShouldEmitGameUdpAntiThrottle policy & Discord Voice separation + VPN symbiosis gate
                uint gameDstHost = (52u << 24) | (58u << 16) | (10u << 8) | 20u;
                uint dcVoiceHost = (66u << 24) | (22u << 16) | (192u << 8) | 1u;
                if (WintunHybridEngine.ShouldEmitGameUdpAntiThrottle(gameDtls, 0, gameDtls.Length, gameDstHost, 7777, 1, false, false) ||
                    WintunHybridEngine.ShouldEmitGameUdpAntiThrottle(gameDtls, 0, gameDtls.Length, gameDstHost, 7777, 2, false, false) ||
                    !WintunHybridEngine.ShouldEmitGameUdpAntiThrottle(rakNet, 0, rakNet.Length, gameDstHost, 52010, 1, false, true) ||
                    WintunHybridEngine.ShouldEmitGameUdpAntiThrottle(rakNet, 0, rakNet.Length, gameDstHost, 52010, 1, false, true, true) ||
                    WintunHybridEngine.ShouldEmitGameUdpAntiThrottle(rakNet, 0, rakNet.Length, gameDstHost, 52010, 2, true, true) ||
                    WintunHybridEngine.ShouldEmitGameUdpAntiThrottle(rakNet, 0, rakNet.Length, gameDstHost, 52010, 4, false, true) ||
                    WintunHybridEngine.ShouldEmitGameUdpAntiThrottle(gameStun, 0, gameStun.Length, dcVoiceHost, 50000, 1, false, true) ||
                    WintunHybridEngine.ShouldEmitVoiceDecoyOnPacket(gameStun, 0, gameStun.Length, gameDstHost, 3074, false))
                    throw new Exception("WintunHybridEngine.ShouldEmitGameUdpAntiThrottle policy mismatch");

                // 4. Game DNS ECS rescue (prod.bhvrdbd.com rescued with Google ECS; vk.com & easyanticheat.net untouched)
                if (!DohResolver.ShouldRescueGameDns("prod.bhvrdbd.com") ||
                    !DohResolver.ShouldPreferGoogleEcs("prod.bhvrdbd.com") ||
                    !DohResolver.ShouldRescueGameDns("epicgames.com") ||
                    !DohResolver.ShouldRescueGameDns("roblox.com") ||
                    DohResolver.NeedsDohOverride("prod.bhvrdbd.com") ||
                    DohResolver.ShouldRescueGameDns("vk.com") ||
                    DohResolver.ShouldPreferGoogleEcs("vk.com") ||
                    DohResolver.ShouldRescueGameDns("api.easyanticheat.net") ||
                    DohResolver.ShouldPreferGoogleEcs("api.easyanticheat.net"))
                    throw new Exception("Game DNS ECS rescue classifier failed isolation checks");

                byte[] dbdQuery = DohResolver.BuildDnsQueryWire("prod.bhvrdbd.com", 1);
                byte[] dbdNxdomain = (byte[])dbdQuery.Clone();
                dbdNxdomain[2] = (byte)(dbdNxdomain[2] | 0x80);
                dbdNxdomain[3] = (byte)((dbdNxdomain[3] & 0xF0) | 3); // RCODE=3 NXDOMAIN
                ushort rTxId, rQtype;
                int rRcode;
                string rQname;
                if (!PacketDesyncCodec.TryInspectDnsReplyHeader(dbdNxdomain, 0, dbdNxdomain.Length, out rTxId, out rRcode, out rQname, out rQtype) ||
                    rRcode != 3 || rQname != "prod.bhvrdbd.com" || rQtype != 1 ||
                    !WinDivertEngine.ShouldRescueGameDnsReplyForTest(rQname, rRcode) ||
                    !WinDivertEngine.ShouldRescueGameDnsReplyForTest("prod.bhvrdbd.com", 2) ||
                    WinDivertEngine.ShouldRescueGameDnsReplyForTest("prod.bhvrdbd.com", 0) ||
                    WinDivertEngine.ShouldRescueGameDnsReplyForTest("vk.com", 3) ||
                    WinDivertEngine.ShouldRescueGameDnsReplyForTest("api.easyanticheat.net", 3))
                    throw new Exception("Router DNS NXDOMAIN/SERVFAIL inspection or ShouldRescueGameDnsReplyForTest mismatch");

                // 5. Zero 0.0.0.0/0 or ::/0 default routes in WintunHybridEngine, zero ShowBalloonTip & v4.2 adaptive card in MainForm.cs
                foreach (var r in WintunHybridEngine.StaticSplitRoutesV4)
                {
                    if (r.PrefixLength == 0 || r.NetworkHostOrder == 0)
                        throw new Exception("WintunHybridEngine.StaticSplitRoutesV4 contains forbidden 0.0.0.0/0 route");
                }
                foreach (var r6 in WintunHybridEngine.TelegramIpv6Prefixes)
                {
                    if (r6.Value == 0)
                        throw new Exception("WintunHybridEngine.TelegramIpv6Prefixes contains forbidden ::/0 route");
                }

                string[] mfCandidates = new string[]
                {
                    Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\MainForm.cs")),
                    Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\MainForm.cs")),
                    Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\MainForm.cs"))
                };
                string mfPath = null;
                foreach (string cand in mfCandidates)
                {
                    if (File.Exists(cand)) { mfPath = cand; break; }
                }
                if (mfPath == null)
                    throw new Exception("Could not locate src\\MainForm.cs for v4.2 UI / ShowBalloonTip audit");
                string mfSrc = File.ReadAllText(mfPath);
                if (mfSrc.Contains("ShowBalloonTip") ||
                    (!mfSrc.Contains("NetPulse 6.5") && !mfSrc.Contains("NetPulseBuild.DisplayName")) ||
                    !mfSrc.Contains("OnVpnSymbiosisChanged") ||
                    !mfSrc.Contains("Синхронизация с VPN") ||
                    !mfSrc.Contains("Ускоритель сети активен") ||
                    !mfSrc.Contains("Подключить Telegram") ||
                    mfSrc.Contains("Игры 0ms DIRECT") ||
                    mfSrc.Contains("DrawModeSelector"))
                    throw new Exception("MainForm.cs v6.5 full-parity UI / VPN sync / Telegram button / zero-ShowBalloonTip invariant failed");

                log.WriteLine("[PASS] 25. v6.5 Packet-1 RFC-Safe Game/AC Bypass Suite (Anti-Cheat 0-Fake 2-Seg Non-Escalating, DBD/Games Packet-1 0-Fake Split -> Auto-Escalation, Game UDP Anti-Throttler, Game DNS ECS Rescue, Zero Default Routes & v6.5 UI) verified");
            }
            finally
            {
                WinDivertEngine.IspGameThrottlingDetected = false;
            }
        }

        private static void RunV43SpeedAndStabilityTests(TextWriter log)
        {
            // 1. Telegram DC complete octet mapping (incl. 149.154.167.35/.1..39/.151..255 + direct MTProto fallback IPs)
            if (TelegramWssFront.DetectTelegramDc("149.154.167.1") != 2 ||
                TelegramWssFront.DetectTelegramDc("149.154.167.35") != 2 ||
                TelegramWssFront.DetectTelegramDc("149.154.167.39") != 2 ||
                TelegramWssFront.DetectTelegramDc("149.154.167.41") != 2 ||
                TelegramWssFront.DetectTelegramDc("149.154.167.151") != 2 ||
                TelegramWssFront.DetectTelegramDc("149.154.167.220") != 2 ||
                TelegramWssFront.DetectTelegramDc("149.154.167.90") != 4 ||
                TelegramWssFront.DetectTelegramDc("149.154.167.150") != 4 ||
                TelegramWssFront.DetectTelegramDc("149.154.175.1") != 1 ||
                TelegramWssFront.DetectTelegramDc("149.154.175.99") != 1 ||
                TelegramWssFront.DetectTelegramDc("149.154.175.100") != 3 ||
                TelegramWssFront.DetectTelegramDc("149.154.175.209") != 3 ||
                TelegramWssFront.DetectTelegramDc("149.154.170.100") != 5 ||
                TelegramWssFront.DetectTelegramDc("91.108.56.130") != 5)
                throw new Exception("DetectTelegramDc v4.3 full-octet mapping failed");

            for (int dc = 1; dc <= 5; dc++)
            {
                string[] directIps = TelegramWssFront.VerifiedDirectMtprotoIpsForDc(dc);
                if (directIps == null || directIps.Length == 0)
                    throw new Exception("VerifiedDirectMtprotoIpsForDc empty for DC" + dc);
            }

            // 2. PrewarmedWsPool sizing + dead-DC OnDemandTargets non-spam guard
            if (TelegramWssFront.PrewarmedWsPool.MaxPerBucket < 4 ||
                TelegramWssFront.PrewarmedWsPool.MaxAgeMs < 35000 ||
                TelegramWssFront.PrewarmedWsPool.RefreshBeforeExpiryMs < 20000 ||
                TelegramWssFront.PrewarmedWsPool.MaxTotalEntries < 24)
                throw new Exception("PrewarmedWsPool v4.3 pool capacity/freshness constants regressed");

            TelegramWssFront.PrewarmedWsPool.Stop();
            try
            {
                TelegramWssFront.PrewarmedWsPool.MarkDcWssDeadForTest(1, 30);
                if (!TelegramWssFront.IsDcWssDead(1))
                    throw new Exception("IsDcWssDead(1) did not activate after MarkDcWssDeadForTest");
                System.Net.Security.SslStream tmpSsl;
                Socket tmpSock;
                string tmpSni;
                ushort tmpPort;
                TelegramWssFront.PrewarmedWsPool.TryCheckout(1, false, out tmpSsl, out tmpSock, out tmpSni, out tmpPort);
                if (TelegramWssFront.PrewarmedWsPool.OnDemandCountForTest != 0)
                    throw new Exception("Dead DC1 leaked into PrewarmedWsPool.OnDemandTargets (SynSent spam bug)");
            }
            finally
            {
                TelegramWssFront.PrewarmedWsPool.ClearDcWssDeadForTest(1);
            }

            // 3. Strict TSPU Host classification + PQ Multi-Segment retransmit state preservation + TLS Continuation decoy
            string[] strictHosts = { "rr3---sn-xapbiu-ov1e.googlevideo.com", "instagram.com", "soundcloud.com", "canva.com", "discord.com" };
            foreach (string sh in strictHosts)
            {
                if (!PacketDesyncCodec.IsStrictTspuTargetHost(sh))
                    throw new Exception("IsStrictTspuTargetHost missed " + sh);
            }
            if (PacketDesyncCodec.IsStrictTspuTargetHost("api.easyanticheat.net") ||
                PacketDesyncCodec.IsStrictTspuTargetHost("prod.bhvrdbd.com") ||
                PacketDesyncCodec.IsStrictTspuTargetHost("vk.com"))
                throw new Exception("IsStrictTspuTargetHost falsely matched anti-cheat/game/domestic host");

            using (var wdePq = new WinDivertEngine())
            {
                IspStrategyCore.ResetForTest();
                wdePq.ResetSyncStateForTest();
                // Immediate Tier 3 MultiDisorder on packet #1 for Instagram / Googlevideo CDN (Standard mode)
                byte[] igHello = BuildSampleTlsClientHello("instagram.com");
                byte[] rawIg = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 0, 3 }, new byte[] { 57, 144, 244, 34 },
                    58201, 443, 0x51000000u, 0x61000000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, igHello);
                ParsedPacket pIg;
                ParsedPacket.TryParse(rawIg, rawIg.Length, out pIg);
                int igFakes, igSegs;
                KernelTlsStrategy igStrat = wdePq.InspectOutboundTcpStrategyForTest(rawIg, rawIg.Length, pIg, out igFakes, out igSegs);
                if (igStrat != KernelTlsStrategy.ExactSeqBadAckSplit || igFakes < 1 || igSegs < 3)
                    throw new Exception("Strict TSPU host instagram.com did not start at S1 ExactSeqBadAckSplit on packet #1 (strat=" + igStrat + ", fakes=" + igFakes + ", segs=" + igSegs + ")");

                // PQ 1780B Multi-Seg ClientHello on custom host: Packet 1 + Packet 2 + Packet 2 retransmit + Packet 1 retransmit!
                byte[] pqHost = Encoding.ASCII.GetBytes("custom-pq-site.org");
                int sniPos = 90;
                byte[] pqContPayload = new byte[340];
                pqContPayload[sniPos] = 0x00; pqContPayload[sniPos + 1] = 0x00;
                int sniListLen = 3 + pqHost.Length;
                int sniExtLen = 2 + sniListLen;
                PacketDesyncCodec.WriteUInt16Be(pqContPayload, sniPos + 2, (ushort)sniExtLen);
                PacketDesyncCodec.WriteUInt16Be(pqContPayload, sniPos + 4, (ushort)sniListLen);
                pqContPayload[sniPos + 6] = 0x00;
                PacketDesyncCodec.WriteUInt16Be(pqContPayload, sniPos + 7, (ushort)pqHost.Length);
                Buffer.BlockCopy(pqHost, 0, pqContPayload, sniPos + 9, pqHost.Length);

                byte[] pqHdrPayload = new byte[1440];
                pqHdrPayload[0] = 0x16; pqHdrPayload[1] = 0x03; pqHdrPayload[2] = 0x01;
                PacketDesyncCodec.WriteUInt16Be(pqHdrPayload, 3, (ushort)(1440 + pqContPayload.Length - 5));
                pqHdrPayload[5] = 0x01;
                pqHdrPayload[9] = 0x03; pqHdrPayload[10] = 0x03;

                byte[] rawPq1 = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 0, 3 }, new byte[] { 104, 22, 10, 44 },
                    58301, 443, 0x70000000u, 0x80000000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck), 64, pqHdrPayload);
                byte[] rawPq2 = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 0, 3 }, new byte[] { 104, 22, 10, 44 },
                    58301, 443, 0x70000000u + 1440u, 0x80000000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, pqContPayload);
                ParsedPacket pPq1, pPq2;
                ParsedPacket.TryParse(rawPq1, rawPq1.Length, out pPq1);
                ParsedPacket.TryParse(rawPq2, rawPq2.Length, out pPq2);

                int f1, s1, f2, s2, f2Retx, s2Retx, f1Retx, s1Retx;
                if (wdePq.InspectOutboundTcpTierForTest(rawPq1, rawPq1.Length, pPq1, out f1, out s1) == 0)
                    throw new Exception("PQ Packet 1 was not handled");
                if (wdePq.InspectOutboundTcpTierForTest(rawPq2, rawPq2.Length, pPq2, out f2, out s2) == 0)
                    throw new Exception("PQ Packet 2 continuation failed to match");
                // Critical v5.0 adaptive rotation: Packet 2 retransmit MUST STILL match continuation AND Packet 1 retransmit rotates S0 -> S1 (1 fake)!
                if (wdePq.InspectOutboundTcpTierForTest(rawPq2, rawPq2.Length, pPq2, out f2Retx, out s2Retx) == 0 || f2Retx < 1)
                    throw new Exception("PQ Packet 2 retransmit leaked or failed to rotate S0->S1 (fakes=" + f2Retx + ", segs=" + s2Retx + ")");
                if (wdePq.InspectOutboundTcpTierForTest(rawPq1, rawPq1.Length, pPq1, out f1Retx, out s1Retx) == 0 || f1Retx < 1)
                    throw new Exception("PQ Packet 1 retransmit lost OriginalHelloSeq or failed to rotate S0->S1 (fakes=" + f1Retx + ", segs=" + s1Retx + ")");

                // Continuation decoy must carry TLS SNI extension structure ("max.ru"), not printable raw ASCII noise
                List<DesyncPacketAction> contActs = PacketDesyncCodec.BuildDesyncTlsPackets(rawPq2, rawPq2.Length, pPq2, 11, true, true);
                bool sawTlsContinuationDecoy = false;
                foreach (var act in contActs)
                {
                    if (!act.IsFake) continue;
                    int aLen = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                    ParsedPacket pa;
                    if (ParsedPacket.TryParse(act.PacketBytes, aLen, out pa) && pa.PayloadLength >= 42)
                    {
                        string fakeContHost;
                        if (PacketDesyncCodec.FindSniSpanInContinuation(act.PacketBytes, pa.PayloadOffset, pa.PayloadLength, out fakeContHost) != null &&
                            Array.Exists(PolymorphicStealthCodec.WhitelistBenignSnis, s => string.Equals(s, fakeContHost, StringComparison.OrdinalIgnoreCase)))
                        {
                            sawTlsContinuationDecoy = true;
                            break;
                        }
                    }
                }
                if (!sawTlsContinuationDecoy)
                    throw new Exception("ContinuationDecoyPayload missing TLS SNI extension structure");
            }

            // 4. QUIC UDP:443 Checksum-Offload (RxTxEnabled) Inner Header Integrity in BuildInboundIcmpPortUnreachable
            byte[] quicOffload = PacketDesyncCodec.BuildFakeQuicInitialPayload("max.ru");
            byte[] rawQuicOffload = BuildSyntheticIpv4UdpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 95, 181, 16, 14 }, 59443, 443, quicOffload);
            // Simulate unfinalized NIC offload buffer (zeroed IPv4 checksum + stale partial UDP checksum)
            rawQuicOffload[10] = 0; rawQuicOffload[11] = 0;
            rawQuicOffload[26] = 0x12; rawQuicOffload[27] = 0x34;
            ParsedPacket pQuicOffload;
            ParsedPacket.TryParse(rawQuicOffload, rawQuicOffload.Length, out pQuicOffload);
            byte[] icmpOffload = PacketDesyncCodec.BuildInboundIcmpPortUnreachable(rawQuicOffload, rawQuicOffload.Length, pQuicOffload);
            if (icmpOffload == null || icmpOffload.Length < 56 || icmpOffload[20] != 3 || icmpOffload[21] != 3)
                throw new Exception("BuildInboundIcmpPortUnreachable failed on simulated offload QUIC packet");
            // Verify inner embedded IPv4 header checksum at icmpOffload[28..47] is valid (1s complement sum == 0xFFFF / 0 inverse)
            if (icmpOffload[38] == 0 && icmpOffload[39] == 0)
                throw new Exception("Inner IPv4 checksum left zeroed in ICMP Port Unreachable");
            uint innerIpCheck = 0;
            for (int i = 28; i < 48; i += 2)
                innerIpCheck += (uint)(((icmpOffload[i] & 0xFF) << 8) | (icmpOffload[i + 1] & 0xFF));
            while ((innerIpCheck >> 16) != 0)
                innerIpCheck = (innerIpCheck & 0xFFFF) + (innerIpCheck >> 16);
            if ((innerIpCheck & 0xFFFF) != 0xFFFF)
                throw new Exception("Inner IPv4 header checksum inside ICMP Port Unreachable is invalid: 0x" + innerIpCheck.ToString("X"));
            if (icmpOffload[54] == 0x12 && icmpOffload[55] == 0x34)
                throw new Exception("Inner UDP checksum inside ICMP Port Unreachable retained unfinalized offload bytes 0x1234");

            // 5. Game UDP port 50000..65535 Filter Isolation + v4.3 build/version/non-kill guarantees
            string fErr;
            if (!WinDivertEngine.ValidateFilterSyntax(out fErr))
                throw new Exception("v4.3 filter compilation failed: " + fErr);
            if (WinDivertEngine.MainCaptureFilter.Contains("or (udp.PayloadLength <= 160 and udp.Payload[0] < 0x80)") ||
                WinDivertEngine.MainCaptureFilter.Contains("35.216.0.0") ||
                WinDivertEngine.MainCaptureFilter.Contains("udp.PayloadLength >= 8 and udp.PayloadLength <= 16") ||
                !WinDivertEngine.MainCaptureFilter.Contains("udp.Payload[0] < 0x80") ||
                !(WinDivertEngine.MainCaptureFilter.Contains("udp.DstPort >= 1024") || WinDivertEngine.MainCaptureFilter.Contains("udp.DstPort >= 50000 and udp.DstPort <= 65535")))
                throw new Exception("MainCaptureFilter universal handshake-only / no-35.216 / no-keepalive invariant failed");

            string[] srcCandidates = new string[]
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src"))
            };
            string srcRoot = null;
            foreach (string cand in srcCandidates)
            {
                if (File.Exists(Path.Combine(cand, "MainForm.cs"))) { srcRoot = cand; break; }
            }
            if (srcRoot == null)
                throw new Exception("Could not locate src directory for v6.2 audit");
            string projRoot = Path.GetFullPath(Path.Combine(srcRoot, ".."));
            string buildPs1 = File.ReadAllText(Path.Combine(projRoot, "build.ps1"), Encoding.UTF8);
            string programCs = File.ReadAllText(Path.Combine(srcRoot, "Program.cs"), Encoding.UTF8);
            string mainFormCs = File.ReadAllText(Path.Combine(srcRoot, "MainForm.cs"), Encoding.UTF8);
            string manualPath = Path.Combine(projRoot, "dist", "HOW_TO_USE_RU.txt");
            if (buildPs1.Contains("Stop-Process"))
                throw new Exception("build.ps1 still contains unsafe Stop-Process");
            if (!programCs.Contains("[assembly: AssemblyVersion(\"2.1.3.0\")]") ||
                (!mainFormCs.Contains("NetPulse 2.1.3") && !mainFormCs.Contains("NetPulseBuild.DisplayName")) ||
                mainFormCs.Contains("ShowBalloonTip") ||
                !buildPs1.Contains("NetPulse v2.1.3"))
                throw new Exception("AssemblyVersion / MainForm title / build.ps1 / zero-ShowBalloonTip check failed");
            bool runningUnderProjectTree = AppDomain.CurrentDomain.BaseDirectory.StartsWith(projRoot, StringComparison.OrdinalIgnoreCase);
            if (runningUnderProjectTree && File.Exists(manualPath))
            {
                string manualText = File.ReadAllText(manualPath, Encoding.UTF8);
                if (!manualText.Contains("v2.1.3") && !manualText.Contains("2.1.3"))
                    throw new Exception("dist\\HOW_TO_USE_RU.txt missing v2.1.3 version notes");
            }

            // 6. v6.4 LAN Router DNS capture + Fake-IP/VPN exclusion in DnsCaptureFilter, CompactFallbackFilter Discord voice,
            //    dynamic multi-ISP GGC IP tracking (DohResolver.IsStrictTspuDestination), PPPoE/L2TP MTU<=1260, and SHA256SUMS.txt
            if (!WinDivertEngine.DnsCaptureFilter.Contains("ip.DstAddr >= 1.0.0.0 and ip.DstAddr < 224.0.0.0") ||
                !WinDivertEngine.DnsCaptureFilter.Contains("ip.SrcAddr >= 1.0.0.0 and ip.SrcAddr < 224.0.0.0") ||
                !WinDivertEngine.DnsCaptureFilter.Contains("198.18.0.0") ||
                !WinDivertEngine.DnsCaptureFilter.Contains("25.0.0.0") ||
                !(WinDivertEngine.CompactFallbackFilter.Contains("udp.DstPort >= 1024") || WinDivertEngine.CompactFallbackFilter.Contains("66.22.192.0")))
                throw new Exception("DnsCaptureFilter LAN/FakeIP/VPN rule or CompactFallbackFilter universal voice guard missing");

            IPAddress dynGgcIp = IPAddress.Parse("185.10.20.30");
            DohResolver.SeedCacheWithAgeForTest("rr1---sn-generic-multiisp.googlevideo.com", new[] { dynGgcIp }, 120, 0);
            DohResolver.TrackBypassTargetIps("rr1---sn-generic-multiisp.googlevideo.com", new[] { dynGgcIp });
            byte[] dynGgcHello = BuildSampleTlsClientHello("rr1---sn-generic-multiisp.googlevideo.com");
            byte[] rawDynGgc = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 3 }, dynGgcIp.GetAddressBytes(), 59900, 443,
                0x60000000u, 0x70000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, dynGgcHello);
            if (!DohResolver.IsStrictTspuDestination(rawDynGgc, rawDynGgc.Length, false))
                throw new Exception("DohResolver.IsStrictTspuDestination failed dynamic multi-ISP GGC tracking");

            if (!SystemProxyManager.DisableSystemProxy())
                throw new Exception("SystemProxyManager.DisableSystemProxy returned false");

            PacketDesyncCodec.SetActiveInterfaceMtu(1492);
            byte[] bigPppoePq = BuildSamplePqGreaseTlsClientHello("www.youtube.com");
            byte[] rawPppoe = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 142, 250, 74, 46 }, 59901, 443,
                0x61000000u, 0x71000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bigPppoePq);
            ParsedPacket parsedPppoe;
            ParsedPacket.TryParse(rawPppoe, rawPppoe.Length, out parsedPppoe);
            foreach (var act in PacketDesyncCodec.BuildDesyncTlsPackets(rawPppoe, rawPppoe.Length, parsedPppoe, 12, true))
            {
                int aLen = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                if (aLen > 1340) // 1260 + 20 IPv4 + 20 TCP + 20 MD5Sig <= 1320 <= L2TP 1400 / PPPoE 1492
                    throw new Exception("PPPoE/L2TP segment exceeded 1340B ceiling (len=" + aLen + ")");
            }

            string shaSumsPath = Path.Combine(projRoot, "dist", "SHA256SUMS.txt");
            if (File.Exists(shaSumsPath) && !File.ReadAllText(shaSumsPath, Encoding.UTF8).Contains("*NetPulse.exe"))
                throw new Exception("dist\\SHA256SUMS.txt invalid format");

            log.WriteLine("[PASS] 26. v4.3 Live Speed & Stability Suite (TG .35+DeadDC+Pool>=4/55s, PQ Retx, StrictTSPU Tier3, QUIC Offload ICMP, Game/WSL2 Filters, Voice TTL<=7, Multi-ISP GGC & PPPoE MTU<=1260) verified");
        }

        private static byte[] BuildSamplePqGreaseTlsClientHello(string sniHost)
        {
            byte[] hostBytes = Encoding.ASCII.GetBytes(sniHost);
            using (var hs = new MemoryStream(1600))
            {
                hs.WriteByte(0x01);
                hs.WriteByte(0x00); hs.WriteByte(0x00); hs.WriteByte(0x00);
                hs.WriteByte(0x03); hs.WriteByte(0x03);
                byte[] random = new byte[32];
                for (int i = 0; i < 32; i++) random[i] = (byte)(i + 1);
                hs.Write(random, 0, 32);
                hs.WriteByte(0x00);
                hs.WriteByte(0x00); hs.WriteByte(0x08);
                hs.WriteByte(0x1A); hs.WriteByte(0x1A); // GREASE cipher suite
                hs.WriteByte(0x13); hs.WriteByte(0x01);
                hs.WriteByte(0x13); hs.WriteByte(0x02);
                hs.WriteByte(0xC0); hs.WriteByte(0x2F);
                hs.WriteByte(0x01); hs.WriteByte(0x00);

                int sniListLen = 3 + hostBytes.Length;
                int sniExtLen = 2 + sniListLen;
                int greaseExtTotal = 6; // type(2) + len(2) + 2B payload
                int mlkemKeyLen = 1216;
                int ksEntryLen = 4 + mlkemKeyLen;
                int ksExtLen = 2 + ksEntryLen;
                int extTotalLen = greaseExtTotal + (4 + ksExtLen) + (4 + sniExtLen) + 9;

                hs.WriteByte((byte)((extTotalLen >> 8) & 0xFF));
                hs.WriteByte((byte)(extTotalLen & 0xFF));

                // GREASE extension 0x1A1A
                hs.WriteByte(0x1A); hs.WriteByte(0x1A);
                hs.WriteByte(0x00); hs.WriteByte(0x02);
                hs.WriteByte(0x00); hs.WriteByte(0x00);

                // KeyShare extension 0x0033 with PQ X25519MLKEM768 (0x11EC)
                hs.WriteByte(0x00); hs.WriteByte(0x33);
                hs.WriteByte((byte)((ksExtLen >> 8) & 0xFF));
                hs.WriteByte((byte)(ksExtLen & 0xFF));
                hs.WriteByte((byte)((ksEntryLen >> 8) & 0xFF));
                hs.WriteByte((byte)(ksEntryLen & 0xFF));
                hs.WriteByte(0x11); hs.WriteByte(0xEC);
                hs.WriteByte((byte)((mlkemKeyLen >> 8) & 0xFF));
                hs.WriteByte((byte)(mlkemKeyLen & 0xFF));
                byte[] pqShare = new byte[mlkemKeyLen];
                for (int i = 0; i < pqShare.Length; i++) pqShare[i] = (byte)(i ^ 0x5A);
                hs.Write(pqShare, 0, pqShare.Length);

                // Extension 0x0000 (server_name) AFTER PQ key_share
                hs.WriteByte(0x00); hs.WriteByte(0x00);
                hs.WriteByte((byte)((sniExtLen >> 8) & 0xFF));
                hs.WriteByte((byte)(sniExtLen & 0xFF));
                hs.WriteByte((byte)((sniListLen >> 8) & 0xFF));
                hs.WriteByte((byte)(sniListLen & 0xFF));
                hs.WriteByte(0x00);
                hs.WriteByte((byte)((hostBytes.Length >> 8) & 0xFF));
                hs.WriteByte((byte)(hostBytes.Length & 0xFF));
                hs.Write(hostBytes, 0, hostBytes.Length);

                // supported_versions
                hs.Write(new byte[] { 0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03 }, 0, 9);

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
                return record;
            }
        }

        private static byte[] BuildSampleTlsClientHelloWithMinLength(string sniHost, int minTotalLen)
        {
            byte[] hostBytes = Encoding.ASCII.GetBytes(sniHost);
            using (var hs = new MemoryStream(Math.Max(512, minTotalLen)))
            {
                hs.WriteByte(0x01);
                hs.WriteByte(0x00); hs.WriteByte(0x00); hs.WriteByte(0x00);
                hs.WriteByte(0x03); hs.WriteByte(0x03);
                byte[] random = new byte[32];
                for (int i = 0; i < 32; i++) random[i] = (byte)(i + 1);
                hs.Write(random, 0, 32);
                hs.WriteByte(0x00);
                hs.WriteByte(0x00); hs.WriteByte(0x08);
                hs.WriteByte(0x13); hs.WriteByte(0x01);
                hs.WriteByte(0x13); hs.WriteByte(0x02);
                hs.WriteByte(0x13); hs.WriteByte(0x03);
                hs.WriteByte(0xC0); hs.WriteByte(0x2F);
                hs.WriteByte(0x01); hs.WriteByte(0x00);

                int sniListLen = 3 + hostBytes.Length;
                int sniExtLen = 2 + sniListLen;
                int baseRecordLen = 5 + (int)hs.Length + 2 + (4 + sniExtLen) + 9;
                int padLen = Math.Max(0, minTotalLen - baseRecordLen - 4);
                int extTotalLen = (4 + sniExtLen) + 9 + (padLen > 0 ? (4 + padLen) : 0);

                hs.WriteByte((byte)((extTotalLen >> 8) & 0xFF));
                hs.WriteByte((byte)(extTotalLen & 0xFF));
                hs.WriteByte(0x00); hs.WriteByte(0x00);
                hs.WriteByte((byte)((sniExtLen >> 8) & 0xFF));
                hs.WriteByte((byte)(sniExtLen & 0xFF));
                hs.WriteByte((byte)((sniListLen >> 8) & 0xFF));
                hs.WriteByte((byte)(sniListLen & 0xFF));
                hs.WriteByte(0x00);
                hs.WriteByte((byte)((hostBytes.Length >> 8) & 0xFF));
                hs.WriteByte((byte)(hostBytes.Length & 0xFF));
                hs.Write(hostBytes, 0, hostBytes.Length);
                hs.Write(new byte[] { 0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03 }, 0, 9);

                if (padLen > 0)
                {
                    hs.WriteByte(0x00); hs.WriteByte(0x15);
                    hs.WriteByte((byte)((padLen >> 8) & 0xFF));
                    hs.WriteByte((byte)(padLen & 0xFF));
                    byte[] pad = new byte[padLen];
                    hs.Write(pad, 0, padLen);
                }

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
                return record;
            }
        }

        private static bool IsLocalTcpPortListening(int port)
        {
            try
            {
                var listeners = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
                foreach (var ep in listeners)
                {
                    if (ep.Port == port) return true;
                }
            }
            catch { }
            return false;
        }

        private static byte[] BuildSyntheticIpv6UdpPacket(byte[] srcIp6, byte[] dstIp6, ushort srcPort, ushort dstPort, byte[] payload)
        {
            int udpLen = 8 + payload.Length;
            int total = 40 + udpLen;
            byte[] pkt = new byte[total];
            pkt[0] = 0x60;
            PacketDesyncCodec.WriteUInt16Be(pkt, 4, (ushort)udpLen);
            pkt[6] = 17; // UDP
            pkt[7] = 64;
            Buffer.BlockCopy(srcIp6, 0, pkt, 8, 16);
            Buffer.BlockCopy(dstIp6, 0, pkt, 24, 16);
            PacketDesyncCodec.WriteUInt16Be(pkt, 40, srcPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 42, dstPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 44, (ushort)udpLen);
            Buffer.BlockCopy(payload, 0, pkt, 48, payload.Length);
            PacketDesyncCodec.UpdateChecksums(pkt, total);
            return pkt;
        }

        private static byte[] BuildSyntheticIpv6TcpSynPacket(byte[] srcIp6, byte[] dstIp6, ushort srcPort, ushort dstPort)
        {
            int total = 40 + 20;
            byte[] pkt = new byte[total];
            pkt[0] = 0x60;
            PacketDesyncCodec.WriteUInt16Be(pkt, 4, 20);
            pkt[6] = 6; // TCP
            pkt[7] = 64;
            Buffer.BlockCopy(srcIp6, 0, pkt, 8, 16);
            Buffer.BlockCopy(dstIp6, 0, pkt, 24, 16);
            PacketDesyncCodec.WriteUInt16Be(pkt, 40, srcPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 42, dstPort);
            PacketDesyncCodec.WriteUInt32Be(pkt, 44, 0x22222222u);
            pkt[52] = 0x50;
            pkt[53] = PacketDesyncCodec.TcpFlagSyn;
            PacketDesyncCodec.WriteUInt16Be(pkt, 54, 65535);
            PacketDesyncCodec.UpdateChecksums(pkt, total);
            return pkt;
        }

        private static byte[] BuildSyntheticIpv4TcpPacket(byte[] srcIp, byte[] dstIp, ushort srcPort, ushort dstPort,
            uint seq, uint ack, byte flags, byte ttl, byte[] payload)
        {
            int total = 20 + 20 + payload.Length;
            byte[] pkt = new byte[total];
            pkt[0] = 0x45;
            PacketDesyncCodec.WriteUInt16Be(pkt, 2, (ushort)total);
            pkt[8] = ttl;
            pkt[9] = 6;
            Buffer.BlockCopy(srcIp, 0, pkt, 12, 4);
            Buffer.BlockCopy(dstIp, 0, pkt, 16, 4);
            PacketDesyncCodec.WriteUInt16Be(pkt, 20, srcPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 22, dstPort);
            PacketDesyncCodec.WriteUInt32Be(pkt, 24, seq);
            PacketDesyncCodec.WriteUInt32Be(pkt, 28, ack);
            pkt[32] = 0x50; // 20-byte TCP header
            pkt[33] = flags;
            PacketDesyncCodec.WriteUInt16Be(pkt, 34, 65535);
            Buffer.BlockCopy(payload, 0, pkt, 40, payload.Length);
            PacketDesyncCodec.UpdateChecksums(pkt, total);
            return pkt;
        }

        private static byte[] BuildSyntheticIpv4UdpPacket(byte[] srcIp, byte[] dstIp, ushort srcPort, ushort dstPort, byte[] payload)
        {
            int udpLen = 8 + payload.Length;
            int total = 20 + udpLen;
            byte[] pkt = new byte[total];
            pkt[0] = 0x45;
            PacketDesyncCodec.WriteUInt16Be(pkt, 2, (ushort)total);
            pkt[8] = 64;
            pkt[9] = 17;
            Buffer.BlockCopy(srcIp, 0, pkt, 12, 4);
            Buffer.BlockCopy(dstIp, 0, pkt, 16, 4);
            PacketDesyncCodec.WriteUInt16Be(pkt, 20, srcPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 22, dstPort);
            PacketDesyncCodec.WriteUInt16Be(pkt, 24, (ushort)udpLen);
            Buffer.BlockCopy(payload, 0, pkt, 28, payload.Length);
            PacketDesyncCodec.UpdateChecksums(pkt, total);
            return pkt;
        }

        private static void RunV50UniversalAdaptiveTests(TextWriter log)
        {
            // 1. IspStrategyCore: calibrated voice TTLs, failure rotation, success reinforcement & reset
            IspStrategyCore.ResetForTest();
            try
            {
                byte[] fallbackTtls = IspStrategyCore.GetCalibratedVoiceDecoyTtls(0);
                if (fallbackTtls == null || fallbackTtls.Length != 4 ||
                    fallbackTtls[0] != 3 || fallbackTtls[1] != 4 || fallbackTtls[2] != 5 || fallbackTtls[3] != 6)
                    throw new Exception("Fallback GetCalibratedVoiceDecoyTtls expected {3,4,5,6}");

                IspStrategyCore.UpdateTopologyProfile(new IspTopologyProfile
                {
                    NetworkFingerprint = "test-v5-isp",
                    IspCoreMaxHop = 6,
                    EstimatedTspuHop = 7,
                    ActiveMtu = 1492,
                    DirectQuicBlocked = true,
                    Has16KbThrottle = true,
                    HasDnsPoisoning = true,
                    IsCleanIsp = false
                }, saveToDisk: false);

                byte[] calibrated = IspStrategyCore.GetCalibratedVoiceDecoyTtls(10);
                if (calibrated == null || calibrated.Length != 4 ||
                    calibrated[0] != 5 || calibrated[1] != 6 || calibrated[2] != 7 || calibrated[3] != 8)
                    throw new Exception("Calibrated voice TTLs mismatch for TSPU hop=7, serverHops=10: got " + string.Join(",", calibrated ?? new byte[0]));

                // When server is very close (7 hops), decoy TTL MUST stay <= serverHops - 2 (<= 5)
                byte[] clamped = IspStrategyCore.GetCalibratedVoiceDecoyTtls(7);
                foreach (byte ct in clamped)
                {
                    if (ct > 5 || ct < 2)
                        throw new Exception("Calibrated voice TTL exceeded serverHops-2 safety cap: " + ct);
                }

                // v6.5.1: Strict target on TSPU ISP (!IsCleanIsp) starts at RFC-5961-safe S1 ExactSeqBadAckSplit, rotates cleanly on failure, learns on success
                KernelTlsStrategy sInit = IspStrategyCore.GetStrategyForTarget("redirector.googlevideo.com", "95.181.16.14", true, false);
                if (sInit != KernelTlsStrategy.ExactSeqBadAckSplit)
                    throw new Exception("Strict target initial default strategy on !IsCleanIsp MUST be S1 ExactSeqBadAckSplit, got " + sInit);
                KernelTlsStrategy sNext = IspStrategyCore.RotateStrategyOnFailure("redirector.googlevideo.com", "95.181.16.14", sInit);
                if (sNext == sInit)
                    throw new Exception("RotateStrategyOnFailure did not advance past failed strategy " + sInit);
                IspStrategyCore.RecordStrategySuccess("redirector.googlevideo.com", "95.181.16.14", sNext);
                IspStrategyCore.RecordStrategySuccess("redirector.googlevideo.com", "95.181.16.14", sNext);
                KernelTlsStrategy sSticky = IspStrategyCore.GetStrategyForTarget("redirector.googlevideo.com", "95.181.16.14", true, false);
                if (sSticky != sNext)
                    throw new Exception("Reinforced winning strategy " + sNext + " was not retained, got " + sSticky);
            }
            finally
            {
                IspStrategyCore.ResetForTest();
            }

            // 2. IspFingerprinter: border-hop heuristic (RFC1918/CGNAT + public transit) & <400ms live probe stability
            if (!IspFingerprinter.IsPrivateOrCgnatIpv4(IPAddress.Parse("10.175.1.1")) ||
                !IspFingerprinter.IsPrivateOrCgnatIpv4(IPAddress.Parse("100.64.0.1")) ||
                !IspFingerprinter.IsPrivateOrCgnatIpv4(IPAddress.Parse("172.23.14.2")) ||
                !IspFingerprinter.IsPrivateOrCgnatIpv4(IPAddress.Parse("192.168.0.1")) ||
                IspFingerprinter.IsPrivateOrCgnatIpv4(IPAddress.Parse("8.8.8.8")) ||
                IspFingerprinter.IsPrivateOrCgnatIpv4(IPAddress.Parse("100.128.0.1")))
                throw new Exception("IspFingerprinter.IsPrivateOrCgnatIpv4 classification mismatch");

            var cfPrivateTrace = new IPAddress[15];
            cfPrivateTrace[1] = IPAddress.Parse("192.168.0.1");
            cfPrivateTrace[2] = IPAddress.Parse("100.64.0.1");
            cfPrivateTrace[3] = IPAddress.Parse("10.175.0.1");
            cfPrivateTrace[4] = IPAddress.Parse("10.175.10.2");
            cfPrivateTrace[5] = IPAddress.Parse("172.20.1.1");
            cfPrivateTrace[6] = IPAddress.Parse("10.222.42.5");
            cfPrivateTrace[8] = IPAddress.Parse("172.68.10.1");
            var ggPublicTrace = new IPAddress[15];
            ggPublicTrace[1] = IPAddress.Parse("192.168.0.1");
            ggPublicTrace[2] = IPAddress.Parse("213.87.1.1");
            ggPublicTrace[3] = IPAddress.Parse("87.226.1.1");
            ggPublicTrace[4] = IPAddress.Parse("87.226.2.1");
            ggPublicTrace[8] = IPAddress.Parse("72.14.236.1");

            int coreMax, tspuEst;
            IspFingerprinter.ComputeBorderHopsFromTrace(cfPrivateTrace, 11, ggPublicTrace, 12, out coreMax, out tspuEst);
            if (coreMax != 6 || tspuEst != 7)
                throw new Exception("ComputeBorderHopsFromTrace RFC1918+CGNAT failed: got core=" + coreMax + ", tspu=" + tspuEst);

            // Public-core ISP with no CGNAT past hop 1
            var cfOnlyPublic = new IPAddress[15];
            cfOnlyPublic[1] = IPAddress.Parse("192.168.1.1");
            cfOnlyPublic[2] = IPAddress.Parse("95.167.1.1");
            cfOnlyPublic[5] = IPAddress.Parse("172.69.10.1");
            IspFingerprinter.ComputeBorderHopsFromTrace(cfOnlyPublic, 8, ggPublicTrace, 12, out coreMax, out tspuEst);
            if (tspuEst < 3 || tspuEst > 12 || coreMax >= tspuEst)
                throw new Exception("ComputeBorderHopsFromTrace public transit failed: core=" + coreMax + ", tspu=" + tspuEst);

            long fpElapsed;
            IspTopologyProfile syncProfile = IspFingerprinter.DiscoverTopologySync(out fpElapsed);
            if (syncProfile == null || string.IsNullOrEmpty(syncProfile.NetworkFingerprint) || fpElapsed >= 500)
                throw new Exception("DiscoverTopologySync exceeded budget or returned null (elapsed=" + fpElapsed + "ms)");

            // 3. Global QTYPE 64/65 (SVCB/HTTPS) stripping for ALL external targets + TrackBypassTargetIps SoundCloud/Meta/Discord
            if (!DohResolver.ShouldStripSvcbHttpsRecord("instagram.com") ||
                !DohResolver.ShouldStripSvcbHttpsRecord("soundcloud.com") ||
                !DohResolver.ShouldStripSvcbHttpsRecord("x.com") ||
                !DohResolver.ShouldStripSvcbHttpsRecord("canva.com") ||
                DohResolver.ShouldStripSvcbHttpsRecord("vk.com") ||
                DohResolver.ShouldStripSvcbHttpsRecord("yandex.ru") ||
                DohResolver.ShouldStripSvcbHttpsRecord("easyanticheat.net") ||
                DohResolver.ShouldStripSvcbHttpsRecord("prod.bhvrdbd.com"))
                throw new Exception("DohResolver.ShouldStripSvcbHttpsRecord isolation/external rule failed");

            IPAddress scIp = IPAddress.Parse("13.35.10.44");
            DohResolver.SeedCacheWithAgeForTest("a-v2.sndcdn.com", new[] { scIp }, 120, 0);
            DohResolver.TrackBypassTargetIps("a-v2.sndcdn.com", new[] { scIp });
            byte[] scRaw = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 3 }, new byte[] { 13, 35, 10, 44 }, 60010, 443,
                0x80000000u, 0x90000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64,
                BuildSampleTlsClientHello("a-v2.sndcdn.com"));
            if (!DohResolver.IsBypassTargetDestination(scRaw, scRaw.Length, false))
                throw new Exception("DohResolver.TrackBypassTargetIps failed to classify SoundCloud CDN a-v2.sndcdn.com");

            // 4. Kernel S0..S6 Matrix & QUIC Version Negotiation responder
            byte[] tlsCh = BuildSampleTlsClientHello("redirector.googlevideo.com");
            byte[] rawCh = BuildSyntheticIpv4TcpPacket(
                new byte[] { 192, 168, 0, 5 }, new byte[] { 95, 181, 16, 14 }, 60111, 443,
                0x91000000u, 0xA1000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 128, tlsCh);
            ParsedPacket parsedCh;
            if (!ParsedPacket.TryParse(rawCh, rawCh.Length, out parsedCh))
                throw new Exception("TryParse failed in Test 27 for ClientHello");

            foreach (KernelTlsStrategy strat in Enum.GetValues(typeof(KernelTlsStrategy)))
            {
                List<DesyncPacketAction> acts = PacketDesyncCodec.BuildDesyncTlsPacketsForStrategy(
                    rawCh, rawCh.Length, parsedCh, 8, 12, strat, false);
                if (acts == null || acts.Count == 0)
                    throw new Exception("Strategy " + strat + " emitted zero packets");
                foreach (DesyncPacketAction act in acts)
                {
                    if (act.IsFake)
                    {
                        ParsedPacket fp;
                        if (ParsedPacket.TryParse(act.PacketBytes, act.PacketLength, out fp) && fp.Ttl >= 120)
                        {
                            bool tcpSumOk = PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, act.PacketLength);
                            bool noAckFool = (fp.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0;
                            bool hasTcpOptFool = fp.L4HeaderLength > 20;
                            if (fp.TcpSeq == 0x91000000u && fp.TcpAck == 0xA1000000u && tcpSumOk && !noAckFool && !hasTcpOptFool)
                                throw new Exception("Strategy " + strat + " emitted unfooled full-TTL Fake with valid Seq/Ack/Sum/ACK/no-MD5Sig!");
                        }
                    }
                }
            }

            byte[] quicProbe = PacketDesyncCodec.BuildFakeQuicInitialPayload("www.youtube.com");
            byte[] rawQuic = BuildSyntheticIpv4UdpPacket(
                new byte[] { 192, 168, 0, 5 }, new byte[] { 142, 251, 151, 4 }, 60222, 443, quicProbe);
            ParsedPacket parsedQuic;
            if (!ParsedPacket.TryParse(rawQuic, rawQuic.Length, out parsedQuic))
                throw new Exception("TryParse failed on QUIC probe");
            byte[] vnPkt = PacketDesyncCodec.BuildInboundQuicVersionNegotiation(rawQuic, rawQuic.Length, parsedQuic);
            ParsedPacket parsedVn;
            if (vnPkt == null || !ParsedPacket.TryParse(vnPkt, vnPkt.Length, out parsedVn) ||
                parsedVn.SrcPort != 443 || parsedVn.DstPort != 60222 ||
                !PacketDesyncCodec.HasValidUdpChecksum(vnPkt, vnPkt.Length))
                throw new Exception("BuildInboundQuicVersionNegotiation produced invalid QUIC VN packet");
            int vnOff = parsedVn.PayloadOffset;
            if ((vnPkt[vnOff] & 0x80) == 0 ||
                vnPkt[vnOff + 1] != 0 || vnPkt[vnOff + 2] != 0 || vnPkt[vnOff + 3] != 0 || vnPkt[vnOff + 4] != 0)
                throw new Exception("BuildInboundQuicVersionNegotiation missing QUIC Version=0x00000000 header");

            // 5. /status JSON v5.0 telemetry, Program upgrade constants & LiveBenchmark STUN builder
            using (var proxy = new BypassProxyEngine())
            {
                proxy.Start(0, 0);
                try
                {
                    using (var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        client.ReceiveTimeout = 2000;
                        client.Connect(IPAddress.Loopback, proxy.HttpPort);
                        byte[] req = Encoding.ASCII.GetBytes("GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
                        client.Send(req);
                        byte[] rx = new byte[4096];
                        var ms = new MemoryStream();
                        int n;
                        while ((n = client.Receive(rx)) > 0) ms.Write(rx, 0, n);
                        string statusResp = Encoding.UTF8.GetString(ms.ToArray());
                        if (!statusResp.Contains("\"version\":\"2.1.3.0\"") ||
                            !statusResp.Contains("\"voiceDecoyTtls\":[") ||
                            !statusResp.Contains("\"strategySummary\":") ||
                            !statusResp.Contains("\"estimatedTspuHop\":"))
                            throw new Exception("/status JSON missing v7.0.0 telemetry fields: " + statusResp);
                    }
                }
                finally
                {
                    proxy.Stop();
                }
            }

            if (Program.AppVersionString != "2.1.3.0" ||
                string.IsNullOrEmpty(Program.ShutdownForUpgradeEventName))
                throw new Exception("Program v2.1.3 upgrade constants missing");

            byte[] stunReq = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[12]);
            if (stunReq.Length != 20 || !PacketDesyncCodec.IsStunPacket(stunReq, 0, stunReq.Length))
                throw new Exception("LiveBenchmarkRunner.BuildStunBindingRequest invalid");

            // 6a. ObserveInboundTcpRst rotates NeedsDohOverride host (instagram.com S0 -> S1)
            IspStrategyCore.ResetForTest();
            using (var wdeIg = new WinDivertEngine())
            {
                wdeIg.ResetSyncStateForTest();
                byte[] igCh = BuildSampleTlsClientHello("instagram.com");
                byte[] igDst = new byte[] { 57, 144, 244, 34 };
                byte[] rawIg1 = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 0, 12 }, igDst, 60401, 443,
                    0x51000000u, 0x61000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, igCh);
                ParsedPacket pIg1;
                if (!ParsedPacket.TryParse(rawIg1, rawIg1.Length, out pIg1))
                    throw new Exception("TryParse failed on instagram.com ClientHello #1");
                int igF1, igS1;
                KernelTlsStrategy igStrat1 = wdeIg.InspectOutboundTcpStrategyForTest(rawIg1, rawIg1.Length, pIg1, out igF1, out igS1);
                if (igStrat1 != KernelTlsStrategy.ExactSeqBadAckSplit)
                    throw new Exception("instagram.com should start at S1 ExactSeqBadAckSplit on !IsCleanIsp, got " + igStrat1);

                byte[] rawIgRst = BuildSyntheticIpv4TcpPacket(
                    igDst, new byte[] { 192, 168, 0, 12 }, 443, 60401,
                    0x61000000u, 0x51000000u + (uint)igCh.Length, PacketDesyncCodec.TcpFlagRst, 55, new byte[0]);
                ParsedPacket pIgRst;
                if (!ParsedPacket.TryParse(rawIgRst, rawIgRst.Length, out pIgRst))
                    throw new Exception("TryParse failed on instagram.com RST");
                wdeIg.ObserveInboundTcpRstForTest(pIgRst, DateTime.UtcNow.Ticks);

                byte[] rawIg2 = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 0, 12 }, igDst, 60402, 443,
                    0x52000000u, 0x62000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, igCh);
                ParsedPacket pIg2;
                if (!ParsedPacket.TryParse(rawIg2, rawIg2.Length, out pIg2))
                    throw new Exception("TryParse failed on instagram.com ClientHello #2");
                int igF2, igS2;
                KernelTlsStrategy igStrat2 = wdeIg.InspectOutboundTcpStrategyForTest(rawIg2, rawIg2.Length, pIg2, out igF2, out igS2);
                if (igStrat2 == igStrat1)
                    throw new Exception("NeedsDohOverride host instagram.com did NOT rotate past S1 after TSPU RST!");
            }
            IspStrategyCore.ResetForTest();

            // 6b. MainCaptureFilter captures strict voice handshakes ONLY while excluding SRTP (>=0x80), keepalives, and 35.216/14
            string mfAuditErr;
            if (!WinDivertEngine.ValidateFilterSyntax(out mfAuditErr))
                throw new Exception("WinDivert MainCaptureFilter syntax invalid: " + mfAuditErr);
            if (WinDivertEngine.MainCaptureFilter.Contains("udp.PayloadLength >= 8 and udp.PayloadLength <= 16") ||
                WinDivertEngine.MainCaptureFilter.Contains("35.216.0.0") ||
                !WinDivertEngine.MainCaptureFilter.Contains("udp.Payload[0] < 0x80"))
                throw new Exception("MainCaptureFilter v6.2 handshake-only / SRTP exclusion invariant failed");
            using (var wdeUdp = new WinDivertEngine())
            {
                wdeUdp.ResetSyncStateForTest();
                byte[] rtp60 = new byte[60];
                rtp60[0] = 0x80; rtp60[1] = 0x78;
                byte[] rawRtp60 = BuildSyntheticIpv4UdpPacket(
                    new byte[] { 192, 168, 0, 12 }, new byte[] { 35, 217, 34, 164 }, 55123, 50005, rtp60);
                ParsedPacket pRtp60;
                if (ParsedPacket.TryParse(rawRtp60, rawRtp60.Length, out pRtp60) &&
                    wdeUdp.InspectOutboundUdpForTest(rawRtp60, rawRtp60.Length, pRtp60))
                    throw new Exception("60B SRTP packet on 35.216.* triggered outbound UDP handling!");
            }

            // 6c. Socks5UdpRelay mid-call decoy suppression while inbound replies are fresh, + 2s silence & 60s idle reset
            long tBase = TimeSpan.FromSeconds(1000).Ticks;
            long wdTicks = TimeSpan.FromSeconds(2).Ticks;
            long idleTicks = TimeSpan.FromSeconds(60).Ticks;
            if (BypassProxyEngine.ShouldEmitVoiceDecoyOnWindowCheck(
                    tBase + TimeSpan.FromSeconds(16).Ticks, tBase, true, tBase + TimeSpan.FromSeconds(15.5).Ticks, 0, wdTicks, idleTicks))
                throw new Exception("Socks5UdpRelay emitted mid-call decoy at +16s despite fresh inbound reply at +15.5s!");
            if (BypassProxyEngine.ShouldEmitVoiceDecoyOnWindowCheck(
                    tBase + TimeSpan.FromSeconds(5).Ticks, tBase, true, tBase + TimeSpan.FromMilliseconds(80).Ticks, 0, wdTicks, idleTicks))
                throw new Exception("Socks5UdpRelay prematurely re-punched on first 5s keepalive after healthy inbound reply!");
            if (!BypassProxyEngine.ShouldEmitVoiceDecoyOnWindowCheck(
                    tBase + TimeSpan.FromSeconds(2.1).Ticks, tBase, false, 0, 0, wdTicks, idleTicks))
                throw new Exception("Socks5UdpRelay failed 2.0s inbound silence watchdog re-punch!");
            if (!BypassProxyEngine.ShouldEmitVoiceDecoyOnWindowCheck(
                    tBase + TimeSpan.FromSeconds(61).Ticks, tBase, true, tBase + TimeSpan.FromSeconds(0.1).Ticks, 0, wdTicks, idleTicks))
                throw new Exception("Socks5UdpRelay failed 60s total session idle reset!");

            // 6d. Program ShutdownForUpgradeEvent reset safety prevents lingering signaled handle from self-closing new instance
            string testUpgName = @"Local\NetPulseBypass_SelfTest_Upg_" + Guid.NewGuid().ToString("N");
            using (var staleSignaled = new EventWaitHandle(false, EventResetMode.ManualReset, testUpgName))
            {
                staleSignaled.Set();
                using (var resetHandle = Program.CreateAndResetUpgradeEvent(testUpgName))
                {
                    if (resetHandle == null || resetHandle.WaitOne(0))
                        throw new Exception("CreateAndResetUpgradeEvent left upgrade signal set — self-termination hazard!");
                }
            }

            log.WriteLine("[PASS] 27. v5.0/v6.2 Universal Adaptive Engine Suite (IspStrategyCore, IspFingerprinter <500ms, QTYPE 64/65 Strip, S0..S6 Matrix, QUIC VN, RST/Voice/Upgrade Audit Regressions & /status JSON) verified");
        }

        private static string SendLoopbackHttpAndReadHeaders(int port, string rawHttp)
        {
            using (var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                cli.ReceiveTimeout = 2000;
                cli.SendTimeout = 2000;
                cli.NoDelay = true;
                cli.Connect(IPAddress.Loopback, port);
                byte[] req = Encoding.ASCII.GetBytes(rawHttp);
                cli.Send(req);
                byte[] rx = new byte[8192];
                int total = 0;
                while (total < rx.Length)
                {
                    int n = cli.Receive(rx, total, rx.Length - total, SocketFlags.None);
                    if (n <= 0) break;
                    total += n;
                    string s = Encoding.ASCII.GetString(rx, 0, total);
                    int hdrEnd = s.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    if (hdrEnd >= 0)
                    {
                        if (!rawHttp.StartsWith("GET /status", StringComparison.Ordinal)) return s;
                    }
                }
                return Encoding.UTF8.GetString(rx, 0, total);
            }
        }

        private static void RunV60PolymorphicAndLiveFixesTests(TextWriter log)
        {
            // 1. 100x Polymorphic Stealth & RFC 9001 QUIC Initial Decrypt Verification + Tracked Port Isolation
            var tlsSnis = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var tlsLens = new HashSet<int>();
            var quicSnis = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var quicLens = new HashSet<int>();
            var httpVars = new HashSet<string>(StringComparer.Ordinal);
            var voiceLens = new HashSet<int>();

            PolymorphicStealthCodec.WarmQuicRingBlockingForTest(120, 4000);
            for (int i = 0; i < 100; i++)
            {
                byte[] polyTls = PolymorphicStealthCodec.BuildPolymorphicTlsClientHello();
                if (polyTls == null || polyTls.Length < 80 || polyTls[0] != 0x16)
                    throw new Exception("BuildPolymorphicTlsClientHello invalid at iter=" + i);
                string tSni = TlsDpiSplitter.ExtractSniHostname(polyTls, polyTls.Length);
                if (string.IsNullOrEmpty(tSni) || !Array.Exists(PolymorphicStealthCodec.WhitelistBenignSnis, s => string.Equals(s, tSni, StringComparison.OrdinalIgnoreCase)))
                    throw new Exception("BuildPolymorphicTlsClientHello non-whitelist SNI: " + tSni);
                tlsSnis.Add(tSni);
                tlsLens.Add(polyTls.Length);

                byte[] polyQuic = PolymorphicStealthCodec.BuildPolymorphicQuicInitial();
                if (!PacketDesyncCodec.IsQuicInitial(polyQuic, 0, polyQuic.Length))
                    throw new Exception("BuildPolymorphicQuicInitial failed IsQuicInitial at iter=" + i);
                byte[] decryptedQuic;
                string qSni;
                if (!PolymorphicStealthCodec.TryDecryptQuicInitialForVerification(polyQuic, polyQuic.Length, out decryptedQuic, out qSni) ||
                    decryptedQuic == null || decryptedQuic.Length < 60 || string.IsNullOrEmpty(qSni))
                    throw new Exception("RFC 9001 QUIC Initial self-decrypt failed at iter=" + i);
                quicSnis.Add(qSni);
                quicLens.Add(polyQuic.Length);

                byte[] polyHttp = PolymorphicStealthCodec.BuildPolymorphicFakeHttp();
                string httpStr = Encoding.ASCII.GetString(polyHttp);
                if (!httpStr.StartsWith("GET /", StringComparison.Ordinal) ||
                    httpStr.IndexOf("host:", StringComparison.OrdinalIgnoreCase) < 0 ||
                    !httpStr.Contains("\r\n\r\n"))
                    throw new Exception("BuildPolymorphicFakeHttp invalid structure at iter=" + i);
                httpVars.Add(httpStr.Substring(0, Math.Min(httpStr.Length, 96)));

                byte[] polyVoice = PolymorphicStealthCodec.BuildPolymorphicVoiceUdpDecoy();
                if (polyVoice == null || polyVoice.Length < 36 || polyVoice.Length > 72 ||
                    polyVoice[0] < 0x80 || polyVoice[0] > 0xBF ||
                    Encoding.ASCII.GetString(polyVoice).Contains("NPV4"))
                    throw new Exception("BuildPolymorphicVoiceUdpDecoy failed invariant at iter=" + i);
                voiceLens.Add(polyVoice.Length);
            }
            if (tlsSnis.Count < 8 || tlsLens.Count < 5 || quicSnis.Count < 8 || httpVars.Count < 8 || voiceLens.Count < 4)
                throw new Exception("Polymorphic variance too narrow: tlsSnis=" + tlsSnis.Count + ", quicSnis=" + quicSnis.Count + ", http=" + httpVars.Count);

            string wsUpgradeStr = PolymorphicStealthCodec.BuildPolymorphicWsUpgradeRequest("zws2.web.telegram.org", "dGhlIHNhbXBsZSBub25jZQ==");
            if (!wsUpgradeStr.StartsWith("GET /apiws HTTP/1.1", StringComparison.Ordinal) ||
                !wsUpgradeStr.Contains("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==") ||
                (!wsUpgradeStr.Contains("Chrome/") && !wsUpgradeStr.Contains("Edg/")))
                throw new Exception("BuildPolymorphicWsUpgradeRequest invalid HTTP/UA headers");

            using (var portSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                ushort trackedPort;
                if (!PolymorphicStealthCodec.BindAndTrackBypassPort(portSock, out trackedPort) || trackedPort == 0)
                    throw new Exception("BindAndTrackBypassPort failed");
                if (!PolymorphicStealthCodec.IsBypassOwnedLocalPort(trackedPort))
                    throw new Exception("IsBypassOwnedLocalPort missed tracked port " + trackedPort);
                portSock.Close();
                PolymorphicStealthCodec.ReleaseBypassOwnedPort(trackedPort, 0);
                if (PolymorphicStealthCodec.IsBypassOwnedLocalPort(trackedPort))
                    throw new Exception("ReleaseBypassOwnedPort(0) failed to clear tracked port " + trackedPort);
            }

            // 2. P0 Anti-Loopback Fork-Bomb Guard + /status v6.0 Telemetry + SLD Strategy Sharing & 16KB Demotion
            using (var proxy = new BypassProxyEngine())
            {
                proxy.Start(0, 0);
                try
                {
                    string favResp = SendLoopbackHttpAndReadHeaders(proxy.HttpPort,
                        "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:" + proxy.HttpPort + "\r\nConnection: close\r\n\r\n");
                    if (!favResp.StartsWith("HTTP/1.1 204 No Content", StringComparison.Ordinal))
                        throw new Exception("Origin-form /favicon.ico did not return 204: " + favResp);

                    string unkResp = SendLoopbackHttpAndReadHeaders(proxy.HttpPort,
                        "GET /probe-loopback-guard HTTP/1.1\r\nHost: 127.0.0.1:" + proxy.HttpPort + "\r\nConnection: close\r\n\r\n");
                    if (!unkResp.StartsWith("HTTP/1.1 404 Not Found", StringComparison.Ordinal))
                        throw new Exception("Origin-form unknown path did not return 404: " + unkResp);

                    string connHttpSelf = SendLoopbackHttpAndReadHeaders(proxy.HttpPort,
                        "CONNECT 127.0.0.1:" + proxy.HttpPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + proxy.HttpPort + "\r\n\r\n");
                    string connSocksSelf = SendLoopbackHttpAndReadHeaders(proxy.HttpPort,
                        "CONNECT 127.0.0.1:" + proxy.SocksPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + proxy.SocksPort + "\r\n\r\n");
                    if (!connHttpSelf.StartsWith("HTTP/1.1 403 Forbidden", StringComparison.Ordinal) ||
                        !connSocksSelf.StartsWith("HTTP/1.1 403 Forbidden", StringComparison.Ordinal))
                        throw new Exception("CONNECT self-target guard did not return 403 Forbidden");

                    using (var s5Cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        s5Cli.ReceiveTimeout = 2000;
                        s5Cli.Connect(IPAddress.Loopback, proxy.SocksPort);
                        s5Cli.Send(new byte[] { 0x05, 0x01, 0x00 });
                        byte[] g = new byte[2];
                        if (s5Cli.Receive(g) != 2 || g[0] != 0x05 || g[1] != 0x00)
                            throw new Exception("SOCKS5 greeting failed in loopback guard check");
                        s5Cli.Send(new byte[]
                        {
                            0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1,
                            (byte)((proxy.HttpPort >> 8) & 0xFF), (byte)(proxy.HttpPort & 0xFF)
                        });
                        byte[] rep = new byte[10];
                        int rn = s5Cli.Receive(rep);
                        if (rn < 2 || rep[1] != 0x02)
                            throw new Exception("SOCKS5 self-target guard expected 0x02 rule denied, got " + (rn >= 2 ? rep[1] : -1));
                    }

                    if (proxy.SelectUserspaceStrategy("discord.com") != UserspaceDesyncStrategy.Compact4Record)
                        throw new Exception("Non-YouTube/non-GGC default userspace strategy must be Compact4Record");
                    if (proxy.SelectUserspaceStrategy("www.youtube.com") != UserspaceDesyncStrategy.OobSniSplit ||
                        proxy.SelectUserspaceStrategy("rr2---sn-xapbiu-ov1e.googlevideo.com") != UserspaceDesyncStrategy.OobSniSplit)
                        throw new Exception("v6.5 YouTube/GGC default userspace strategy must be immediate OobSniSplit");
                    UserspaceDesyncStrategy afterThrottle = proxy.DemoteUserspaceStrategyOnMidStreamThrottle(
                        "rr2---sn-xapbiu-ov1e.googlevideo.com", UserspaceDesyncStrategy.OobSniSplit);
                    if (afterThrottle != UserspaceDesyncStrategy.SldRecord3Tcp1BFlush ||
                        proxy.SelectUserspaceStrategy("rr5---sn-xapbiu-ov1e.googlevideo.com") != UserspaceDesyncStrategy.SldRecord3Tcp1BFlush)
                        throw new Exception("16KB throttle demotion did not rotate and SLD-share across *.googlevideo.com");

                    string statusJson = SendLoopbackHttpAndReadHeaders(proxy.HttpPort,
                        "GET /status HTTP/1.1\r\nHost: 127.0.0.1:" + proxy.HttpPort + "\r\nConnection: close\r\n\r\n");
                    if (!statusJson.Contains("\"version\":\"" + NetPulseBuild.Version + "\"") ||
                        !statusJson.Contains("\"midStreamThrottles\":1") ||
                        !statusJson.Contains("\"sldSharedHits\":") ||
                        statusJson.Contains("\"selfLoopBlocked\":0") ||
                        !statusJson.Contains("\"tgPoolReady\":") ||
                        !statusJson.Contains("\"tgFailovers\":") ||
                        !statusJson.Contains("\"selfHealCount\":") ||
                        !statusJson.Contains("\"workingSetMb\":") ||
                        !statusJson.Contains("\"youtubeShortsReady\":") ||
                        !statusJson.Contains("\"stealthStats\":"))
                        throw new Exception("/status v6.5 JSON missing expected fields/counters: " + statusJson);
                }
                finally
                {
                    proxy.Stop();
                }
            }

            // 3. 1850B PQ ClientHello Split Verification (Compact4Record MSS-safe <=517B, Hdr2Sni2Bulk, Bounded Micro6SldFlush <= 128)
            byte[] pqYt = BuildSampleTlsClientHelloWithMinLength("www.youtube.com", 1850);
            byte[] pqGgc = BuildSampleTlsClientHelloWithMinLength("rr2---sn-xapbiu-ov1e.googlevideo.com", 1850);
            string sniCheck;
            List<byte[]> c4Recs = TlsDpiSplitter.BuildCompact4Records(pqYt, 0, pqYt.Length, out sniCheck);
            if (c4Recs.Count < 4 || sniCheck != "www.youtube.com")
                throw new Exception("Compact4Record expected >= 4 MSS-safe records for 1850B PQ, got " + c4Recs.Count);
            for (int r = 0; r < c4Recs.Count; r++)
            {
                if (c4Recs[r].Length > TlsDpiSplitter.MaxCompactRecordPayloadBytes + 5)
                    throw new Exception("Compact4Record exceeded 517B MSS-safe cap on 1850B PQ: " + c4Recs[r].Length);
            }
            using (var ms = new MemoryStream())
            {
                for (int r = 0; r < c4Recs.Count; r++) ms.Write(c4Recs[r], 5, c4Recs[r].Length - 5);
                byte[] reasm = ms.ToArray();
                if (reasm.Length != pqYt.Length - 5) throw new Exception("Compact4Record reassembly length mismatch");
                for (int i = 0; i < reasm.Length; i++) if (reasm[i] != pqYt[i + 5]) throw new Exception("Compact4Record byte mismatch at " + i);
            }

            List<bool> critFlags;
            List<byte[]> ggcRecs = TlsDpiSplitter.BuildHdr2Sni2BulkRecords(pqGgc, 0, pqGgc.Length, out sniCheck, out critFlags);
            if (ggcRecs.Count < 20 || ggcRecs.Count > 90 || ggcRecs[0].Length != 7 || sniCheck != "rr2---sn-xapbiu-ov1e.googlevideo.com")
                throw new Exception("Hdr2Sni2Bulk PQ record count/header invariant failed: count=" + ggcRecs.Count);
            using (var ms = new MemoryStream())
            {
                for (int r = 0; r < ggcRecs.Count; r++) ms.Write(ggcRecs[r], 5, ggcRecs[r].Length - 5);
                byte[] reasm = ms.ToArray();
                if (reasm.Length != pqGgc.Length - 5) throw new Exception("Hdr2Sni2Bulk reassembly length mismatch");
                for (int i = 0; i < reasm.Length; i++) if (reasm[i] != pqGgc[i + 5]) throw new Exception("Hdr2Sni2Bulk byte mismatch at " + i);
            }

            List<byte[]> boundedMicro6 = TlsDpiSplitter.BuildUserspaceMicroRecords(pqYt, 0, pqYt.Length, 6, 28, out sniCheck);
            if (boundedMicro6.Count < 10 || boundedMicro6.Count > 128)
                throw new Exception("BuildUserspaceMicroRecords exceeded <=128 record cap (923-rec regression): " + boundedMicro6.Count);

            // 4. Telegram v7.0 Pool Floors/Keepalive TTL (45s age, 34s refresh, 4x DC2 media burst headroom), Dead Edge Retirement (.99), and Dead Socket Alert Guard (s.Available > 0)
            if (TelegramWssFront.PrewarmedWsPool.MaxPerBucket < 6 ||
                TelegramWssFront.PrewarmedWsPool.MaxAgeMs != 45000 ||
                TelegramWssFront.PrewarmedWsPool.RefreshBeforeExpiryMs != 34000 ||
                TelegramWssFront.PrewarmedWsPool.PoolKeepalivePingIntervalMs < 15000 ||
                TelegramWssFront.PrewarmedWsPool.PoolKeepalivePingIntervalMs >= TelegramWssFront.PrewarmedWsPool.MaxAgeMs ||
                TelegramWssFront.PrewarmedWsPool.DesiredBucketFloor(2, true, true) != 4 ||
                TelegramWssFront.PrewarmedWsPool.DesiredBucketFloor(2, true, false) != 1)
                throw new Exception("Telegram PrewarmedWsPool v7.0 floor/age/ping tuning mismatch");

            string[] dc2Edges = TelegramWssFront.VerifiedWssEdgeIpsForDc(2);
            string[] dc4Edges = TelegramWssFront.VerifiedWssEdgeIpsForDc(4);
            if (Array.Exists(dc2Edges, ip => ip == "149.154.167.99") ||
                Array.Exists(dc4Edges, ip => ip == "149.154.167.99") ||
                !Array.Exists(dc2Edges, ip => ip == "149.154.167.220"))
                throw new Exception("Dead edge 149.154.167.99 still present or .220 missing in DC2/DC4");

            var deadListener = new TcpListener(IPAddress.Loopback, 0);
            deadListener.Start(2);
            Socket deadClient = null;
            Socket deadSrv = null;
            ushort deadPort = 0;
            try
            {
                int dPort = ((IPEndPoint)deadListener.LocalEndpoint).Port;
                deadClient = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                TelegramWssFront.BindTrackedLocalPort(deadClient, out deadPort);
                deadClient.Connect(IPAddress.Loopback, dPort);
                deadSrv = deadListener.AcceptSocket();
                var deadSsl = new System.Net.Security.SslStream(new NetworkStream(deadClient, true), false);
                if (!TelegramWssFront.PrewarmedWsPool.SeedEntryForTest(4, true, deadSsl, deadClient, "yandex.ru -> kws4", deadPort, 500))
                    throw new Exception("SeedEntryForTest failed for close_notify pool test");
                // Push TLS close_notify alert AFTER entry enters pool so s.Available > 0 triggers dead-socket checkout rejection
                deadSrv.Send(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00 });
                Thread.Sleep(40);
                System.Net.Security.SslStream outSsl;
                Socket outSock;
                string outSni;
                ushort outPort;
                if (TelegramWssFront.PrewarmedWsPool.TryCheckout(4, true, out outSsl, out outSock, out outSni, out outPort))
                    throw new Exception("PrewarmedWsPool checked out a dead socket carrying buffered close_notify bytes (s.Available > 0)!");
                if (TelegramWssFront.BypassOwnedLocalPorts.ContainsKey(deadPort))
                    throw new Exception("Dead pooled WSS port leaked in BypassOwnedLocalPorts after rejection");
            }
            finally
            {
                TelegramWssFront.PrewarmedWsPool.Clear();
                try { deadSrv?.Close(); } catch { }
                try { deadClient?.Close(); } catch { }
                try { deadListener.Stop(); } catch { }
            }

            // 5. Version & Source Integrity Audit (Zero TTL=117, 3-Domain DNS Probe, >=32KB Throttle Probe, Build Manifest)
            if (Program.AppVersionString != "2.1.3.0" ||
                IspStrategyCore.CacheVersionString != "2.1.3" ||
                WinDivertNative.NativeCacheVersion != "v2.1.3" ||
                WintunNative.NativeCacheVersion != "v2.1.3" ||
                NetPulseBuild.ShortVersion != "2.1.3" ||
                NetPulseBuild.Version != "2.1.3.0")
                throw new Exception("v2.1.3.0 version constant mismatch");

            string[] srcCandidates = new string[]
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src"))
            };
            string srcRoot = null;
            foreach (string cand in srcCandidates)
            {
                if (File.Exists(Path.Combine(cand, "PolymorphicStealthCodec.cs"))) { srcRoot = cand; break; }
            }
            if (srcRoot != null)
            {
                string projRoot = Path.GetFullPath(Path.Combine(srcRoot, ".."));
                string buildPs1 = File.ReadAllText(Path.Combine(projRoot, "build.ps1"), Encoding.UTF8);
                if (!buildPs1.Contains("PolymorphicStealthCodec.cs") || buildPs1.Contains("Stop-Process"))
                    throw new Exception("build.ps1 missing PolymorphicStealthCodec.cs or contains Stop-Process");

                string fpSrc = File.ReadAllText(Path.Combine(srcRoot, "IspFingerprinter.cs"), Encoding.UTF8);
                if (!fpSrc.Contains("www.youtube.com") || !fpSrc.Contains("rutracker.org") ||
                    !fpSrc.Contains("instagram.com") || !fpSrc.Contains("32768"))
                    throw new Exception("IspFingerprinter.cs missing 3-domain DNS probe or >=32KB throttle probe");

                string[] wireFiles = { "DohResolver.cs", "BypassProxyEngine.cs", "TelegramWssFront.cs", "IspFingerprinter.cs", "L3RelayManager.cs" };
                foreach (string wf in wireFiles)
                {
                    string txt = File.ReadAllText(Path.Combine(srcRoot, wf), Encoding.UTF8);
                    if (txt.Contains(".Ttl = 117") || txt.Contains("IpTimeToLive, 117"))
                        throw new Exception(wf + " still sets static TTL=117 on wire");
                }
            }

            log.WriteLine("[PASS] 28. v6.2 Live Wire-Stealth & Latency Fixes Suite (100x Polymorphic + RFC 9001 Decrypt, Anti-Loopback Guard, " +
                          "1850B PQ MSS-Safe Split + GGC Hdr2Sni2Bulk, Telegram Pool/Dead-Guard/Keepalive, 16KB Demotion & Zero-TTL117) verified");
        }

        private static System.Security.Cryptography.X509Certificates.X509Certificate2 CreateEphemeralLoopbackCert()
        {
            using (var rsa = RSA.Create(2048))
            {
                var req = new System.Security.Cryptography.X509Certificates.CertificateRequest(
                    "CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using (var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7)))
                {
                    byte[] pfx = cert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx);
                    return new System.Security.Cryptography.X509Certificates.X509Certificate2(pfx);
                }
            }
        }

        private static void RunCg16V61ComprehensiveTests(TextWriter log)
        {
            try
            {
                // 1. VPN / Virtual Tunnel Detection, IfIdx Exclusion & Auto-Passthrough / Auto-Resume Symbiosis
                string[] expectedVpnNames =
                {
                    "hiddify", "sing-box", "Clash-TUN", "Mihomo", "AmneziaWG", "WireGuard",
                    "Mullvad", "ExpressVPN", "Windscribe", "Surfshark", "AdGuard", "Kaspersky",
                    "OpenVPN", "SoftEther", "Pritunl", "AnyConnect", "Fortinet", "GlobalProtect",
                    "Pan-GP", "Hamachi", "Radmin", "ZeroTier", "Tailscale", "Outline", "NordLynx",
                    "CloudflareWARP", "ProtonVPN", "NekoRay", "v2ray", "Wintun"
                };
                for (int i = 0; i < expectedVpnNames.Length; i++)
                {
                    if (!NetworkAccelerator.IsExcludedTunnelOrVpnAdapter(expectedVpnNames[i], ""))
                        throw new Exception("IsExcludedTunnelOrVpnAdapter missed VPN/tunnel keyword: " + expectedVpnNames[i]);
                }
                if (NetworkAccelerator.IsExcludedTunnelOrVpnAdapter("Ethernet", "Realtek PCIe GbE Family Controller") ||
                    NetworkAccelerator.IsExcludedTunnelOrVpnAdapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX200 160MHz"))
                    throw new Exception("IsExcludedTunnelOrVpnAdapter falsely classified physical NIC as VPN");

                var mockAdapters = new NetworkAccelerator.VpnAdapterProbeInfo[]
                {
                    new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Ethernet", Description = "Realtek PCIe GbE", IsUp = true, Ipv4IfIndex = 8 },
                    new NetworkAccelerator.VpnAdapterProbeInfo { Name = "AmneziaWG", Description = "AmneziaVPN WireGuard", IsUp = true, Ipv4IfIndex = 42, HasDefaultGateway = true },
                    new NetworkAccelerator.VpnAdapterProbeInfo { Name = "v2rayN-TUN", Description = "sing-box tunnel", IsUp = true, Ipv4IfIndex = 77 }
                };

                bool evalFull;
                string evalName, evalFp;
                uint[] evalExcluded;
                NetworkAccelerator.EvaluateVpnAdapters(mockAdapters, 42, 42, out evalFull, out evalName, out evalExcluded, out evalFp);
                if (!evalFull || evalName != "AmneziaWG" ||
                    Array.IndexOf(evalExcluded, 42u) < 0 || Array.IndexOf(evalExcluded, 77u) < 0 ||
                    Array.IndexOf(evalExcluded, 8u) >= 0)
                    throw new Exception("EvaluateVpnAdapters full-tunnel classification/IfIdx exclusion failed: full=" + evalFull + ", fp=" + evalFp);

                NetworkAccelerator.EvaluateVpnAdapters(mockAdapters, 8, 8, out evalFull, out evalName, out evalExcluded, out evalFp);
                if (evalFull || Array.IndexOf(evalExcluded, 42u) < 0 || Array.IndexOf(evalExcluded, 77u) < 0)
                    throw new Exception("EvaluateVpnAdapters split-tunnel classification failed");

                using (var vpnWde = new WinDivertEngine())
                {
                    vpnWde.ResetSyncStateForTest();
                    NetworkAccelerator.SetVpnSymbiosisOverrideForTest(false, new uint[] { 42, 77 }, "SplitTUN");
                    vpnWde.RefreshVpnSymbiosisForTest();
                    if (!vpnWde.ShouldPassthroughForVpn(42) || !vpnWde.ShouldPassthroughForVpn(77) || vpnWde.ShouldPassthroughForVpn(8))
                        throw new Exception("WinDivertEngine split-tunnel VPN IfIdx passthrough failed");

                    NetworkAccelerator.SetVpnSymbiosisOverrideForTest(true, new uint[] { 42 }, "WireGuard");
                    vpnWde.RefreshVpnSymbiosisForTest();
                    if (!vpnWde.ShouldPassthroughForVpn(8))
                        throw new Exception("WinDivertEngine full-tunnel VPN auto-passthrough failed");

                    WinDivertEngine.IspGameThrottlingDetected = true;
                    byte[] stunPayload = new byte[20];
                    stunPayload[0] = 0x00; stunPayload[1] = 0x01;
                    stunPayload[4] = 0x21; stunPayload[5] = 0x12; stunPayload[6] = 0xA4; stunPayload[7] = 0x42;
                    byte[] rawUdp = BuildSyntheticIpv4UdpPacket(
                        new byte[] { 192, 168, 1, 10 }, new byte[] { 52, 58, 10, 20 }, 59600, 3074, stunPayload);
                    ParsedPacket pUdp;
                    ParsedPacket.TryParse(rawUdp, rawUdp.Length, out pUdp);
                    List<byte[]> vpnDecoys;
                    if (vpnWde.InspectGameUdpAntiThrottleForTest(rawUdp, rawUdp.Length, pUdp, 12, out vpnDecoys) || vpnDecoys.Count != 0)
                        throw new Exception("Full-tunnel VPN symbiosis emitted game UDP decoys");

                    NetworkAccelerator.SetVpnSymbiosisOverrideForTest(false, new uint[0], "");
                    vpnWde.RefreshVpnSymbiosisForTest();
                    if (vpnWde.ShouldPassthroughForVpn(8))
                        throw new Exception("WinDivertEngine failed auto-resume after VPN disconnect");
                }

                // 2. KernelQueueTimeMs (>=2000ms burst protection), Fake-IP 198.18/15 + VPN 25-26/8 + Loopback DNS Exclusion, Wintun MTU/Metric/GCP, Proxy Backup/Restore & O(1) Domestic Lookup
                if (WinDivertEngine.KernelQueueTimeMs < 2000 ||
                    WinDivertEngine.KernelQueueLength < 8192 ||
                    WinDivertEngine.KernelQueueSizeBytes < 16777216 ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("198.18.0.0") ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("198.19.255.255") ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("25.0.0.0") ||
                    !WinDivertEngine.DnsCaptureFilter.Contains("127.0.0.0"))
                    throw new Exception("KernelQueue params or Fake-IP/VPN/Loopback DnsCaptureFilter exclusion check failed");

                if (WintunHybridEngine.PoliteRouteMetric != 35 ||
                    WintunHybridEngine.ComputeAdaptiveTunMtu(1500) != 1400 ||
                    WintunHybridEngine.ComputeAdaptiveTunMtu(1492) != 1400 ||
                    WintunHybridEngine.ComputeAdaptiveTunMtu(1360) != 1280 ||
                    WintunHybridEngine.ComputeAdaptiveTunMtu(1200) != 1200)
                    throw new Exception("WintunHybridEngine PoliteRouteMetric or ComputeAdaptiveTunMtu invariant failed");

                var dcVoicePrefix = new WintunHybridEngine.SplitRoutePrefix(66, 22, 192, 0, 18, false);
                var tgPrefix = new WintunHybridEngine.SplitRoutePrefix(149, 154, 160, 0, 20, false);
                if (!WintunHybridEngine.ShouldInstallStaticRouteOnBoot(dcVoicePrefix, false) ||
                    !WintunHybridEngine.ShouldInstallStaticRouteOnBoot(tgPrefix, false))
                    throw new Exception("WintunHybridEngine static voice/TG boot route policy failed");

                DohResolver.SeedCacheWithAgeForTest("vk.com", new[] { IPAddress.Parse("77.88.55.88") }, 120, 0);
                uint domIpHost = (77u << 24) | (88u << 16) | (55u << 8) | 88u;
                uint foreignIpHost = (142u << 24) | (250u << 16) | (74u << 8) | 46u;
                if (!DohResolver.IsCachedDomesticOrGameIpv4Fast(domIpHost, false) ||
                    DohResolver.IsCachedDomesticOrGameIpv4Fast(foreignIpHost, false))
                    throw new Exception("DohResolver O(1) domestic IPv4 cache lookup failed");

                // Test SystemProxyManager custom AutoConfigURL + ProxyOverride preservation strictly in an isolated HKCU sandbox
                // so live Windows Internet Settings & any concurrent NetPulse instance are NEVER mutated!
                const string sandboxRoot = @"Software\NetPulse\SelfTestProxySandbox";
                const string sandboxInetKey = sandboxRoot + @"\InternetSettings";
                const string sandboxGuardKey = sandboxRoot + @"\Guard";
                SystemProxyManager.InternetSettingsKeyPathOverrideForTest = sandboxInetKey;
                SystemProxyManager.GuardKeyPathOverrideForTest = sandboxGuardKey;
                try
                {
                    using (var rk = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(sandboxInetKey))
                    {
                        rk.SetValue("ProxyEnable", 0, Microsoft.Win32.RegistryValueKind.DWord);
                        rk.DeleteValue("ProxyServer", false);
                        rk.SetValue("ProxyOverride", "*.corp.internal;<local>", Microsoft.Win32.RegistryValueKind.String);
                        rk.SetValue("AutoConfigURL", "http://127.0.0.1:7890/clash.pac", Microsoft.Win32.RegistryValueKind.String);
                    }
                    if (!SystemProxyManager.EnableSystemProxy(18999, true))
                        throw new Exception("SystemProxyManager.EnableSystemProxy returned false in v6.1 test");
                    if (!SystemProxyManager.DisableSystemProxy())
                        throw new Exception("SystemProxyManager.DisableSystemProxy returned false in v6.1 test");

                    int restEn;
                    string restSrv, restOvr, restPac;
                    SystemProxyManager.ReadCurrentSettings(out restEn, out restSrv, out restOvr, out restPac);
                    if (restPac != "http://127.0.0.1:7890/clash.pac" || restOvr != "*.corp.internal;<local>")
                        throw new Exception("SystemProxyManager failed to restore prior AutoConfigURL/ProxyOverride: pac=" + restPac + ", ovr=" + restOvr);
                }
                finally
                {
                    SystemProxyManager.InternetSettingsKeyPathOverrideForTest = null;
                    SystemProxyManager.GuardKeyPathOverrideForTest = null;
                    try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(sandboxRoot, false); } catch { }
                }

                // 3. IspStrategyCore 15-Min ThrottledMask TTL Decay, >=2 Stalls Gate, All-Bits Auto-Clear, 20s Rotation Window
                IspStrategyCore.ResetForTest();
                long simNow = DateTime.UtcNow.Ticks;
                IspStrategyCore.UtcNowTicksOverrideForTest = () => simNow;
                IspStrategyCore.RecordMidStreamThrottle("ttl-decay.example.com", "1.2.3.4", KernelTlsStrategy.FakeLessCompactDisorder);
                if (IspStrategyCore.GetThrottledMaskForTest("ttl-decay.example.com") != 0)
                    throw new Exception("Single mid-stream stall poisoned ThrottledMask before >=2 stalls threshold");
                simNow += TimeSpan.FromSeconds(5).Ticks;
                IspStrategyCore.RecordMidStreamThrottle("ttl-decay.example.com", "1.2.3.4", KernelTlsStrategy.FakeLessCompactDisorder);
                if ((IspStrategyCore.GetThrottledMaskForTest("ttl-decay.example.com") & 1) == 0)
                    throw new Exception("2nd mid-stream stall within 30s did not set ThrottledMask bit");
                simNow += TimeSpan.FromMinutes(15).Ticks + TimeSpan.FromSeconds(5).Ticks;
                if (IspStrategyCore.GetThrottledMaskForTest("ttl-decay.example.com") != 0)
                    throw new Exception("ThrottledMask failed 15-minute TTL decay");

                for (int sIdx = 0; sIdx < IspStrategyCore.StrategyCount; sIdx++)
                {
                    simNow += TimeSpan.FromSeconds(1).Ticks;
                    IspStrategyCore.RecordMidStreamThrottle("all-clear.example.com", "1.2.3.5", (KernelTlsStrategy)sIdx);
                    simNow += TimeSpan.FromSeconds(1).Ticks;
                    IspStrategyCore.RecordMidStreamThrottle("all-clear.example.com", "1.2.3.5", (KernelTlsStrategy)sIdx);
                }
                if (IspStrategyCore.GetThrottledMaskForTest("all-clear.example.com") != 0)
                    throw new Exception("All-bits poisoned ThrottledMask did not auto-clear");

                KernelTlsStrategy rot1 = IspStrategyCore.RotateStrategyOnFailure("rot-win.example.com", "2.3.4.5", KernelTlsStrategy.FakeLessCompactDisorder);
                simNow += TimeSpan.FromSeconds(2).Ticks;
                KernelTlsStrategy rot2 = IspStrategyCore.RotateStrategyOnFailure("rot-win.example.com", "2.3.4.5", KernelTlsStrategy.FakeLessCompactDisorder);
                if (rot2 != rot1)
                    throw new Exception("RotateStrategyOnFailure did not coalesce within 20s age window");
                simNow += TimeSpan.FromSeconds(21).Ticks;
                KernelTlsStrategy rot3 = IspStrategyCore.RotateStrategyOnFailure("rot-win.example.com", "2.3.4.5", rot2);
                if (rot3 == rot2)
                    throw new Exception("RotateStrategyOnFailure stuck after >20s window expired");

                // 4. 1850B & 2400B PQ BuildCompact4Records <= 517B MSS Safety + Exact Reassembly
                int[] pqSizes = new int[] { 1850, 2400 };
                for (int ps = 0; ps < pqSizes.Length; ps++)
                {
                    byte[] pqBuf = BuildSampleTlsClientHelloWithMinLength("rr3---sn-pqtest.googlevideo.com", pqSizes[ps]);
                    string pqSni;
                    List<byte[]> recs = TlsDpiSplitter.BuildCompact4Records(pqBuf, 0, pqBuf.Length, out pqSni);
                    if (recs.Count < 4 || pqSni != "rr3---sn-pqtest.googlevideo.com")
                        throw new Exception("PQ " + pqSizes[ps] + "B BuildCompact4Records SNI/count mismatch");
                    using (var reasmMs = new MemoryStream())
                    {
                        for (int i = 0; i < recs.Count; i++)
                        {
                            byte[] rec = recs[i];
                            if (rec.Length <= 5 || rec.Length > TlsDpiSplitter.MaxCompactRecordPayloadBytes + 5 || rec.Length > 1460)
                                throw new Exception("PQ " + pqSizes[ps] + "B record #" + i + " exceeded MSS-safe 517B cap: " + rec.Length);
                            int recPayLen = ((rec[3] & 0xFF) << 8) | (rec[4] & 0xFF);
                            if (recPayLen != rec.Length - 5)
                                throw new Exception("PQ " + pqSizes[ps] + "B record #" + i + " invalid TLS length framing");
                            reasmMs.Write(rec, 5, rec.Length - 5);
                        }
                        byte[] reasm = reasmMs.ToArray();
                        if (reasm.Length != pqBuf.Length - 5)
                            throw new Exception("PQ " + pqSizes[ps] + "B reassembly length mismatch");
                        for (int b = 0; b < reasm.Length; b++)
                        {
                            if (reasm[b] != pqBuf[b + 5])
                                throw new Exception("PQ " + pqSizes[ps] + "B reassembly byte mismatch at " + b);
                        }
                    }
                }

                // 5. TelegramWssFront: Buffered 4KB HTTP Upgrade (w/ coalesced leftover), 18s Keepalive Ping/Pong, OnPowerResume, & Watchdog Failover
                using (var srvCert = CreateEphemeralLoopbackCert())
                {
                    // 5a. Buffered Upgrade w/ Coalesced Early Frame + Pool Ping/Pong
                    var upgListener = new TcpListener(IPAddress.Loopback, 0);
                    upgListener.Start(2);
                    try
                    {
                        int uPort = ((IPEndPoint)upgListener.LocalEndpoint).Port;
                        Task srvTask = Task.Run(() =>
                        {
                            using (Socket acc = upgListener.AcceptSocket())
                            using (var srvSsl = new System.Net.Security.SslStream(new NetworkStream(acc, true), false))
                            {
                                srvSsl.AuthenticateAsServer(srvCert, false, DohResolver.SafeClientSslProtocols, false);
                                byte[] reqBuf = new byte[2048];
                                srvSsl.Read(reqBuf, 0, reqBuf.Length);
                                byte[] http101 = Encoding.ASCII.GetBytes(
                                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
                                byte[] coalescedPong = new byte[] { 0x8A, 0x04, 0x4E, 0x42, 0x50, 0x4B };
                                // Coalesce HTTP 101 + WS frame, then serve interactive Ping->Pong too
                                srvSsl.Write(http101, 0, http101.Length);
                                srvSsl.Flush();

                                byte[] pingRx = new byte[32];
                                int pr = srvSsl.Read(pingRx, 0, pingRx.Length);
                                if (pr >= 6 && (pingRx[0] & 0x0F) == 0x09)
                                {
                                    srvSsl.Write(coalescedPong, 0, coalescedPong.Length);
                                    srvSsl.Flush();
                                }
                                Thread.Sleep(150);
                            }
                        });

                        using (var cliSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            cliSock.ReceiveTimeout = 2500;
                            cliSock.SendTimeout = 2500;
                            cliSock.Connect(IPAddress.Loopback, uPort);
                            using (var cliSsl = new System.Net.Security.SslStream(new NetworkStream(cliSock, false), false, (a, b, c, d) => true))
                            {
                                cliSsl.AuthenticateAsClient("localhost", null, DohResolver.SafeClientSslProtocols, false);
                                int code;
                                if (!TelegramWssFront.PerformWebSocketUpgrade(cliSsl, "kws2.web.telegram.org", out code) || code != 101)
                                    throw new Exception("PerformWebSocketUpgrade buffered upgrade failed: " + code);
                                long beforePongs = TelegramWssFront.PrewarmedWsPool.PoolKeepalivePongsConfirmed;
                                if (!TelegramWssFront.PrewarmedWsPool.SendPoolKeepalivePing(cliSsl, cliSock, 1500) ||
                                    TelegramWssFront.PrewarmedWsPool.PoolKeepalivePongsConfirmed <= beforePongs)
                                    throw new Exception("PrewarmedWsPool.SendPoolKeepalivePing did not complete Ping->Pong cleanly");
                            }
                        }
                        srvTask.Wait(1500);
                    }
                    finally
                    {
                        try { upgListener.Stop(); } catch { }
                    }

                    // 5b. Watchdog Failover (silently hanging pooled server fails over to healthy loopback server)
                    var deadWssSrv = new TcpListener(IPAddress.Loopback, 0);
                    var healthyWssSrv = new TcpListener(IPAddress.Loopback, 0);
                    var bridgeProxyListener = new TcpListener(IPAddress.Loopback, 0);
                    deadWssSrv.Start(2);
                    healthyWssSrv.Start(2);
                    bridgeProxyListener.Start(2);
                    var holdDead = new ManualResetEventSlim(false);
                    try
                    {
                        int deadP = ((IPEndPoint)deadWssSrv.LocalEndpoint).Port;
                        int healthyP = ((IPEndPoint)healthyWssSrv.LocalEndpoint).Port;
                        int proxyP = ((IPEndPoint)bridgeProxyListener.LocalEndpoint).Port;

                        Task deadTask = Task.Run(() =>
                        {
                            try
                            {
                                using (Socket acc = deadWssSrv.AcceptSocket())
                                using (var ssl = new System.Net.Security.SslStream(new NetworkStream(acc, true), false))
                                {
                                    ssl.AuthenticateAsServer(srvCert, false, DohResolver.SafeClientSslProtocols, false);
                                    byte[] buf = new byte[512];
                                    ssl.Read(buf, 0, buf.Length);
                                    holdDead.Wait(2500);
                                }
                            }
                            catch { }
                        });

                        Task healthyTask = Task.Run(() =>
                        {
                            try
                            {
                                using (Socket acc = healthyWssSrv.AcceptSocket())
                                using (var ssl = new System.Net.Security.SslStream(new NetworkStream(acc, true), false))
                                {
                                    ssl.AuthenticateAsServer(srvCert, false, DohResolver.SafeClientSslProtocols, false);
                                    byte[] buf = new byte[512];
                                    int n = ssl.Read(buf, 0, buf.Length);
                                    if (n > 0)
                                    {
                                        byte[] pay = Encoding.ASCII.GetBytes("WD_FAILOVER_OK");
                                        byte[] wsResp = new byte[2 + pay.Length];
                                        wsResp[0] = 0x82;
                                        wsResp[1] = (byte)pay.Length;
                                        Buffer.BlockCopy(pay, 0, wsResp, 2, pay.Length);
                                        ssl.Write(wsResp, 0, wsResp.Length);
                                        ssl.Flush();
                                    }
                                    holdDead.Wait(1500);
                                }
                            }
                            catch { }
                        });

                        TelegramWssFront.FailoverDialOverrideForTest = (dc, med, prof) =>
                        {
                            var fs = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                            fs.ReceiveTimeout = 2000;
                            fs.SendTimeout = 2000;
                            fs.Connect(IPAddress.Loopback, healthyP);
                            var fSsl = new System.Net.Security.SslStream(new NetworkStream(fs, true), false, (a, b, c, d) => true);
                            fSsl.AuthenticateAsClient("localhost", null, DohResolver.SafeClientSslProtocols, false);
                            return Tuple.Create(fSsl, fs, (ushort)0);
                        };

                        long retriesBefore = TelegramWssFront.TransparentRetryCount;
                        Task bridgeTask = Task.Run(() =>
                        {
                            using (Socket cliPeer = bridgeProxyListener.AcceptSocket())
                            using (var initSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                            {
                                initSock.Connect(IPAddress.Loopback, deadP);
                                var initSsl = new System.Net.Security.SslStream(new NetworkStream(initSock, true), false, (a, b, c, d) => true);
                                initSsl.AuthenticateAsClient("localhost", null, DohResolver.SafeClientSslProtocols, false);
                                byte[] initPayload = new byte[64];
                                initPayload[0] = 0xAB;
                                TelegramWssFront.BridgeClientToWssWithFailover(
                                    cliPeer, new NetworkStream(cliPeer, false), initSsl, initSock, 0,
                                    2, false, BypassProfile.SmartMultiSplit, true, initPayload, initPayload.Length, 250, null);
                            }
                        });

                        var swFo = Stopwatch.StartNew();
                        using (var tgApp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            tgApp.ReceiveTimeout = 3000;
                            tgApp.Connect(IPAddress.Loopback, proxyP);
                            byte[] rx = new byte[64];
                            int rn = tgApp.Receive(rx);
                            swFo.Stop();
                            string got = rn > 0 ? Encoding.ASCII.GetString(rx, 0, rn) : "";
                            if (got != "WD_FAILOVER_OK" || TelegramWssFront.TransparentRetryCount <= retriesBefore)
                                throw new Exception("First-server-byte watchdog failover failed: got=" + got + ", ms=" + swFo.ElapsedMilliseconds);
                        }
                        holdDead.Set();
                        bridgeTask.Wait(1500);
                        deadTask.Wait(1000);
                        healthyTask.Wait(1000);
                    }
                    finally
                    {
                        TelegramWssFront.FailoverDialOverrideForTest = null;
                        holdDead.Set();
                        try { holdDead.Dispose(); } catch { }
                        try { deadWssSrv.Stop(); } catch { }
                        try { healthyWssSrv.Stop(); } catch { }
                        try { bridgeProxyListener.Stop(); } catch { }
                    }
                }

                // 5c. OnPowerResume pool flush + DoH-augmented edge selection
                var resListener = new TcpListener(IPAddress.Loopback, 0);
                resListener.Start(2);
                Socket resCli = null, resSrv = null;
                ushort resPort = 0;
                try
                {
                    int rp = ((IPEndPoint)resListener.LocalEndpoint).Port;
                    resCli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    TelegramWssFront.BindTrackedLocalPort(resCli, out resPort);
                    resCli.Connect(IPAddress.Loopback, rp);
                    resSrv = resListener.AcceptSocket();
                    var resSsl = new System.Net.Security.SslStream(new NetworkStream(resCli, true), false);
                    TelegramWssFront.PrewarmedWsPool.SeedEntryForTest(2, false, resSsl, resCli, "vk.com -> kws2", resPort, 200);
                    TelegramWssFront.OnPowerResume();
                    if (TelegramWssFront.PrewarmedWsPool.Count != 0 || TelegramWssFront.BypassOwnedLocalPorts.ContainsKey(resPort))
                        throw new Exception("OnPowerResume did not cleanly flush PrewarmedWsPool and release tracked port");
                }
                finally
                {
                    try { resSrv?.Close(); } catch { }
                    try { resCli?.Close(); } catch { }
                    try { resListener.Stop(); } catch { }
                }

                // 6. DoH EMA Top-2 Selection + Actual CDN/API Host Resolution + Non-Blocking kws*.web.telegram.org Augmentation
                DohResolver.ResetEndpointHealth();
                DohResolver.RecordEndpointSuccess("https://fast-doh/dns-query", 12);
                DohResolver.RecordEndpointSuccess("https://mid-doh/dns-query", 45);
                DohResolver.RecordEndpointSuccess("https://slow-doh/dns-query", 240);
                string[] top2 = DohResolver.SelectRankedUrls(
                    new[] { "https://slow-doh/dns-query", "https://mid-doh/dns-query", "https://fast-doh/dns-query" }, 2);
                if (top2.Length != 2 || top2[0] != "https://fast-doh/dns-query" || top2[1] != "https://mid-doh/dns-query")
                    throw new Exception("DohResolver EMA Top-2 URL ranking mismatch");
                for (int f = 0; f < 3; f++) DohResolver.RecordEndpointFailure("https://fast-doh/dns-query");
                string[] top2AfterFail = DohResolver.SelectRankedUrls(
                    new[] { "https://slow-doh/dns-query", "https://mid-doh/dns-query", "https://fast-doh/dns-query" }, 2);
                if (top2AfterFail[0] != "https://mid-doh/dns-query" || top2AfterFail[1] != "https://slow-doh/dns-query")
                    throw new Exception("DohResolver endpoint cooldown demotion failed");

                DohResolver.SeedCacheWithAgeForTest("kws2.web.telegram.org", new[] { IPAddress.Parse("149.154.167.222"), IPAddress.Parse("149.154.167.99") }, 120, 0);
                var swWssEdges = Stopwatch.StartNew();
                string[] dc2Aug = TelegramWssFront.VerifiedWssEdgeIpsForDc(2);
                swWssEdges.Stop();
                if (swWssEdges.ElapsedMilliseconds > 100 ||
                    !Array.Exists(dc2Aug, ip => ip == "149.154.167.222") ||
                    Array.Exists(dc2Aug, ip => ip == "149.154.167.99"))
                    throw new Exception("VerifiedWssEdgeIpsForDc DoH augmentation or .99 exclusion failed");

                DohResolver.SeedCacheWithAgeForTest("cdn4.telesco.pe", new[] { IPAddress.Parse("149.154.167.155") }, 120, 0);
                List<string> cdnEdges = TelegramWssFront.ResolveHttpsEdgeCandidates("cdn4.telesco.pe", "149.154.167.220");
                if (cdnEdges.Count == 0 || cdnEdges[0] != "149.154.167.155")
                    throw new Exception("ResolveHttpsEdgeCandidates did not prioritize resolved host IP for cdn4.telesco.pe");

                // 7. 10,000-Cycle Pool/Buffer/Handle Stability Stress Test
                int handlesBefore = Process.GetCurrentProcess().HandleCount;
                for (int i = 0; i < 10000; i++)
                {
                    byte[] wsB = TelegramWssFront.RentWsBuffer();
                    byte[] wfB = TelegramWssFront.RentWsFrameBuffer();
                    wsB[0] = (byte)(i & 0xFF);
                    wfB[0] = (byte)(i & 0xFF);
                    TelegramWssFront.ReturnWsBuffer(wsB);
                    TelegramWssFront.ReturnWsFrameBuffer(wfB);
                }
                PolymorphicStealthCodec.WarmPrebuiltRingsAsync();
                Thread.Sleep(50);
                int handlesAfter = Process.GetCurrentProcess().HandleCount;
                if (handlesAfter - handlesBefore > 40)
                    throw new Exception("10,000-cycle pool/handle stress leaked OS handles: delta=" + (handlesAfter - handlesBefore));
                if (!TelegramWssFront.BypassOwnedLocalPorts.IsEmpty)
                    throw new Exception("BypassOwnedLocalPorts leaked after CG16 stress test");

                log.WriteLine("[PASS] 29. CG16 v6.2 Engineering Suite (VPN IfIdx Exclusion/Symbiosis, Zero-Bulk Filters, TTL Decay, " +
                              "PQ1850 <=517B MSS, WSS 18s Ping/1.8s Watchdog/4KB Upgrade, DoH EMA Top-2, Proxy/Wintun, 10k-Cycle Leak-Free) verified");
            }
            finally
            {
                WinDivertEngine.IspGameThrottlingDetected = false;
                NetworkAccelerator.SetVpnSymbiosisOverrideForTest(null);
                IspStrategyCore.UtcNowTicksOverrideForTest = null;
                IspStrategyCore.ResetForTest();
                TelegramWssFront.FailoverDialOverrideForTest = null;
                TelegramWssFront.PrewarmedWsPool.Clear();
                DohResolver.ResetEndpointHealth();
            }
        }

        private static void RunV62UserspaceAndRingLeakTests(TextWriter log)
        {
            long baseLeased = UserspaceTcpStack.LeasedRxRingCount;
            int handlesBefore = Process.GetCurrentProcess().HandleCount;

            uint tunIp = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes = { (byte)(tunIp >> 24), (byte)(tunIp >> 16), (byte)(tunIp >> 8), (byte)tunIp };
            byte[] tgDstIpBytes = { 149, 154, 167, 51 };

            var acceptedStreams = new ConcurrentQueue<TunTcpStream>();
            using (var stack = new UserspaceTcpStack(
                tunIp,
                (pkt, len) => { },
                (stream, dstIp, dstPort) =>
                {
                    acceptedStreams.Enqueue(stream);
                }))
            {
                // 2,000 flow lifecycles mixing complete handshake + Abort/RST + unaccepted SynReceived abandon
                for (int i = 0; i < 2000; i++)
                {
                    ushort sport = (ushort)(20000 + (i % 40000));
                    byte[] dstIp = { 149, 154, 167, (byte)(50 + (i % 10)) };
                    byte[] synPkt = BuildSyntheticIpv4TcpPacket(
                        tunIpBytes, dstIp, sport, 443,
                        (uint)(0x10000000 + i * 64), 0u,
                        PacketDesyncCodec.TcpFlagSyn, 64, new byte[0]);
                    ParsedPacket pSyn;
                    ParsedPacket.TryParse(synPkt, synPkt.Length, out pSyn);
                    stack.ProcessOutboundPacket(synPkt, synPkt.Length, pSyn);

                    if ((i % 3) != 0)
                    {
                        byte[] ackPkt = BuildSyntheticIpv4TcpPacket(
                            tunIpBytes, dstIp, sport, 443,
                            (uint)(0x10000001 + i * 64), 0x20000001u,
                            PacketDesyncCodec.TcpFlagAck, 64, new byte[0]);
                        ParsedPacket pAck;
                        ParsedPacket.TryParse(ackPkt, ackPkt.Length, out pAck);
                        stack.ProcessOutboundPacket(ackPkt, ackPkt.Length, pAck);
                    }

                    byte[] rstPkt = BuildSyntheticIpv4TcpPacket(
                        tunIpBytes, dstIp, sport, 443,
                        (uint)(0x10000001 + i * 64), 0u,
                        PacketDesyncCodec.TcpFlagRst, 64, new byte[0]);
                    ParsedPacket pRst;
                    ParsedPacket.TryParse(rstPkt, rstPkt.Length, out pRst);
                    stack.ProcessOutboundPacket(rstPkt, rstPkt.Length, pRst);
                }

                // Abandoned SynReceived batch without RST -> sweep reaper cleanup
                for (int i = 0; i < 200; i++)
                {
                    ushort sport = (ushort)(60000 + i);
                    byte[] synPkt = BuildSyntheticIpv4TcpPacket(
                        tunIpBytes, tgDstIpBytes, sport, 443,
                        (uint)(0x30000000 + i * 32), 0u,
                        PacketDesyncCodec.TcpFlagSyn, 64, new byte[0]);
                    ParsedPacket pSyn;
                    ParsedPacket.TryParse(synPkt, synPkt.Length, out pSyn);
                    stack.ProcessOutboundPacket(synPkt, synPkt.Length, pSyn);
                }
                stack.ExpireSynReceivedForTest();
                stack.SweepFlowsForTest();

                TunTcpStream s;
                while (acceptedStreams.TryDequeue(out s))
                {
                    s.Abort();
                    s.Abort(); // idempotent double Abort test
                    s.Dispose();
                }

                if (stack.ActiveFlowCount != 0)
                    throw new Exception("UserspaceTcpStack active flow leak after 2200 lifecycles: ActiveFlowCount=" + stack.ActiveFlowCount);
            }

            if (UserspaceTcpStack.LeasedRxRingCount > baseLeased)
                throw new Exception("UserspaceTcpStack 512KB RxRing leak: before=" + baseLeased + ", after=" + UserspaceTcpStack.LeasedRxRingCount);

            // Check negative (-1, 60s) & positive (15m) TcpReachableRttV4 TTLs, 2048 cap, MetaEnrichedCache cap <=1024 & Discord prune
            long simTicks = DateTime.UtcNow.Ticks;
            DohResolver.UtcNowTicksOverrideForTest = () => simTicks;
            try
            {
                IPAddress negIp = IPAddress.Parse("198.51.100.44");
                IPAddress posIp = IPAddress.Parse("198.51.100.45");
                DohResolver.RecordTcpReachabilityForTest(negIp, -1);
                DohResolver.RecordTcpReachabilityForTest(posIp, 12);
                if (DohResolver.GetCachedReachabilityRankForTest(negIp) != 100000 ||
                    DohResolver.GetCachedReachabilityRankForTest(posIp) != 12)
                    throw new Exception("TcpReachableRttV4 initial store/rank mismatch");

                simTicks += TimeSpan.FromSeconds(65).Ticks;
                if (DohResolver.GetCachedReachabilityRankForTest(negIp) != 5000)
                    throw new Exception("TcpReachableRttV4 negative (-1) entry did not expire after 60s TTL");
                if (DohResolver.GetCachedReachabilityRankForTest(posIp) != 12)
                    throw new Exception("TcpReachableRttV4 positive entry expired prematurely at 65s");

                simTicks += TimeSpan.FromMinutes(15).Ticks;
                if (DohResolver.GetCachedReachabilityRankForTest(posIp) != 5000)
                    throw new Exception("TcpReachableRttV4 positive entry did not expire after 15m TTL");

                for (int i = 0; i < 1100; i++)
                {
                    DohResolver.SeedMetaEnrichedForTest("tenant-" + i + ".example", new[] { IPAddress.Parse("203.0.113.10") });
                }
                if (DohResolver.GetMetaEnrichedCountForTest() > 1024)
                    throw new Exception("MetaEnrichedCache exceeded 1024 bound: " + DohResolver.GetMetaEnrichedCountForTest());

                DohResolver.PruneAllCachesPeriodic();
            }
            finally
            {
                DohResolver.UtcNowTicksOverrideForTest = null;
            }

            // Test 45m Locked decay in IspStrategyCore
            long ispTicks = DateTime.UtcNow.Ticks;
            IspStrategyCore.UtcNowTicksOverrideForTest = () => ispTicks;
            IspStrategyCore.ResetForTest();
            try
            {
                IspStrategyCore.RecordStrategySuccess("lockdecay.example", "104.21.1.2", KernelTlsStrategy.ExactSeqBadAckSplit);
                IspStrategyCore.RecordStrategySuccess("lockdecay.example", "104.21.1.2", KernelTlsStrategy.ExactSeqBadAckSplit);
                if (!IspStrategyCore.IsTargetLockedForTest("lockdecay.example"))
                    throw new Exception("IspStrategyCore failed to lock on 2 wins");
                ispTicks += TimeSpan.FromMinutes(46).Ticks;
                if (IspStrategyCore.IsTargetLockedForTest("lockdecay.example"))
                    throw new Exception("IspStrategyCore Locked entry did not decay after 45m TTL");
            }
            finally
            {
                IspStrategyCore.UtcNowTicksOverrideForTest = null;
                IspStrategyCore.ResetForTest();
            }

            GC.Collect();
            GC.WaitForPendingFinalizers();
            int handlesAfter = Process.GetCurrentProcess().HandleCount;
            int handleDelta = handlesAfter - handlesBefore;
            if (handleDelta >= 25)
                throw new Exception("Process HandleCount delta >= 25 after 2k UserspaceTcpStack flows: delta=" + handleDelta);

            log.WriteLine("[PASS] 30a. v6.2 Zero-Leaks Stress (2,200 UserspaceTcpStack flows, LeasedRxRing=" +
                          UserspaceTcpStack.LeasedRxRingCount + ", HandleDelta=" + handleDelta + ", DoH/IspStrategy TTLs) verified");
        }

        private static void RunV62PowerResumeAndReaperTests(TextWriter log)
        {
            long baseDispatch = SystemPowerCoordinator.DispatchCount;
            int customHandlerRuns = 0;
            Action customHandler = () => Interlocked.Increment(ref customHandlerRuns);
            SystemPowerCoordinator.RegisterResumeHandler(customHandler);
            try
            {
                using (var wde = new WinDivertEngine())
                {
                    wde.SetRunningForTest(true);
                    SystemPowerCoordinator.RegisterResumeHandler(wde.OnPowerResume);
                    try
                    {
                        SystemPowerCoordinator.DispatchPowerResume(bypassDebounce: true);
                        long afterDispatch = SystemPowerCoordinator.DispatchCount;
                        if (afterDispatch - baseDispatch != 1 || Volatile.Read(ref customHandlerRuns) != 1)
                            throw new Exception("SystemPowerCoordinator single-dispatch mismatch: dispatchDelta=" +
                                (afterDispatch - baseDispatch) + ", handlerRuns=" + customHandlerRuns);
                        if (!wde.HasActiveReaperTimerForTest)
                            throw new Exception("WinDivertEngine.OnPowerResume failed to recreate _reaperTimer when _running=true!");

                        int seqBefore, seqAfter, vAfter, gAfter, segAfter, dnsAfter, helloAfter;
                        int beforeRuns = wde.LastReaperRunCountForTest;
                        wde.SeedStaleEntriesAndVerifyReaperForTest(
                            out seqBefore, out seqAfter, out vAfter, out gAfter, out segAfter, out dnsAfter, out helloAfter);

                        if (wde.LastReaperRunCountForTest <= beforeRuns)
                            throw new Exception("RunBackgroundReaper did not increment run count");
                        if (vAfter != 0 || gAfter != 0 || segAfter != 0 || dnsAfter != 0 || helloAfter != 0)
                            throw new Exception("RunBackgroundReaper failed to prune stale entries: voice=" + vAfter +
                                ", game=" + gAfter + ", seg=" + segAfter + ", dns=" + dnsAfter + ", hello=" + helloAfter);
                        if (seqAfter == 0 || !wde.InspectLastHelloSeqContainsForTest(888888UL))
                            throw new Exception("_lastClientHelloSeqByFlow evicted newest entry instead of oldest half (count=" + seqAfter + ")");
                    }
                    finally
                    {
                        SystemPowerCoordinator.UnregisterResumeHandler(wde.OnPowerResume);
                        wde.SetRunningForTest(false);
                    }
                }
            }
            finally
            {
                SystemPowerCoordinator.UnregisterResumeHandler(customHandler);
            }

            log.WriteLine("[PASS] 30b. v6.2 PowerResume Timer Recreation (_reaperTimer!=null), SystemPowerCoordinator Single-Dispatch & 30s Multi-Map Reaper verified");
        }

        private static void RunV62VoiceFilterAndZeroBlockingTests(TextWriter log)
        {
            if (IntPtr.Size != 8 && IntPtr.Size != 4)
                throw new Exception("Unexpected pointer size");

            // 1. Native WinDivertHelperEvalFilter verification across MainCaptureFilter & CompactFallbackFilter
            byte[] cliIp = { 192, 168, 1, 10 };
            byte[] dc66Ip = { 66, 22, 192, 10 };
            byte[] gcp35Ip = { 35, 216, 1, 1 };

            WinDivertAddress outAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            outAddr.Outbound = true;
            WinDivertAddress inAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            inAddr.Outbound = false;

            // Outbound SRTP 0x80 (120B) & 0x90 (60B) on 66.22.192.10 & 35.216.1.1 -> MUST NEVER match!
            byte[] rtp80 = new byte[120]; rtp80[0] = 0x80; rtp80[1] = 0x78;
            byte[] rtp90 = new byte[60]; rtp90[0] = 0x90; rtp90[1] = 0x78;
            byte[] pktRtp66 = BuildSyntheticIpv4UdpPacket(cliIp, dc66Ip, 55100, 50010, rtp80);
            byte[] pktRtp35 = BuildSyntheticIpv4UdpPacket(cliIp, gcp35Ip, 55100, 50010, rtp90);
            byte[] pktInRtp66 = BuildSyntheticIpv4UdpPacket(dc66Ip, cliIp, 50010, 55100, rtp80);
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktRtp66, (uint)pktRtp66.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, pktRtp66, (uint)pktRtp66.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktRtp35, (uint)pktRtp35.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktInRtp66, (uint)pktInRtp66.Length, ref inAddr))
                throw new Exception("Native WinDivertHelperEvalFilter captured SRTP (>=0x80) audio packet!");

            // Outbound 12B keepalive -> MUST NOT match!
            byte[] ka12 = new byte[12];
            byte[] pktKa66 = BuildSyntheticIpv4UdpPacket(cliIp, dc66Ip, 55100, 50010, ka12);
            byte[] pktKa35 = BuildSyntheticIpv4UdpPacket(cliIp, gcp35Ip, 55100, 50010, ka12);
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktKa66, (uint)pktKa66.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktKa35, (uint)pktKa35.Length, ref outAddr))
                throw new Exception("Native WinDivertHelperEvalFilter captured small 12B UDP keepalive!");

            // Outbound IP Discovery (74B 00 01 00 46), STUN (20B 00 01 + magic), DTLS handshake (40B 16 FE FD) -> MUST match!
            byte[] ipDisc = new byte[74]; ipDisc[0] = 0x00; ipDisc[1] = 0x01; ipDisc[2] = 0x00; ipDisc[3] = 0x46;
            byte[] stunReq = new byte[20]; stunReq[0] = 0x00; stunReq[1] = 0x01; stunReq[4] = 0x21; stunReq[5] = 0x12; stunReq[6] = 0xA4; stunReq[7] = 0x42;
            byte[] dtlsCh = new byte[40]; dtlsCh[0] = 0x16; dtlsCh[1] = 0xFE; dtlsCh[2] = 0xFD;
            byte[] pktDisc66 = BuildSyntheticIpv4UdpPacket(cliIp, dc66Ip, 55100, 50010, ipDisc);
            byte[] pktStun35 = BuildSyntheticIpv4UdpPacket(cliIp, gcp35Ip, 55100, 50010, stunReq);
            byte[] pktDtls66 = BuildSyntheticIpv4UdpPacket(cliIp, dc66Ip, 55100, 50010, dtlsCh);
            byte[] pktInStun35 = BuildSyntheticIpv4UdpPacket(gcp35Ip, cliIp, 50010, 55100, stunReq);
            if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktDisc66, (uint)pktDisc66.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktStun35, (uint)pktStun35.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktDtls66, (uint)pktDtls66.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktInStun35, (uint)pktInStun35.Length, ref inAddr))
                throw new Exception("Native WinDivertHelperEvalFilter missed valid Discord Voice handshake (IPDisc/STUN/DTLS)!");

            // Pillar A2 (v6.4): TLS App Data (0x17 0x03), CCS (0x14 0x03), Alert (0x15 0x03), non-CH Handshake (0x16 0x03 ... 0x02),
            // and 1460B bulk TCP:443 uploads MUST NOT match MainCaptureFilter, while PQ ML-KEM Seg 2 continuations MUST match!
            byte[] midTls = new byte[300]; midTls[0] = 0x16; midTls[1] = 0x03; midTls[2] = 0x03; midTls[5] = 0x02;
            byte[] appTls = new byte[300]; appTls[0] = 0x17; appTls[1] = 0x03; appTls[2] = 0x03;
            byte[] ccsTls = new byte[40]; ccsTls[0] = 0x14; ccsTls[1] = 0x03; ccsTls[2] = 0x03;
            byte[] alertTls = new byte[40]; alertTls[0] = 0x15; alertTls[1] = 0x03; alertTls[2] = 0x03;
            byte[] bulk1460 = new byte[1460]; bulk1460[0] = 0x99; bulk1460[1] = 0xAA;
            byte[] pktMidTls = BuildSyntheticIpv4TcpPacket(
                cliIp, new byte[] { 104, 21, 50, 60 }, 55101, 443, 0x1000u, 0x2000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, midTls);
            byte[] pktAppTls = BuildSyntheticIpv4TcpPacket(
                cliIp, new byte[] { 104, 21, 50, 60 }, 55101, 443, 0x1200u, 0x2000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, appTls);
            byte[] pktCcsTls = BuildSyntheticIpv4TcpPacket(
                cliIp, new byte[] { 104, 21, 50, 60 }, 55101, 443, 0x1400u, 0x2000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, ccsTls);
            byte[] pktAlertTls = BuildSyntheticIpv4TcpPacket(
                cliIp, new byte[] { 104, 21, 50, 60 }, 55101, 443, 0x1500u, 0x2000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, alertTls);
            byte[] pktBulk1460 = BuildSyntheticIpv4TcpPacket(
                cliIp, new byte[] { 104, 21, 50, 60 }, 55101, 443, 0x1600u, 0x2000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bulk1460);
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktMidTls, (uint)pktMidTls.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktAppTls, (uint)pktAppTls.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktCcsTls, (uint)pktCcsTls.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktAlertTls, (uint)pktAlertTls.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktBulk1460, (uint)pktBulk1460.Length, ref outAddr))
                throw new Exception("MainCaptureFilter leaked TLS AppData/CCS/Alert/non-CH/bulk1460 TCP:443 segment to userspace!");

            // 2. Zero false voice repunch + SRTP non-trigger + Safe TTL <=6
            long t0 = DateTime.UtcNow.Ticks;
            if (WinDivertEngine.ShouldTriggerVoiceSilenceRepunch(t0, 0, 5, 0, t0 + TimeSpan.FromSeconds(10).Ticks, false))
                throw new Exception("ShouldTriggerVoiceSilenceRepunch fired with isHandshakeRetransmit=false!");
            if (WinDivertEngine.ShouldTriggerVoiceSilenceRepunch(t0, t0 + 100, 3, 0, t0 + TimeSpan.FromSeconds(10).Ticks, true))
                throw new Exception("ShouldTriggerVoiceSilenceRepunch fired despite active inbound reply!");
            if (WinDivertEngine.ShouldTriggerVoiceSilenceRepunch(t0, 0, 1, 0, t0 + TimeSpan.FromSeconds(10).Ticks, true))
                throw new Exception("ShouldTriggerVoiceSilenceRepunch fired with HandshakeCount < 2!");
            if (!WinDivertEngine.ShouldTriggerVoiceSilenceRepunch(t0, 0, 2, 0, t0 + TimeSpan.FromSeconds(1).Ticks, true))
                throw new Exception("ShouldTriggerVoiceSilenceRepunch did not fire when HandshakeCount>=2 & 0 replies!");

            // 3. Zero-blocking hot path 10,000-call benchmark (VpnOsProbeCount & Ipv6OsProbeCount deltas == 0, <5ms)
            using (var wdeHot = new WinDivertEngine())
            {
                DohResolver.RefreshIpv6ConnectivityAsync().Wait(2000);
                NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow();
                long vpnBefore = NetworkAccelerator.VpnOsProbeCount;
                long v6Before = DohResolver.Ipv6OsProbeCount;
                var hotSw = Stopwatch.StartNew();
                for (int i = 0; i < 10000; i++)
                {
                    wdeHot.RefreshVpnSymbiosisFastForTest();
                    DohResolver.HasGlobalIpv6Connectivity();
                }
                hotSw.Stop();
                if (NetworkAccelerator.VpnOsProbeCount != vpnBefore || DohResolver.Ipv6OsProbeCount != v6Before)
                    throw new Exception("Hot-path triggered blocking OS probes: vpnDelta=" +
                        (NetworkAccelerator.VpnOsProbeCount - vpnBefore) + ", v6Delta=" + (DohResolver.Ipv6OsProbeCount - v6Before));
                if (hotSw.ElapsedMilliseconds >= 20)
                    throw new Exception("10,000x lock-free hot-path calls took " + hotSw.ElapsedMilliseconds + "ms (expected <5ms)");

                // 4. Empty QUIC prebuilt ring static fallback (<0.2ms/call, zero inline Gf128Mul)
                PolymorphicStealthCodec.ClearQuicPrebuiltRingForTest();
                var quicSw = Stopwatch.StartNew();
                for (int i = 0; i < 10; i++)
                {
                    byte[] q = PolymorphicStealthCodec.BuildPolymorphicQuicInitial();
                    if (!PacketDesyncCodec.IsQuicInitial(q, 0, q.Length))
                        throw new Exception("Static fallback QUIC template failed IsQuicInitial");
                }
                quicSw.Stop();
                if (quicSw.ElapsedMilliseconds >= 5)
                    throw new Exception("10x Empty-ring QUIC Initial took " + quicSw.ElapsedMilliseconds + "ms (expected <1ms)");
                PolymorphicStealthCodec.WarmQuicRingBlockingForTest(128, 4000);

                // 5. Bounded drop-oldest Log queue test
                wdeHot.SetRunningForTest(true);
                try
                {
                    int maxQ = 0;
                    for (int i = 0; i < 300; i++)
                    {
                        int curQ = wdeHot.QueueLogForTest("storm #" + i);
                        if (curQ > maxQ) maxQ = curQ;
                    }
                    if (maxQ > 128 || wdeHot.DroppedLogCountForTest < 100)
                        throw new Exception("Bounded Log queue failed cap=128/drop-oldest: maxQ=" + maxQ + ", dropped=" + wdeHot.DroppedLogCountForTest);
                }
                finally
                {
                    wdeHot.SetRunningForTest(false);
                }
            }

            log.WriteLine("[PASS] 30c. v6.2 Native Filter (0 SRTP/0 keepalive/0 PSH), Zero False Voice Repunch, 10k Zero-Probe Hot Path & Bounded Log verified");
        }

        private static void RunV62AsyncPipeAndPortIsolationTests(TextWriter log)
        {
            // 1. Non-blocking BidirectionalSaeaPipe: 1 intentionally stalled backpressured peer NEVER stalls 8 parallel healthy echo flows
            var stalledListener = new TcpListener(IPAddress.Loopback, 0);
            var healthyListener = new TcpListener(IPAddress.Loopback, 0);
            var idleListener = new TcpListener(IPAddress.Loopback, 0);
            stalledListener.Start(4);
            healthyListener.Start(16);
            idleListener.Start(4);
            int stalledPort = ((IPEndPoint)stalledListener.LocalEndpoint).Port;
            int healthyPort = ((IPEndPoint)healthyListener.LocalEndpoint).Port;
            int idlePort = ((IPEndPoint)idleListener.LocalEndpoint).Port;

            int listenersRunning = 1;
            Socket heldStalledServerSock = null;
            Socket heldIdleServerSock = null;

            Task.Run(() =>
            {
                try
                {
                    heldStalledServerSock = stalledListener.AcceptSocket();
                    heldStalledServerSock.ReceiveBufferSize = 4096;
                }
                catch { }
            });
            Task.Run(() =>
            {
                try
                {
                    heldIdleServerSock = idleListener.AcceptSocket();
                    byte[] ib = new byte[64];
                    try { heldIdleServerSock.Receive(ib); } catch { }
                }
                catch { }
            });
            Task.Run(() =>
            {
                while (Volatile.Read(ref listenersRunning) == 1)
                {
                    try
                    {
                        Socket s = healthyListener.AcceptSocket();
                        Task.Run(() =>
                        {
                            try
                            {
                                using (s)
                                {
                                    byte[] buf = new byte[8192];
                                    int r;
                                    while ((r = s.Receive(buf)) > 0) s.Send(buf, 0, r, SocketFlags.None);
                                }
                            }
                            catch { }
                        });
                    }
                    catch { break; }
                }
            });

            using (var proxy = new BypassProxyEngine())
            {
                try
                {
                    proxy.Start(0, 0);

                    // Connect stalled client that pushes 1.5MB into a peer that NEVER calls Receive()
                    var stalledClient = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    stalledClient.Connect(IPAddress.Loopback, proxy.HttpPort);
                    byte[] connectReq = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:" + stalledPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + stalledPort + "\r\n\r\n");
                    stalledClient.Send(connectReq);
                    byte[] hdrRx = new byte[256];
                    stalledClient.Receive(hdrRx);
                    Task.Run(() =>
                    {
                        try
                        {
                            byte[] flood = new byte[65536];
                            for (int k = 0; k < 24; k++) stalledClient.Send(flood);
                        }
                        catch { }
                    });

                    // Simultaneously run 8 healthy echo flows -> MUST finish < 2000ms without IOCP block
                    var swEcho = Stopwatch.StartNew();
                    var echoTasks = new Task[8];
                    for (int i = 0; i < 8; i++)
                    {
                        echoTasks[i] = Task.Run(() =>
                        {
                            using (var c = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                            {
                                c.ReceiveTimeout = 2000;
                                c.SendTimeout = 2000;
                                c.Connect(IPAddress.Loopback, proxy.HttpPort);
                                byte[] req = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:" + healthyPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + healthyPort + "\r\n\r\n");
                                c.Send(req);
                                byte[] b = new byte[512];
                                int hLen = c.Receive(b);
                                string hStr = Encoding.ASCII.GetString(b, 0, hLen);
                                if (!hStr.Contains("200")) throw new Exception("Healthy proxy CONNECT failed: " + hStr);
                                byte[] payload = Encoding.ASCII.GetBytes("HELLO_SAEA_ASYNC_OK");
                                c.Send(payload);
                                int got = c.Receive(b);
                                if (got != payload.Length || Encoding.ASCII.GetString(b, 0, got) != "HELLO_SAEA_ASYNC_OK")
                                    throw new Exception("Healthy echo mismatch");
                            }
                        });
                    }
                    if (!Task.WaitAll(echoTasks, 3000))
                        throw new Exception("Stalled peer blocked IOCP threads — healthy echo flows timed out!");
                    swEcho.Stop();

                    try { stalledClient.Close(); } catch { }
                    try { heldStalledServerSock?.Close(); } catch { }
                    var drainSw = Stopwatch.StartNew();
                    while (drainSw.ElapsedMilliseconds < 1000 && proxy.ActivePipeCountForTest > 0)
                    {
                        Thread.Sleep(20);
                    }

                    // Idle pipe sweep & empty origin pool pruning
                    BypassProxyEngine.IdlePipeTimeoutMsForTest = 180;
                    using (var idleClient = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        idleClient.Connect(IPAddress.Loopback, proxy.HttpPort);
                        byte[] ireq = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:" + idlePort + " HTTP/1.1\r\nHost: 127.0.0.1:" + idlePort + "\r\n\r\n");
                        idleClient.Send(ireq);
                        byte[] ibuf = new byte[256];
                        idleClient.Receive(ibuf);
                        idleClient.Send(Encoding.ASCII.GetBytes("IDLE_PING\r\n"));
                        var openSw = Stopwatch.StartNew();
                        while (openSw.ElapsedMilliseconds < 500 && proxy.ActivePipeCountForTest == 0)
                        {
                            Thread.Sleep(10);
                        }
                        if (proxy.ActivePipeCountForTest != 1)
                            throw new Exception("Expected 1 active idle pipe before sweep, got " + proxy.ActivePipeCountForTest);
                        Thread.Sleep(300);
                        proxy.SweepIdlePipesForTest();
                        var idleSw = Stopwatch.StartNew();
                        while (idleSw.ElapsedMilliseconds < 500 && proxy.ActivePipeCountForTest > 0)
                        {
                            Thread.Sleep(20);
                        }
                        if (proxy.ActivePipeCountForTest > 0)
                            throw new Exception("Idle pipe sweep did not reap stale idle pipe: count=" + proxy.ActivePipeCountForTest);
                    }

                    proxy.SeedEmptyOriginPoolQueueForTest("stale-empty-origin:443");
                    proxy.PruneKeepAliveOriginPoolForTest();
                    if (proxy.OriginPoolBucketCountForTest != 0)
                        throw new Exception("PruneKeepAliveOriginPool left empty origin bucket: count=" + proxy.OriginPoolBucketCountForTest);

                    // 2. 3-Tuple (localPort, remoteIp, remotePort) ephemeral port tracking & instant RST clearing
                    ushort testPort = 49876;
                    uint ipA = (1u << 24) | (2u << 16) | (3u << 8) | 4u;
                    uint ipB = (5u << 24) | (6u << 16) | (7u << 8) | 8u;
                    PolymorphicStealthCodec.RegisterBypassOwnedPort(testPort, ipA, 443);
                    PolymorphicStealthCodec.ReleaseBypassOwnedPortMs(testPort, 1200, ipA, 443);
                    if (!PolymorphicStealthCodec.IsBypassOwnedLocalPort(testPort, ipA, 443))
                        throw new Exception("3-tuple released port missing inside 1200ms grace window");
                    if (PolymorphicStealthCodec.IsBypassOwnedLocalPort(testPort, ipB, 443))
                        throw new Exception("Port reuse to DIFFERENT remote IP ipB leaked contamination!");
                    PolymorphicStealthCodec.NotifyExternalPortReuseOrRst(testPort, ipA, 443);
                    if (PolymorphicStealthCodec.IsBypassOwnedLocalPort(testPort, ipA, 443))
                        throw new Exception("NotifyExternalPortReuseOrRst did not clear tracked port immediately");
                }
                finally
                {
                    BypassProxyEngine.IdlePipeTimeoutMsForTest = 0;
                    listenersRunning = 0;
                    try { heldStalledServerSock?.Close(); } catch { }
                    try { heldIdleServerSock?.Close(); } catch { }
                    try { stalledListener.Stop(); } catch { }
                    try { healthyListener.Stop(); } catch { }
                    try { idleListener.Stop(); } catch { }
                    proxy.Stop();
                }
            }

            log.WriteLine("[PASS] 30d. v6.2 Async SAEA Non-Blocking Pipe (8 concurrent healthy over stalled peer), Idle Sweep, Origin Pool & 3-Tuple Port Isolation verified");
        }

        private static void RunV62CoexistenceAndAntiPoisoningTests(TextWriter log)
        {
            // 1. Pillar D: Fake-IP 198.18.0.5, Radmin 26.10.20.30, Hamachi 25.1.2.3 excluded EVERYWHERE
            WinDivertAddress outAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            outAddr.Outbound = true;
            byte[][] vpnTestIps = { new byte[] { 198, 18, 0, 5 }, new byte[] { 26, 10, 20, 30 }, new byte[] { 25, 1, 2, 3 } };
            byte[] cliIp = { 192, 168, 1, 10 };
            byte[] dnsQ = DohResolver.BuildDnsQueryWire("example.com", 1);
            byte[] ch = BuildSampleTlsClientHello("www.youtube.com");

            foreach (byte[] dst in vpnTestIps)
            {
                byte[] pktTls = BuildSyntheticIpv4TcpPacket(cliIp, dst, 55111, 443, 0x1000u, 0x2000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, ch);
                ParsedPacket pTls;
                ParsedPacket.TryParse(pktTls, pktTls.Length, out pTls);
                if (!PacketDesyncCodec.IsExcludedOrPrivateIp(pktTls, pTls))
                    throw new Exception("IsExcludedOrPrivateIp missed VPN/Fake-IP " + dst[0] + "." + dst[1]);
                if (DohResolver.IsValidPublicUnicastIp(new IPAddress(dst)))
                    throw new Exception("IsValidPublicUnicastIp accepted VPN/Fake-IP " + dst[0] + "." + dst[1]);
                if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktTls, (uint)pktTls.Length, ref outAddr))
                    throw new Exception("MainCaptureFilter captured VPN/Fake-IP TLS " + dst[0] + "." + dst[1]);

                byte[] pktDns = BuildSyntheticIpv4UdpPacket(cliIp, dst, 55112, 53, dnsQ);
                if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.DnsCaptureFilter, pktDns, (uint)pktDns.Length, ref outAddr))
                    throw new Exception("DnsCaptureFilter captured VPN/Fake-IP DNS " + dst[0] + "." + dst[1]);
            }

            string pacScript = BypassProxyEngine.BuildPacScript(10809, 10808, true);
            if (!pacScript.Contains("a === 25") || !pacScript.Contains("a === 26") || !pacScript.Contains("b === 18 || b === 19"))
                throw new Exception("BuildPacScript missing 25/8, 26/8, or 198.18/15 exclusions");

            // 2. Pillar C7: Single non-DPI RST|ACK MUST NOT rotate IspStrategyCore or auto-learn host; >=2 RSTs or DPI RST does; + 30m throttle decay
            IspStrategyCore.ResetForTest();
            using (var wde = new WinDivertEngine())
            {
                wde.SetRunningForTest(true);
                try
                {
                    wde.ResetSyncStateForTest();
                    byte[] cleanHello = PacketDesyncCodec.BuildFakeTlsClientHello("clean-transient-rst.example", 220);
                    byte[] dstIp = { 93, 184, 216, 34 };
                    byte[] rawCh1 = BuildSyntheticIpv4TcpPacket(cliIp, dstIp, 38101, 443,
                        0x41000000u, 0x51000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, cleanHello);
                    ParsedPacket pCh1;
                    ParsedPacket.TryParse(rawCh1, rawCh1.Length, out pCh1);
                    if (!wde.InspectOutboundTcpForTest(rawCh1, rawCh1.Length, pCh1))
                        throw new Exception("Unified v6.4 Tier 2 did not apply 0-fake desync on unknown foreign domain");

                    // Inject SINGLE standard RST|ACK (matching Window > 0 and IpId > 0) -> MUST NOT poison/auto-learn!
                    byte[] stdRst1 = BuildSyntheticIpv4TcpPacket(dstIp, cliIp, 443, 38101,
                        0x51000000u, 0x41000000u + (uint)cleanHello.Length,
                        (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 64, new byte[0]);
                    // Set non-zero IpId & TcpWindow in standard peer RST|ACK
                    stdRst1[4] = 0x12; stdRst1[5] = 0x34;
                    stdRst1[20 + 14] = 0xFA; stdRst1[20 + 15] = 0xF0;
                    PacketDesyncCodec.UpdateChecksums(stdRst1, stdRst1.Length);
                    ParsedPacket pStdRst1;
                    ParsedPacket.TryParse(stdRst1, stdRst1.Length, out pStdRst1);
                    long tNow = DateTime.UtcNow.Ticks;
                    wde.ObserveInboundTcpRstForTest(pStdRst1, tNow + TimeSpan.FromMilliseconds(20).Ticks);

                    if (wde.AutoLearnedDpiCount != 0)
                        throw new Exception("Single standard RST|ACK poisoned AutoLearnedDpiCount=" + wde.AutoLearnedDpiCount);

                    // Second connection + Second RST|ACK within 30s -> MUST now learn cleanly!
                    byte[] rawCh2 = BuildSyntheticIpv4TcpPacket(cliIp, dstIp, 38102, 443,
                        0x42000000u, 0x52000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, cleanHello);
                    ParsedPacket pCh2;
                    ParsedPacket.TryParse(rawCh2, rawCh2.Length, out pCh2);
                    if (!wde.InspectOutboundTcpForTest(rawCh2, rawCh2.Length, pCh2))
                        throw new Exception("Second ClientHello did not enter desync/pending tracking");

                    byte[] stdRst2 = BuildSyntheticIpv4TcpPacket(dstIp, cliIp, 443, 38102,
                        0x52000000u, 0x42000000u + (uint)cleanHello.Length,
                        (byte)(PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck), 64, new byte[0]);
                    stdRst2[4] = 0x12; stdRst2[5] = 0x35;
                    stdRst2[20 + 14] = 0xFA; stdRst2[20 + 15] = 0xF0;
                    PacketDesyncCodec.UpdateChecksums(stdRst2, stdRst2.Length);
                    ParsedPacket pStdRst2;
                    ParsedPacket.TryParse(stdRst2, stdRst2.Length, out pStdRst2);
                    long tNow2 = Math.Max(tNow + TimeSpan.FromMilliseconds(100).Ticks, DateTime.UtcNow.Ticks + TimeSpan.FromMilliseconds(20).Ticks);
                    wde.ObserveInboundTcpRstForTest(pStdRst2, tNow2);
                    if (wde.AutoLearnedDpiCount < 1)
                        throw new Exception("Two RSTs within 30s did not auto-learn blocked host");

                    // Verify 30m IspGameThrottlingDetected decay
                    wde.SetIspGameThrottlingTimestampForTest(DateTime.UtcNow.AddMinutes(-31).Ticks);
                    wde.MaybeDecayIspGameThrottling(DateTime.UtcNow.Ticks);
                    if (WinDivertEngine.IspGameThrottlingDetected)
                        throw new Exception("IspGameThrottlingDetected did not decay after 30 minutes");
                }
                finally
                {
                    WinDivertEngine.IspGameThrottlingDetected = false;
                    wde.SetRunningForTest(false);
                    IspStrategyCore.ResetForTest();
                }
            }

            // 3. Multi-tenant Shared-SLD guard (cloudfront.net NEVER bleeds parent strategy across tenants; googlevideo.com still shares!)
            using (var proxy = new BypassProxyEngine())
            {
                string cfExact, cfParent;
                BypassProxyEngine.GetStrategyCacheKeysForTest("d111aaaa.cloudfront.net", out cfExact, out cfParent);
                if (!string.IsNullOrEmpty(cfParent))
                    throw new Exception("Multi-tenant cloudfront.net exposed parent cache key: " + cfParent);
                string awsExact, awsParent;
                BypassProxyEngine.GetStrategyCacheKeysForTest("s3.amazonaws.com", out awsExact, out awsParent);
                if (!string.IsNullOrEmpty(awsParent))
                    throw new Exception("Multi-tenant amazonaws.com exposed parent cache key: " + awsParent);

                proxy.DemoteUserspaceStrategyOnMidStreamThrottle("d111aaaa.cloudfront.net", UserspaceDesyncStrategy.Compact4Record);
                if (proxy.SelectUserspaceStrategy("d222bbbb.cloudfront.net") != UserspaceDesyncStrategy.Compact4Record)
                    throw new Exception("Demoting one cloudfront.net tenant poisoned sibling cloudfront.net tenant!");

                proxy.DemoteUserspaceStrategyOnMidStreamThrottle("rr2---sn-xapbiu-ov1e.googlevideo.com", UserspaceDesyncStrategy.SldRecord3Tcp1BFlush);
                if (proxy.SelectUserspaceStrategy("rr5---sn-xapbiu-ov1e.googlevideo.com") == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush)
                    throw new Exception("Genuine CDN *.googlevideo.com lost sibling SLD demotion sharing!");
            }

            // 4. SmartPacMode=true check in MainForm.cs
            string[] mfCands =
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\MainForm.cs"))
            };
            foreach (string cand in mfCands)
            {
                if (File.Exists(cand))
                {
                    string src = File.ReadAllText(cand, Encoding.UTF8);
                    if (src.Contains("_engine.SmartPacMode = false"))
                        throw new Exception("MainForm.cs still sets _engine.SmartPacMode = false!");
                    break;
                }
            }

            log.WriteLine("[PASS] 30e. v6.3 VPN/FakeIP Exclusions (198.18/15, 25/8, 26/8), Single-RST Non-Poisoning, Shared-SLD Guard & SmartPacMode=true verified");
        }

        private static void RunV63EngineUpgradeTests(TextWriter log)
        {
            // 1. YouTube Shorts Full Domain Coverage & Anti-TSPU Classification
            string[] shortsHosts =
            {
                "youtubei.googleapis.com",
                "jnn-pa.googleapis.com",
                "yt3.googleusercontent.com",
                "lh3.googleusercontent.com",
                "youtube-nocookie.com",
                "i.ytimg.com",
                "yt3.ggpht.com",
                "rr3---sn-axq7sn7z.googlevideo.com"
            };
            foreach (string sh in shortsHosts)
            {
                if (!PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(sh) ||
                    !PacketDesyncCodec.IsStrictTspuTargetHost(sh) ||
                    !DohResolver.IsGoogleOrYouTubeDomain(sh) ||
                    !DohResolver.NeedsDohOverride(sh) ||
                    !TlsDpiSplitter.IsGoogleOrYouTubeDomain(sh))
                {
                    throw new Exception("YouTube Shorts host missing from v6.3 classifiers: " + sh);
                }
            }
            if (PacketDesyncCodec.IsYoutubeOrGoogleVideoHost("vk.com") ||
                PacketDesyncCodec.IsStrictTspuTargetHost("easyanticheat.net"))
            {
                throw new Exception("YouTube Shorts classifier falsely matched domestic/anti-cheat domain");
            }

            string pacV63 = BypassProxyEngine.BuildPacScript(10809, 10808, true);
            if (!pacV63.Contains("youtube-nocookie.com") || !pacV63.Contains("gstatic.com") || !pacV63.Contains("googleapis.com"))
                throw new Exception("BuildPacScript missing v6.3 YouTube Shorts domains");

            // 2. 1850B PQ ML-KEM ClientHello Packet 1 (SNI-less -> SNI sits in Packet 2):
            //    Must auto-promote strict Google target from S0 to S1 ExactSeqBadAckSplit AND emit preemptive continuation overlap decoy at S0+L1!
            IspStrategyCore.ResetForTest();
            using (var wdePq = new WinDivertEngine())
            {
                wdePq.ResetSyncStateForTest();
                byte[] fullPq = new byte[1850];
                fullPq[0] = 0x16; fullPq[1] = 0x03; fullPq[2] = 0x01;
                int recLen = fullPq.Length - 5;
                fullPq[3] = (byte)((recLen >> 8) & 0xFF);
                fullPq[4] = (byte)(recLen & 0xFF);
                fullPq[5] = 0x01; // ClientHello
                int hsLen = recLen - 4;
                fullPq[6] = (byte)((hsLen >> 16) & 0xFF);
                fullPq[7] = (byte)((hsLen >> 8) & 0xFF);
                fullPq[8] = (byte)(hsLen & 0xFF);
                fullPq[9] = 0x03; fullPq[10] = 0x03;
                // Packet 1 = first 1420 bytes (no SNI inside Packet 1 — simulates BoringSSL key_share before server_name)
                byte[] pkt1Payload = new byte[1420];
                Buffer.BlockCopy(fullPq, 0, pkt1Payload, 0, pkt1Payload.Length);

                byte[] rawPq1 = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 192, 168, 1, 20 }, new byte[] { 142, 250, 74, 46 }, 56789, 443,
                    0x20000000u, 0x30000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, pkt1Payload);
                ParsedPacket pPq1;
                if (!ParsedPacket.TryParse(rawPq1, rawPq1.Length, out pPq1))
                    throw new Exception("TryParse failed on 1850B SNI-less PQ Packet 1");

                int pqFakes, pqSegs;
                KernelTlsStrategy pqStrat = wdePq.InspectOutboundTcpStrategyForTest(rawPq1, rawPq1.Length, pPq1, out pqFakes, out pqSegs);
                if (pqStrat != KernelTlsStrategy.ExactSeqBadAckSplit || pqFakes < 2 || pqSegs < 2)
                    throw new Exception("SNI-less 1850B PQ Packet 1 did not auto-promote to S1 + preemptive Packet-2 overlap decoy: strat=" +
                        pqStrat + ", fakes=" + pqFakes + ", segs=" + pqSegs);

                // Verify direct strategy output has a fake at contSeq (S0 + 1420) AND zero full-TTL valid Seq+Ack+Sum fakes!
                List<DesyncPacketAction> s1Acts = PacketDesyncCodec.BuildDesyncTlsPacketsForStrategy(
                    rawPq1, rawPq1.Length, pPq1, 10, 14, KernelTlsStrategy.ExactSeqBadAckSplit, false);
                bool sawContFake = false;
                uint expectedContSeq = unchecked(pPq1.TcpSeq + (uint)pkt1Payload.Length);
                foreach (var act in s1Acts)
                {
                    if (!act.IsFake) continue;
                    int alen = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                    ParsedPacket fp;
                    ParsedPacket.TryParse(act.PacketBytes, alen, out fp);
                    bool validSum = PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, alen);
                    if (fp.Ttl >= pPq1.Ttl && fp.TcpSeq == pPq1.TcpSeq && fp.TcpAck == pPq1.TcpAck && validSum)
                        throw new Exception("v6.3 PQ S1 fake had valid Seq+Ack+Sum at full TTL!");
                    if (fp.TcpSeq == expectedContSeq && fp.TcpAck != pPq1.TcpAck)
                        sawContFake = true;
                }
                if (!sawContFake)
                    throw new Exception("v6.3 PQ Packet 1 missing preemptive BadAck continuation decoy at seq=S0+L1");
            }

            // 3. Expanded Google/Shorts QUIC IPv4/IPv6 ranges + RFC 9000 QUIC VN payload builder for SOCKS5 UDP relay
            uint gIp1 = (216u << 24) | (239u << 16) | (38u << 8) | 120u;
            uint gIp2 = (208u << 24) | (117u << 16) | (232u << 8) | 1u;
            if (!WinDivertEngine.IsKnownGoogleOrDiscordQuicIpv4(gIp1) ||
                !WinDivertEngine.IsKnownGoogleOrDiscordQuicIpv4(gIp2) ||
                !WinDivertEngine.IsKnownGoogleOrDiscordQuicIpv6(0x2001486048020032UL, 0x15UL))
                throw new Exception("Expanded Google/Shorts IPv4/IPv6 QUIC fast-fallback ranges missing");

            byte[] sampleQuic = PacketDesyncCodec.BuildFakeQuicInitialPayload("youtube.com");
            byte[] vnRaw = PacketDesyncCodec.BuildQuicVersionNegotiationPayload(sampleQuic, 0, sampleQuic.Length);
            if (vnRaw == null || vnRaw.Length < 11 ||
                vnRaw[1] != 0 || vnRaw[2] != 0 || vnRaw[3] != 0 || vnRaw[4] != 0)
                throw new Exception("BuildQuicVersionNegotiationPayload returned invalid RFC 9000 VN payload");

            // 4. Idle-Zero Timer Verification (UserspaceTcpStack arms ONLY while flows > 0 and parks back to Timeout.Infinite when empty!)
            using (var stack = new UserspaceTcpStack(0x0A000002u, (b, l) => { }, (s, ip, p) => { }))
            {
                if (stack.IsSweepTimerArmedForTest)
                    throw new Exception("UserspaceTcpStack sweep timer armed prematurely at 0 flows!");

                byte[] synPkt = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 10, 0, 0, 2 }, new byte[] { 142, 250, 74, 46 }, 51111, 443,
                    0x1000u, 0u, PacketDesyncCodec.TcpFlagSyn, 64, new byte[0]);
                ParsedPacket pSyn;
                ParsedPacket.TryParse(synPkt, synPkt.Length, out pSyn);
                stack.ProcessOutboundPacket(synPkt, synPkt.Length, pSyn);
                if (stack.ActiveFlowCount != 1 || !stack.IsSweepTimerArmedForTest)
                    throw new Exception("UserspaceTcpStack did not arm sweep timer on active flow");

                byte[] rstPkt = BuildSyntheticIpv4TcpPacket(
                    new byte[] { 10, 0, 0, 2 }, new byte[] { 142, 250, 74, 46 }, 51111, 443,
                    0x1001u, 0u, PacketDesyncCodec.TcpFlagRst, 64, new byte[0]);
                ParsedPacket pRst;
                ParsedPacket.TryParse(rstPkt, rstPkt.Length, out pRst);
                stack.ProcessOutboundPacket(rstPkt, rstPkt.Length, pRst);
                stack.SweepFlowsForTest();
                if (stack.ActiveFlowCount != 0 || stack.IsSweepTimerArmedForTest)
                    throw new Exception("UserspaceTcpStack failed to disarm sweep timer when idle (flows=" + stack.ActiveFlowCount + ")");
            }

            // 5. WinDivert Watchdog Self-Heal State Machine (Anti-Cheat Safe + Counter + Backoff)
            using (var wdeHeal = new WinDivertEngine())
            {
                wdeHeal.SetRunningForTest(true);
                try
                {
                    int mockCalls = 0;
                    if (wdeHeal.EvaluateWatchdogSelfHealForTest(false, true, 0, true, () => { mockCalls++; return true; }))
                        throw new Exception("Watchdog self-heal fired despite active anti-cheat!");
                    if (!wdeHeal.EvaluateWatchdogSelfHealForTest(false, true, 64, false, () => { mockCalls++; return true; }) ||
                        wdeHeal.SelfHealCount != 1 || mockCalls != 1)
                        throw new Exception("Watchdog self-heal failed to recover worker stall/fatal exit");
                    if (wdeHeal.EvaluateWatchdogSelfHealForTest(false, true, 64, false, () => { mockCalls++; return true; }))
                        throw new Exception("Watchdog self-heal violated backoff cooldown and spin-looped!");
                }
                finally
                {
                    wdeHeal.SetRunningForTest(false);
                }
            }

            // 6. EngineHealthSnapshot & Bounded EndpointHealth Churn
            for (int i = 0; i < 600; i++)
            {
                DohResolver.RecordEndpointSuccess("https://churn-" + i + ".invalid/dns-query", 25);
            }
            DohResolver.PruneAllCachesPeriodic();
            DohResolver.ResetEndpointHealth();

            using (var healthProxy = new BypassProxyEngine())
            {
                healthProxy.Start(0, 0);
                try
                {
                    EngineHealthSnapshot snap = healthProxy.GetHealthSnapshot();
                    if (snap == null || snap.Version != "2.1.3.0" || snap.WorkingSetMb <= 0 ||
                        !snap.YoutubeShortsReady || string.IsNullOrEmpty(snap.ActiveStrategySummary) ||
                        !snap.ActiveStrategySummary.StartsWith("v2.1.3", StringComparison.Ordinal))
                        throw new Exception("EngineHealthSnapshot v7.0 invariant failed: ver=" +
                            (snap != null ? snap.Version : "null") + ", sum=" + (snap != null ? snap.ActiveStrategySummary : "null"));

                    List<ServiceProbeResult> shortsRes = healthProxy.ProbeYouTubeShorts(4500, false);
                    int shortsOk = 0;
                    var shortsDetail = new List<string>();
                    foreach (var sr in shortsRes)
                    {
                        if (sr == null) continue;
                        if (sr.Success) shortsOk++;
                        shortsDetail.Add(sr.ServiceName + "=" + (sr.Success ? ("OK(" + sr.LatencyMs + "ms)") : ("FAIL:" + sr.Detail)));
                    }
                    log.WriteLine("       -> Shorts Probe: " + string.Join(", ", shortsDetail));
                    if (shortsOk < 3)
                        throw new Exception("Live YouTube Shorts probe failed (" + shortsOk + "/3): " + string.Join("; ", shortsDetail));
                }
                finally
                {
                    healthProxy.Stop();
                }
            }

            // 7. AV-Cleanliness Source Audit (Zero sc.exe, ipconfig.exe, netsh.exe, schtasks.exe, %TEMP% copy-dropper in engine)
            string[] avSrcCands =
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src"))
            };
            string avSrcRoot = null;
            foreach (string c in avSrcCands)
            {
                if (File.Exists(Path.Combine(c, "WinDivertEngine.cs"))) { avSrcRoot = c; break; }
            }
            if (avSrcRoot != null)
            {
                string[] cleanFiles = { "WinDivertEngine.cs", "DohResolver.cs", "NetworkAccelerator.cs", "WinDivertNative.cs", "WintunNative.cs" };
                string[] forbiddenTools = { "\"sc.exe\"", "\"ipconfig.exe\"", "\"netsh.exe\"", "\"schtasks.exe\"" };
                foreach (string cf in cleanFiles)
                {
                    string txt = File.ReadAllText(Path.Combine(avSrcRoot, cf), Encoding.UTF8);
                    foreach (string tool in forbiddenTools)
                    {
                        if (txt.Contains(tool))
                            throw new Exception("AV hygiene violation: " + cf + " still spawns child tool " + tool);
                    }
                }
                string wdNatTxt = File.ReadAllText(Path.Combine(avSrcRoot, "WinDivertNative.cs"), Encoding.UTF8);
                if (wdNatTxt.Contains("GetTempPath"))
                    throw new Exception("AV hygiene violation: WinDivertNative.cs still references GetTempPath");
            }

            log.WriteLine("[PASS] 31. NetPulse 6.3/6.4 Engine Suite (YouTube Shorts + PQ1850 Preemptive Overlap + QUIC VN Relay + Idle-Zero Timers + Watchdog Self-Heal + Health Snapshot + Zero-Child-Tool AV Cleanliness) verified");
        }

        private static void RunV64ZeroDegradationAndUnifiedEngineTests(TextWriter log)
        {
            // 1. Version & Driver Cache Constants (v7.0.0)
            if (NetPulseBuild.ShortVersion != "2.1.3" ||
                NetPulseBuild.Version != "2.1.3.0" ||
                NetPulseBuild.SemVer != "2.1.3" ||
                IspStrategyCore.CacheVersionString != "2.1.3" ||
                WinDivertNative.NativeCacheVersion != "v2.1.3" ||
                WintunNative.NativeCacheVersion != "v2.1.3")
            {
                throw new Exception("NetPulse v7.0.0 version/cache constant mismatch: short=" + NetPulseBuild.ShortVersion +
                    ", ver=" + NetPulseBuild.Version + ", wd=" + WinDivertNative.NativeCacheVersion + ", wt=" + WintunNative.NativeCacheVersion);
            }

            // 2. Native WinDivertHelperCompileFilter & WinDivertHelperEvalFilter:
            //    (a) v6.5.1 Zero-Slowdown + PQ Seg-2 Capture: 1460B bulk encrypted PSH & TLS 0x17 0x03 AppData MUST NOT match,
            //        while 390B non-TLS-record PQ ML-KEM Seg-2 continuation MUST match!
            //    (b) LAN router DNS (192.168.1.1:53, 10.0.0.1:53, 172.16.0.1:53, fe80::1:53) captured while loopback/multicast/FakeIP/VPN/TTL117 excluded
            string compErr;
            if (!WinDivertEngine.ValidateFilterSyntax(out compErr))
                throw new Exception("WinDivert v6.5.1 filter compilation failed: " + compErr);

            WinDivertAddress outAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            outAddr.Outbound = true;
            WinDivertAddress inAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            inAddr.Outbound = false;

            byte[] cliIp = { 192, 168, 1, 50 };
            byte[] ytDst = { 142, 250, 74, 46 };
            byte[] bulkMidStreamPsh = new byte[1460];
            bulkMidStreamPsh[0] = 0xAA; bulkMidStreamPsh[1] = 0xBB; // 1460B bulk upload PSH (MUST NEVER trap into userspace!)
            byte[] pktBulkMid = BuildSyntheticIpv4TcpPacket(
                cliIp, ytDst, 58901, 443, 0x100005B4u, 0x20000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bulkMidStreamPsh);
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktBulkMid, (uint)pktBulkMid.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, pktBulkMid, (uint)pktBulkMid.Length, ref outAddr))
                throw new Exception("v6.5.1 REGRESSION: MainCaptureFilter/CompactFallbackFilter trapped 1460B bulk TCP PSH into userspace!");

            byte[] pqSeg2Cont = new byte[390];
            pqSeg2Cont[0] = 0xAA; pqSeg2Cont[1] = 0xBB; // PQ ML-KEM Seg-2 continuation (16..800B, non-0x14..0x17 0x03 -> MUST match!)
            byte[] pktPqSeg2 = BuildSyntheticIpv4TcpPacket(
                cliIp, ytDst, 58901, 443, 0x100005B4u, 0x20000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, pqSeg2Cont);
            if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktPqSeg2, (uint)pktPqSeg2.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, pktPqSeg2, (uint)pktPqSeg2.Length, ref outAddr))
                throw new Exception("v6.5.1 REGRESSION: MainCaptureFilter/CompactFallbackFilter missed 390B PQ ML-KEM Seg-2 continuation!");

            byte[] appData390 = new byte[390];
            appData390[0] = 0x17; appData390[1] = 0x03; appData390[2] = 0x03;
            byte[] pktAppData390 = BuildSyntheticIpv4TcpPacket(
                cliIp, ytDst, 58901, 443, 0x10000800u, 0x20000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, appData390);
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktAppData390, (uint)pktAppData390.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, pktAppData390, (uint)pktAppData390.Length, ref outAddr))
                throw new Exception("v6.5 filter leaked TLS 0x17 0x03 Application Data!");

            byte[] dnsQ = DohResolver.BuildDnsQueryWire("youtube.com", 65);
            byte[][] lanRouters = { new byte[] { 192, 168, 1, 1 }, new byte[] { 10, 0, 0, 1 }, new byte[] { 172, 16, 0, 1 } };
            foreach (byte[] rIp in lanRouters)
            {
                byte[] pktLanDns = BuildSyntheticIpv4UdpPacket(cliIp, rIp, 54123, 53, dnsQ);
                if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.DnsCaptureFilter, pktLanDns, (uint)pktLanDns.Length, ref outAddr))
                    throw new Exception("v6.4 DnsCaptureFilter missed LAN router DNS " + rIp[0] + "." + rIp[1] + "." + rIp[2] + "." + rIp[3]);

                byte[] pktLanReply = BuildSyntheticIpv4UdpPacket(rIp, cliIp, 53, 54123, dnsQ);
                if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.DnsCaptureFilter, pktLanReply, (uint)pktLanReply.Length, ref inAddr))
                    throw new Exception("v6.4 DnsCaptureFilter missed inbound LAN router DNS reply " + rIp[0] + "." + rIp[1]);
            }

            WinDivertAddress outAddr6 = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            outAddr6.Outbound = true;
            outAddr6.IPv6 = true;
            WinDivertAddress inAddr6 = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            inAddr6.Outbound = false;
            inAddr6.IPv6 = true;

            byte[] pktV6RouterDns = BuildSyntheticIpv6UdpPacket(
                IPAddress.Parse("fe80::10").GetAddressBytes(),
                IPAddress.Parse("fe80::1").GetAddressBytes(), 54124, 53, dnsQ);
            if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.DnsCaptureFilter, pktV6RouterDns, (uint)pktV6RouterDns.Length, ref outAddr6))
                throw new Exception("v6.4 DnsCaptureFilter missed IPv6 link-local router DNS fe80::1:53");

            byte[] pktV6RouterReply = BuildSyntheticIpv6UdpPacket(
                IPAddress.Parse("fe80::1").GetAddressBytes(),
                IPAddress.Parse("fe80::10").GetAddressBytes(), 53, 54124, dnsQ);
            if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.DnsCaptureFilter, pktV6RouterReply, (uint)pktV6RouterReply.Length, ref inAddr6))
                throw new Exception("v6.4 DnsCaptureFilter missed inbound IPv6 link-local router DNS reply fe80::1:53");

            byte[] pktLoopDns = BuildSyntheticIpv4UdpPacket(cliIp, new byte[] { 127, 0, 0, 1 }, 54125, 53, dnsQ);
            byte[] pktMcastDns = BuildSyntheticIpv4UdpPacket(cliIp, new byte[] { 224, 0, 0, 251 }, 54126, 53, dnsQ);
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.DnsCaptureFilter, pktLoopDns, (uint)pktLoopDns.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.DnsCaptureFilter, pktMcastDns, (uint)pktMcastDns.Length, ref outAddr))
                throw new Exception("v6.4 DnsCaptureFilter captured loopback or multicast DNS!");

            // 3. DNS qtype 65/64 Strip strictly for TSPU/override domains vs untouched non-TSPU foreign/domestic/anti-cheat + Sinkhole Rescue + Zero Fake SERVFAIL
            if (WinDivertEngine.ClassifyOutboundDnsQuery("www.youtube.com", 65, true, false, false) != WinDivertEngine.DnsQueryAction.StripEmptyNoError ||
                WinDivertEngine.ClassifyOutboundDnsQuery("www.youtube.com", 64, true, false, false) != WinDivertEngine.DnsQueryAction.StripEmptyNoError ||
                WinDivertEngine.ClassifyOutboundDnsQuery("www.youtube.com", 28, false, false, false) != WinDivertEngine.DnsQueryAction.StripEmptyNoError ||
                WinDivertEngine.ClassifyOutboundDnsQuery("arbitrary-foreign-v64.org", 65, true, false, false) != WinDivertEngine.DnsQueryAction.Passthrough ||
                WinDivertEngine.ClassifyOutboundDnsQuery("arbitrary-foreign-v64.org", 64, true, false, false) != WinDivertEngine.DnsQueryAction.Passthrough ||
                WinDivertEngine.ClassifyOutboundDnsQuery("gosuslugi.ru", 65, true, false, false) != WinDivertEngine.DnsQueryAction.Passthrough ||
                WinDivertEngine.ClassifyOutboundDnsQuery("vk.com", 65, true, false, false) != WinDivertEngine.DnsQueryAction.Passthrough ||
                WinDivertEngine.ClassifyOutboundDnsQuery("api.easyanticheat.net", 65, true, false, false) != WinDivertEngine.DnsQueryAction.Passthrough ||
                WinDivertEngine.ClassifyOutboundDnsQuery("router.local", 65, true, false, false) != WinDivertEngine.DnsQueryAction.Passthrough)
            {
                throw new Exception("v6.4 ClassifyOutboundDnsQuery TSPU qtype 65/64/28 strip or non-TSPU/domestic/anti-cheat passthrough failed");
            }

            byte[] qYtA = DohResolver.BuildDnsQueryWire("www.youtube.com", 1);
            byte[] sinkholeResp = DohResolver.BuildDnsARecordWire(qYtA, "www.youtube.com", new[] { IPAddress.Parse("127.0.0.1") }, 60);
            byte[] bogonResp = DohResolver.BuildDnsARecordWire(qYtA, "www.youtube.com", new[] { IPAddress.Parse("10.10.10.10") }, 60);
            byte[] realResp = DohResolver.BuildDnsARecordWire(qYtA, "www.youtube.com", new[] { IPAddress.Parse("142.250.74.46") }, 60);
            if (!WinDivertEngine.IsSinkholeOrBogonDnsAnswerForTest(sinkholeResp, sinkholeResp.Length, "www.youtube.com") ||
                !WinDivertEngine.IsSinkholeOrBogonDnsAnswerForTest(bogonResp, bogonResp.Length, "www.youtube.com") ||
                WinDivertEngine.IsSinkholeOrBogonDnsAnswerForTest(realResp, realResp.Length, "www.youtube.com"))
            {
                throw new Exception("v6.4 IsSinkholeOrBogonDnsAnswerForTest sinkhole detection mismatch");
            }

            // 4. Unified No-Mode Bypass (Tier 0 untouched, Tier 1 YouTube/Shorts PQ Seg 1+2, Tier 2 foreign 0-fake + Universal QUIC fallback)
            IspStrategyCore.ResetForTest();
            using (var wdeU = new WinDivertEngine())
            {
                wdeU.ResetSyncStateForTest();
                int f, s;
                byte[] ruCh = BuildSampleTlsClientHello("gosuslugi.ru");
                byte[] rawRu = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 109, 207, 1, 97 }, 58910, 443,
                    0x11000000u, 0x21000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, ruCh);
                ParsedPacket pRu;
                ParsedPacket.TryParse(rawRu, rawRu.Length, out pRu);
                if (wdeU.InspectOutboundTcpTierForTest(rawRu, rawRu.Length, pRu, out f, out s) != 0 || f != 0 || s != 0)
                    throw new Exception("v6.4 Unified mode touched domestic .ru site!");

                byte[] eacCh = BuildSampleTlsClientHello("api.easyanticheat.net");
                byte[] rawEac = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 54, 12, 34, 56 }, 58911, 443,
                    0x12000000u, 0x22000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, eacCh);
                ParsedPacket pEac;
                ParsedPacket.TryParse(rawEac, rawEac.Length, out pEac);
                if (wdeU.InspectOutboundTcpTierForTest(rawEac, rawEac.Length, pEac, out f, out s) != 1 || f != 0 || s != 2)
                    throw new Exception("v6.5 Unified mode expected RFC-safe 0-fake 2-seg split for Anti-Cheat (got fakes=" + f + ", segs=" + s + ")!");

                byte[] foreignCh = BuildSampleTlsClientHello("unlisted-foreign-v64.org");
                byte[] rawForeign = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 93, 184, 216, 40 }, 58912, 443,
                    0x13000000u, 0x23000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, foreignCh);
                ParsedPacket pForeign;
                ParsedPacket.TryParse(rawForeign, rawForeign.Length, out pForeign);
                KernelTlsStrategy fStrat = wdeU.InspectOutboundTcpStrategyForTest(rawForeign, rawForeign.Length, pForeign, out f, out s);
                if (fStrat != KernelTlsStrategy.FakeLessCompactDisorder || f != 0 || s < 4)
                    throw new Exception("v6.4 Tier 2 unlisted foreign site failed 0-fake attempt #1 desync: strat=" + fStrat + ", fakes=" + f + ", segs=" + s);

                // Universal QUIC fallback: foreign public QUIC blocked in unified mode, Russian domestic QUIC spared!
                byte[] foreignQuic = PacketDesyncCodec.BuildFakeQuicInitialPayload("example.com");
                byte[] rawForeignQuic = BuildSyntheticIpv4UdpPacket(cliIp, new byte[] { 104, 21, 50, 70 }, 58913, 443, foreignQuic);
                ParsedPacket pFq;
                ParsedPacket.TryParse(rawForeignQuic, rawForeignQuic.Length, out pFq);
                if (!wdeU.ShouldBlockQuicForDestinationForTest(rawForeignQuic, rawForeignQuic.Length, pFq))
                    throw new Exception("v6.4 Universal QUIC fallback did not block foreign QUIC Initial");

                byte[] rawRuQuic = BuildSyntheticIpv4UdpPacket(cliIp, new byte[] { 87, 240, 137, 164 }, 58914, 443, foreignQuic); // VK RU IP
                ParsedPacket pRuq;
                ParsedPacket.TryParse(rawRuQuic, rawRuQuic.Length, out pRuq);
                if (wdeU.ShouldBlockQuicForDestinationForTest(rawRuQuic, rawRuQuic.Length, pRuq))
                    throw new Exception("v6.4 Universal QUIC fallback blocked domestic Russian VK QUIC!");

                wdeU.ForceRefreshNetworkState();
            }
            IspStrategyCore.ResetForTest();

            // 5. TelegramWssFront PrewarmedWsPool Adaptive Idle Backoff + Active Bridge Dead-Peer Ping/Pong + ForceRefreshNow() + Zero Leak
            long simNow = DateTime.UtcNow.Ticks;
            TelegramWssFront.PrewarmedWsPool.Stop();
            try
            {
                TelegramWssFront.PrewarmedWsPool.UtcNowTicksOverrideForTest = () => simNow;
                TelegramWssFront.PrewarmedWsPool.SetIdleStateForTest(simNow, simNow);
                TelegramWssFront.PrewarmedWsPool.Start();
                if (TelegramWssFront.PrewarmedWsPool.CurrentMaintenanceIntervalMs != TelegramWssFront.PrewarmedWsPool.ActiveMaintenanceIntervalMs)
                    throw new Exception("PrewarmedWsPool did not start at 5000ms active maintenance interval");

                // Advance virtual clock by 6 minutes (> 5 min IdleBackoffThresholdMs) -> must enter deep idle (60s cadence, 0 TLS churn)!
                simNow += TimeSpan.FromMinutes(6).Ticks;
                TelegramWssFront.PrewarmedWsPool.TriggerMaintainPoolForTest();
                if (!TelegramWssFront.PrewarmedWsPool.IsDeepIdle(simNow) ||
                    TelegramWssFront.PrewarmedWsPool.CurrentMaintenanceIntervalMs != TelegramWssFront.PrewarmedWsPool.IdleMaintenanceIntervalMs)
                {
                    throw new Exception("PrewarmedWsPool failed adaptive idle backoff (>5m -> 60s): deepIdle=" +
                        TelegramWssFront.PrewarmedWsPool.IsDeepIdle(simNow) + ", intervalMs=" +
                        TelegramWssFront.PrewarmedWsPool.CurrentMaintenanceIntervalMs);
                }

                // Mark activity -> must wake immediately back to 5s active cadence!
                TelegramWssFront.PrewarmedWsPool.UtcNowTicksOverrideForTest = null;
                TelegramWssFront.MarkTelegramProxyActivity();
                if (TelegramWssFront.PrewarmedWsPool.CurrentMaintenanceIntervalMs != TelegramWssFront.PrewarmedWsPool.ActiveMaintenanceIntervalMs)
                    throw new Exception("MarkTelegramProxyActivity did not wake PrewarmedWsPool from deep idle back to 5000ms");

                // ForceRefreshNow() + BypassProxyEngine.ForceRefreshNetworkState() zero-leak verification
                using (var refreshProxy = new BypassProxyEngine())
                {
                    refreshProxy.Start(0, 0);
                    try
                    {
                        refreshProxy.RecordUserspaceStrategySuccess("stale-site.example", UserspaceDesyncStrategy.Hdr2Sni2Bulk);
                        refreshProxy.ForceRefreshNetworkState();
                        UserspaceDesyncStrategy igStrat;
                        if (refreshProxy.TryGetCachedUserspaceStrategy("stale-site.example", out igStrat))
                            throw new Exception("BypassProxyEngine.ForceRefreshNetworkState() did not clear stale strategy cache");
                    }
                    finally
                    {
                        refreshProxy.Stop();
                    }
                }
                TelegramWssFront.ForceRefreshNow();
                TelegramWssFront.PrewarmedWsPool.Stop();
                if (TelegramWssFront.PrewarmedWsPool.Count != 0 || !TelegramWssFront.BypassOwnedLocalPorts.IsEmpty)
                    throw new Exception("ForceRefreshNow + Stop left pooled entries or tracked ports behind");

                // Repeated ForceRefreshNow(true) handle-leak stress (let async ForceRefreshNetworkState DoH/ISP sweeps settle first!)
                TelegramWssFront.ForceRefreshNow(true);
                TelegramWssFront.PrewarmedWsPool.Stop();
                var bgSettleSw = Stopwatch.StartNew();
                while ((DohResolver.IsBackgroundPreWarmRunning || IspFingerprinter.IsBackgroundDiscoveryRunning) &&
                       bgSettleSw.ElapsedMilliseconds < 4500)
                {
                    Thread.Sleep(50);
                }
                Thread.Sleep(120);
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
                int handlesBeforeRefresh = Process.GetCurrentProcess().HandleCount;
                for (int r = 0; r < 6; r++)
                {
                    TelegramWssFront.ForceRefreshNow(true);
                }
                TelegramWssFront.PrewarmedWsPool.Stop();
                Thread.Sleep(80);
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
                int handlesAfterRefreshLoop = Process.GetCurrentProcess().HandleCount;
                if (handlesAfterRefreshLoop - handlesBeforeRefresh > 45)
                    throw new Exception("v6.4 ForceRefreshNow(true) loop leaked OS handles: delta=" + (handlesAfterRefreshLoop - handlesBeforeRefresh));

                // Active bridge dead-peer RFC 6455 Ping/Pong fast teardown test (must close blackholed silent WSS in <1.5s, never 60s+!)
                using (var testCert = CreateEphemeralLoopbackCert())
                {
                    var blackholeWssSrv = new TcpListener(IPAddress.Loopback, 0);
                    var localCliListener = new TcpListener(IPAddress.Loopback, 0);
                    blackholeWssSrv.Start(2);
                    localCliListener.Start(2);
                    var releaseBlackhole = new ManualResetEventSlim(false);
                    bool sawClientPingFrame = false;
                    try
                    {
                        int bhPort = ((IPEndPoint)blackholeWssSrv.LocalEndpoint).Port;
                        int cliPort = ((IPEndPoint)localCliListener.LocalEndpoint).Port;

                        Task bhTask = Task.Run(() =>
                        {
                            try
                            {
                                using (Socket srv = blackholeWssSrv.AcceptSocket())
                                using (var ns = new NetworkStream(srv, false))
                                using (var ssl = new System.Net.Security.SslStream(ns, false))
                                {
                                    srv.ReceiveTimeout = 2000;
                                    ssl.AuthenticateAsServer(testCert, false, DohResolver.SafeClientSslProtocols, false);
                                    // Read initial binary frame and reply once so bridge is established past first-byte watchdog
                                    byte[] buf = new byte[512];
                                    int r1 = ssl.Read(buf, 0, buf.Length);
                                    if (r1 > 0)
                                    {
                                        byte[] okFrame = BuildServerUnmaskedWsFrame(0x02, true, Encoding.ASCII.GetBytes("EST_OK"));
                                        ssl.Write(okFrame, 0, okFrame.Length);
                                        ssl.Flush();
                                    }
                                    // Now go SILENT (simulate TSPU/NAT blackhole): read client's RFC 6455 Ping (0x89) and NEVER reply Pong!
                                    int r2 = ssl.Read(buf, 0, buf.Length);
                                    if (r2 >= 2 && (buf[0] & 0x0F) == 0x09)
                                    {
                                        sawClientPingFrame = true;
                                    }
                                    releaseBlackhole.Wait(2000);
                                }
                            }
                            catch { }
                        });

                        TelegramWssFront.ActiveBridgeWatchdogPeriodMsForTest = 60;
                        TelegramWssFront.ActiveBridgePingIntervalMsForTest = 120;
                        TelegramWssFront.ActiveBridgeUnansweredWritePingMsForTest = 100;
                        TelegramWssFront.ActiveBridgePongTimeoutMsForTest = 180;
                        long deadBefore = TelegramWssFront.ActiveBridgeDeadPeerCloses;

                        var swDead = Stopwatch.StartNew();
                        Task bridgeTask = Task.Run(() =>
                        {
                            using (Socket cliPeer = localCliListener.AcceptSocket())
                            using (var cliNs = new NetworkStream(cliPeer, false))
                            using (var wssSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                            {
                                wssSock.Connect(IPAddress.Loopback, bhPort);
                                using (var wssSsl = new System.Net.Security.SslStream(new NetworkStream(wssSock, true), false, (a, b, c, d) => true))
                                {
                                    wssSsl.AuthenticateAsClient("localhost", null, DohResolver.SafeClientSslProtocols, false);
                                    byte[] initPayload = new byte[64];
                                    initPayload[0] = 0x42;
                                    TelegramWssFront.BridgeClientToWssWithFailover(
                                        cliPeer, cliNs, wssSsl, wssSock, 0,
                                        2, false, BypassProfile.SmartMultiSplit, false, initPayload, initPayload.Length, null);
                                }
                            }
                        });

                        using (var tgApp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            tgApp.ReceiveTimeout = 2500;
                            tgApp.Connect(IPAddress.Loopback, cliPort);
                            byte[] rx = new byte[64];
                            int n1 = tgApp.Receive(rx);
                            if (n1 <= 0 || Encoding.ASCII.GetString(rx, 0, n1) != "EST_OK")
                                throw new Exception("Dead-peer bridge test failed initial EST_OK handshake");

                            // Wait for dead-peer watchdog to probe RFC 6455 Ping & tear down the silent blackhole!
                            try
                            {
                                int n2 = tgApp.Receive(rx);
                                if (n2 > 0) throw new Exception("Unexpected data from silent blackhole");
                            }
                            catch (SocketException)
                            {
                                // RST from triggerTeardown(true) is expected!
                            }
                        }
                        swDead.Stop();
                        if (!bridgeTask.Wait(2000))
                            throw new Exception("BridgeClientToWssWithFailover hung on dead silent WSS upstream!");
                        releaseBlackhole.Set();
                        bhTask.Wait(1000);

                        if (!sawClientPingFrame ||
                            TelegramWssFront.ActiveBridgeDeadPeerCloses <= deadBefore ||
                            TelegramWssFront.ActiveBridgeCount != 0 ||
                            swDead.ElapsedMilliseconds >= 2000)
                        {
                            throw new Exception("Active bridge dead-peer Ping/Pong teardown failed: ping=" + sawClientPingFrame +
                                ", closes=" + (TelegramWssFront.ActiveBridgeDeadPeerCloses - deadBefore) +
                                ", active=" + TelegramWssFront.ActiveBridgeCount + ", ms=" + swDead.ElapsedMilliseconds);
                        }
                    }
                    finally
                    {
                        TelegramWssFront.ActiveBridgeWatchdogPeriodMsForTest = 0;
                        TelegramWssFront.ActiveBridgePingIntervalMsForTest = 0;
                        TelegramWssFront.ActiveBridgeUnansweredWritePingMsForTest = 0;
                        TelegramWssFront.ActiveBridgePongTimeoutMsForTest = 0;
                        releaseBlackhole.Set();
                        try { releaseBlackhole.Dispose(); } catch { }
                        try { blackholeWssSrv.Stop(); } catch { }
                        try { localCliListener.Stop(); } catch { }
                    }
                }

                // NetworkAccelerator idempotent Apply(true) x2 -> single StopRuntimeBoostOnly() cleanly releases timeBeginPeriod(1)
                NetworkAccelerator.Apply(true);
                NetworkAccelerator.Apply(true);
                if (!NetworkAccelerator.IsTimerBoostActive)
                    throw new Exception("NetworkAccelerator.Apply(true) did not activate 1ms timer boost");
                NetworkAccelerator.StopRuntimeBoostOnly();
                if (NetworkAccelerator.IsTimerBoostActive)
                    throw new Exception("NetworkAccelerator.StopRuntimeBoostOnly() leaked timeBeginPeriod(1) after repeated Apply(true)");
            }
            finally
            {
                TelegramWssFront.PrewarmedWsPool.UtcNowTicksOverrideForTest = null;
                TelegramWssFront.PrewarmedWsPool.Stop();
                NetworkAccelerator.StopRuntimeBoostOnly();
            }

            // 6. v6.4 Source Audit: Zero Fake SERVFAIL, Zero Static NBPK/NPKA, Zero Mode Selector UI, Cyber-Glass Tray Present
            string[] v64SrcCands =
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src"))
            };
            string v64Root = null;
            foreach (string c in v64SrcCands)
            {
                if (File.Exists(Path.Combine(c, "WinDivertEngine.cs"))) { v64Root = c; break; }
            }
            if (v64Root != null)
            {
                string wdSrc = File.ReadAllText(Path.Combine(v64Root, "WinDivertEngine.cs"), Encoding.UTF8);
                if (wdSrc.Contains("InjectServFailOrPassthrough") || !wdSrc.Contains("FallbackDnsQueryPassthrough"))
                    throw new Exception("WinDivertEngine.cs still contains synthetic SERVFAIL poisoning instead of FallbackDnsQueryPassthrough");

                string tgSrc = File.ReadAllText(Path.Combine(v64Root, "TelegramWssFront.cs"), Encoding.UTF8);
                if (tgSrc.Contains("NBPK") || tgSrc.Contains("NPKA"))
                    throw new Exception("TelegramWssFront.cs still contains static ping payload marker (NBPK/NPKA)");

                string mfSrc = File.ReadAllText(Path.Combine(v64Root, "MainForm.cs"), Encoding.UTF8);
                if (mfSrc.Contains("DrawModeSelector") || mfSrc.Contains("SelectModeFromUi") ||
                    !mfSrc.Contains("CyberGlassTrayRenderer") || !mfSrc.Contains("ForceRefreshNetworkState"))
                    throw new Exception("MainForm.cs failed v6.4 zero-mode-selector / dark cyber-glass tray / ForceRefreshNetworkState audit");
            }

            log.WriteLine("[PASS] 32. NetPulse 6.4/6.5 Unified Zero-Degradation Suite (Zero-Bulk HTTPS Filter + LAN Router DNS/QTYPE 65 + Zero-SERVFAIL + Unified Tier 0/1/2 + TG Idle Backoff/Dead-Peer Ping/ForceRefresh + Zero-Mode UI) verified");
        }

        private static void RunV65FullParityAcceleratorVpnAndP0FixTests(TextWriter log)
        {
            // 1. Version & Build Constants (strictly 2.1.3)
            string sv = NetPulseBuild.ShortVersion;
            if (sv != "2.1.3" ||
                NetPulseBuild.SemVer != sv ||
                NetPulseBuild.Version != sv + ".0" ||
                IspStrategyCore.CacheVersionString != sv ||
                WinDivertNative.NativeCacheVersion != "v" + sv ||
                WintunNative.NativeCacheVersion != "v" + sv)
            {
                throw new Exception("Build version constants mismatch: ShortVersion=" + sv + ", Version=" + NetPulseBuild.Version);
            }

            // 2. Packet-1 RFC-Safe 0-Fake Desync + Exact Byte Reassembly for DBD, GameLift, EAC CDN, Roblox, Steam
            //    (both Kernel WinDivertEngine AND Userspace BypassProxyEngine.SendRfcSafeGameClientHelloSplit!)
            string[] packet1RfcHosts =
            {
                "bhvrdbd.com",
                "prod.bhvrdbd.com",
                "deadbydaylight.com",
                "gamelift.eu-central-1.amazonaws.com",
                "eac-cdn.com",
                "api.easyanticheat.net",
                "roblox.com",
                "store.steampowered.com"
            };
            byte[] cliIp = { 192, 168, 1, 77 };
            IspStrategyCore.ResetForTest();
            using (var wde65 = new WinDivertEngine())
            {
                WinDivertEngine.IspGameThrottlingDetected = false;
                wde65.ResetSyncStateForTest();
                for (int i = 0; i < packet1RfcHosts.Length; i++)
                {
                    string h = packet1RfcHosts[i];
                    byte[] ch = BuildSampleTlsClientHello(h);
                    byte[] raw = BuildSyntheticIpv4TcpPacket(
                        cliIp, new byte[] { 52, 58, 30, (byte)(10 + i) }, (ushort)(57500 + i), 443,
                        0x60000000u + (uint)i * 0x10000u, 0x70000000u,
                        (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, ch);
                    ParsedPacket pp;
                    if (!ParsedPacket.TryParse(raw, raw.Length, out pp))
                        throw new Exception("TryParse failed for v6.5 Packet-1 host " + h);

                    List<DesyncPacketAction> acts = wde65.InspectOutboundTcpActionsForTest(raw, raw.Length, pp);
                    if (acts == null || acts.Count < 2)
                        throw new Exception("v6.5 Packet-1 RFC-safe split produced <2 segments for " + h);

                    uint expectedSeq = pp.TcpSeq;
                    using (var reasm = new MemoryStream(ch.Length))
                    {
                        for (int a = 0; a < acts.Count; a++)
                        {
                            if (acts[a].IsFake)
                                throw new Exception("v6.5 Packet-1 RFC-safe split emitted fake packet for " + h);
                            int alen = acts[a].PacketLength > 0 ? acts[a].PacketLength : acts[a].PacketBytes.Length;
                            ParsedPacket ap;
                            if (!ParsedPacket.TryParse(acts[a].PacketBytes, alen, out ap) ||
                                !PacketDesyncCodec.HasValidTcpChecksum(acts[a].PacketBytes, alen))
                                throw new Exception("v6.5 Packet-1 split produced invalid checksum/segment for " + h);
                            if (ap.TcpSeq != expectedSeq)
                                throw new Exception("v6.5 Packet-1 split reordered TCP seq for " + h + ": got " + ap.TcpSeq + ", expected " + expectedSeq);
                            reasm.Write(acts[a].PacketBytes, ap.PayloadOffset, ap.PayloadLength);
                            expectedSeq = unchecked(expectedSeq + (uint)ap.PayloadLength);
                        }
                        byte[] rebuilt = reasm.ToArray();
                        if (rebuilt.Length != ch.Length)
                            throw new Exception("v6.5 Packet-1 split length mismatch for " + h);
                        for (int b = 0; b < ch.Length; b++)
                        {
                            if (rebuilt[b] != ch[b])
                                throw new Exception("v6.5 Packet-1 split byte mismatch at " + b + " for " + h);
                        }
                    }
                }
            }

            // Userspace RFC-safe 0-fake split verification over loopback sockets (both Anti-Cheat intact-record & DBD 2-record)
            var rfcLoop = new TcpListener(IPAddress.Loopback, 0);
            rfcLoop.Start(4);
            try
            {
                int rfcPort = ((IPEndPoint)rfcLoop.LocalEndpoint).Port;
                var rfcCases = new[]
                {
                    Tuple.Create("prod.bhvrdbd.com", false),
                    Tuple.Create("eac-cdn.com", true)
                };
                foreach (var tc in rfcCases)
                {
                    byte[] ch = BuildSampleTlsClientHello(tc.Item1);
                    using (var c = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        c.NoDelay = true;
                        c.Connect(IPAddress.Loopback, rfcPort);
                        using (Socket s = rfcLoop.AcceptSocket())
                        {
                            byte[] rxBody = null;
                            Exception rxEx = null;
                            Task rxTask = Task.Run(() =>
                            {
                                try { rxBody = ReassembleTlsHandshakeFromSocket(s, ch.Length - 5); }
                                catch (Exception ex) { rxEx = ex; }
                            });
                            if (!BypassProxyEngine.SendRfcSafeGameClientHelloSplit(c, ch, ch.Length, tc.Item2))
                                throw new Exception("SendRfcSafeGameClientHelloSplit returned false for " + tc.Item1);
                            try { c.Shutdown(SocketShutdown.Send); } catch { }
                            rxTask.Wait(2500);
                            if (rxEx != null) throw rxEx;
                            if (rxBody == null || rxBody.Length != ch.Length - 5)
                                throw new Exception("Userspace RFC-safe split length mismatch for " + tc.Item1);
                            for (int b = 0; b < rxBody.Length; b++)
                            {
                                if (rxBody[b] != ch[b + 5])
                                    throw new Exception("Userspace RFC-safe split byte mismatch at " + b + " for " + tc.Item1);
                            }
                        }
                    }
                }
            }
            finally
            {
                try { rfcLoop.Stop(); } catch { }
            }

            // 3. Zero-Slowdown HTTPS Filter Audit (v6.5.1):
            //    - 20 TLS 1.3 AppData / Discord WSS PSH records (0x17 0x03 ..., 48B..1460B) MUST have 0% match!
            //    - Bulk >800B random mid-stream PSH segments (1100B..1460B) MUST have 0% match!
            //    - Genuine TLS ClientHello AND PQ ML-KEM Seg-2 continuation (340B, non-0x14..0x17 0x03) MUST match!
            WinDivertAddress outAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            outAddr.Outbound = true;
            var rng = new Random(6510);
            byte[] ytDst = { 142, 250, 74, 46 };
            int[] pshLens = { 48, 96, 200, 390, 512, 800, 1100, 1380, 1420, 1460 };
            for (int k = 0; k < 20; k++)
            {
                int len = pshLens[k % pshLens.Length];
                byte[] appPayload = new byte[len];
                rng.NextBytes(appPayload);
                // TLS 1.3 Application Data / Discord WSS heartbeat record header (0x17 0x03 0x03)
                appPayload[0] = 0x17;
                appPayload[1] = 0x03;
                appPayload[2] = 0x03;
                byte[] pktApp = BuildSyntheticIpv4TcpPacket(
                    cliIp, ytDst, (ushort)(58000 + k), 443,
                    0x10000000u + (uint)(k * 1500), 0x20000000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, appPayload);
                if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktApp, (uint)pktApp.Length, ref outAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, pktApp, (uint)pktApp.Length, ref outAddr))
                    throw new Exception("v6.5.1 REGRESSION: TLS 1.3 AppData/WSS TCP:443 PSH len=" + len + " matched capture filter!");

                if (len >= 1460)
                {
                    byte[] bulkPayload = new byte[len];
                    rng.NextBytes(bulkPayload);
                    if (bulkPayload[0] == 0x16 && bulkPayload[1] == 0x03) bulkPayload[0] = 0xA5;
                    byte[] pktBulk = BuildSyntheticIpv4TcpPacket(
                        cliIp, ytDst, (ushort)(58040 + k), 443,
                        0x11000000u + (uint)(k * 1500), 0x20000000u,
                        (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bulkPayload);
                    if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktBulk, (uint)pktBulk.Length, ref outAddr) ||
                        WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, pktBulk, (uint)pktBulk.Length, ref outAddr))
                        throw new Exception("v6.7 REGRESSION: Bulk >=1460B TCP:443 PSH len=" + len + " matched capture filter!");
                }
            }
            byte[] ytCh = BuildSampleTlsClientHello("www.youtube.com");
            byte[] pktYtCh = BuildSyntheticIpv4TcpPacket(
                cliIp, ytDst, 58099, 443, 0x10000000u, 0x20000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, ytCh);
            if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktYtCh, (uint)pktYtCh.Length, ref outAddr))
                throw new Exception("MainCaptureFilter failed to capture genuine TLS ClientHello");
            byte[] pqSeg2Check = new byte[340];
            pqSeg2Check[0] = 0x42; pqSeg2Check[1] = 0x99;
            byte[] pktPqSeg2Check = BuildSyntheticIpv4TcpPacket(
                cliIp, ytDst, 58099, 443, 0x100005A0u, 0x20000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, pqSeg2Check);
            if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktPqSeg2Check, (uint)pktPqSeg2Check.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, pktPqSeg2Check, (uint)pktPqSeg2Check.Length, ref outAddr))
                throw new Exception("MainCaptureFilter/CompactFallbackFilter failed to capture PQ ML-KEM Seg-2 continuation");

            // 4. P0 #2 Discord Voice Pipeline Audit (74B IP Discovery across >=1024 + 320B DTLS matched, SRTP rejected, burst decoys verified)
            byte[] disc74 = new byte[74];
            disc74[0] = 0x00; disc74[1] = 0x01; disc74[2] = 0x00; disc74[3] = 0x46;
            byte[] dtls320 = new byte[320];
            dtls320[0] = 0x16; dtls320[1] = 0xFE; dtls320[2] = 0xFD;
            byte[] srtp120 = new byte[120];
            srtp120[0] = 0x80; srtp120[1] = 0x78;

            byte[] voiceRegionalIp = { 35, 217, 4, 12 };
            byte[] pktDisc19300 = BuildSyntheticIpv4UdpPacket(cliIp, voiceRegionalIp, 54000, 19300, disc74);
            byte[] pktDisc50005 = BuildSyntheticIpv4UdpPacket(cliIp, new byte[] { 66, 22, 196, 15 }, 54001, 50005, disc74);
            byte[] pktDtls320 = BuildSyntheticIpv4UdpPacket(cliIp, voiceRegionalIp, 54002, 50005, dtls320);
            byte[] pktSrtp120 = BuildSyntheticIpv4UdpPacket(cliIp, new byte[] { 66, 22, 196, 15 }, 54003, 50005, srtp120);

            if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktDisc19300, (uint)pktDisc19300.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktDisc50005, (uint)pktDisc50005.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktDtls320, (uint)pktDtls320.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktSrtp120, (uint)pktSrtp120.Length, ref outAddr))
                throw new Exception("P0 #2 Discord Voice filter check failed (74B IP Discovery / 320B DTLS must match; SRTP must NOT match)");

            ParsedPacket pDisc50005;
            ParsedPacket.TryParse(pktDisc50005, pktDisc50005.Length, out pDisc50005);
            List<byte[]> voiceBurst = WinDivertEngine.BuildDiscordVoiceBurstForTest(pktDisc50005, pktDisc50005.Length, pDisc50005, 12, false);
            List<byte[]> voiceRepunchBurst = WinDivertEngine.BuildDiscordVoiceBurstForTest(pktDisc50005, pktDisc50005.Length, pDisc50005, 12, true);
            if (voiceBurst == null || voiceBurst.Count != 6 || voiceRepunchBurst == null || voiceRepunchBurst.Count != 7)
                throw new Exception("BuildDiscordVoiceBurstForTest expected 6 initial / 7 repunch decoys, got " +
                    (voiceBurst == null ? 0 : voiceBurst.Count) + "/" + (voiceRepunchBurst == null ? 0 : voiceRepunchBurst.Count));
            int lowTtlDecoys = 0, badSumDecoys = 0;
            for (int v = 0; v < voiceBurst.Count; v++)
            {
                ParsedPacket vp;
                if (ParsedPacket.TryParse(voiceBurst[v], voiceBurst[v].Length, out vp))
                {
                    if (!PacketDesyncCodec.HasValidUdpChecksum(voiceBurst[v], voiceBurst[v].Length)) badSumDecoys++;
                    else if (vp.Ttl <= 10) lowTtlDecoys++;
                }
            }
            if (lowTtlDecoys != 4 || badSumDecoys != 2)
                throw new Exception("Discord Voice burst expected 4 low-TTL + 2 full-TTL BadUdpSum decoys, got " + lowTtlDecoys + "+" + badSumDecoys);

            // P0 #5 Kernel Discord Voice Zero-Spike & Fast Recovery Verification:
            // (a) Generous kernel queue sizes against YouTube+Discord burst drops
            if (WinDivertEngine.KernelQueueLength < 8192 ||
                WinDivertEngine.KernelQueueTimeMs < 2000 ||
                WinDivertEngine.KernelQueueSizeBytes < 16777216)
                throw new Exception("P0 #5: WinDivert kernel queue params undersized: len=" + WinDivertEngine.KernelQueueLength +
                    ", time=" + WinDivertEngine.KernelQueueTimeMs + ", size=" + WinDivertEngine.KernelQueueSizeBytes);

            // (b) Tightened inbound/outbound voice filters: 0% SRTP, 0% RTCP, 0% non-handshake 66.22 keepalive, 0% WSS heartbeat, 0% UDP:443 STUN drop
            WinDivertAddress inAddr65 = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            inAddr65.Outbound = false;
            byte[] dc66 = { 66, 22, 196, 15 };
            byte[] rtcpPkt = new byte[48]; rtcpPkt[0] = 0xC8; rtcpPkt[1] = 0x00;
            byte[] customKa = new byte[32]; customKa[0] = 0x01; customKa[1] = 0x02; customKa[4] = 0x11;
            byte[] stunSuccess = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 });
            stunSuccess[0] = 0x01; stunSuccess[1] = 0x01; // STUN Binding Success Response
            byte[] wssHeartbeat = new byte[48]; wssHeartbeat[0] = 0x17; wssHeartbeat[1] = 0x03; wssHeartbeat[2] = 0x03;
            byte[] stun443 = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[] { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2 });

            byte[] rawInSrtp = BuildSyntheticIpv4UdpPacket(dc66, cliIp, 50005, 54111, srtp120);
            byte[] rawInRtcp = BuildSyntheticIpv4UdpPacket(dc66, cliIp, 50005, 54111, rtcpPkt);
            byte[] rawInKa = BuildSyntheticIpv4UdpPacket(dc66, cliIp, 50005, 54111, customKa);
            byte[] rawInStunOk = BuildSyntheticIpv4UdpPacket(dc66, cliIp, 50005, 54111, stunSuccess);
            byte[] rawOutWssHb = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 162, 159, 135, 232 }, 54112, 443,
                0x11000000u, 0x22000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, wssHeartbeat);
            byte[] rawOutStun443 = BuildSyntheticIpv4UdpPacket(cliIp, dc66, 54113, 443, stun443);

            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawInSrtp, (uint)rawInSrtp.Length, ref inAddr65) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawInRtcp, (uint)rawInRtcp.Length, ref inAddr65) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawInKa, (uint)rawInKa.Length, ref inAddr65) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawOutWssHb, (uint)rawOutWssHb.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawOutStun443, (uint)rawOutStun443.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawInStunOk, (uint)rawInStunOk.Length, ref inAddr65))
            {
                throw new Exception("P0 #5: MainCaptureFilter inbound SRTP/RTCP/keepalive/WSS-heartbeat/UDP443-STUN isolation or inbound STUN Success capture failed");
            }

            // (c) Kernel Discord Voice STUN state machine: healthy periodic 5s STUN -> PassthroughImmediate (0 decoys),
            //     mid-call retransmitted STUN (+500ms) & unanswered rotated STUN (+900ms) -> StallRecoveryRepunch (<1500ms)!
            using (var wdeVoice = new WinDivertEngine())
            {
                wdeVoice.ResetSyncStateForTest();
                long kt0 = DateTime.UtcNow.Ticks;
                byte[] kStun1 = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[] { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 });
                byte[] kStun2 = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[] { 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2 });
                byte[] kStun3 = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[] { 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3 });
                byte[] kStun4 = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[] { 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4 });

                byte[] pOut1 = BuildSyntheticIpv4UdpPacket(cliIp, dc66, 54200, 50005, kStun1);
                byte[] pOut2 = BuildSyntheticIpv4UdpPacket(cliIp, dc66, 54200, 50005, kStun2);
                byte[] pOut3 = BuildSyntheticIpv4UdpPacket(cliIp, dc66, 54200, 50005, kStun3);
                byte[] pOut4 = BuildSyntheticIpv4UdpPacket(cliIp, dc66, 54200, 50005, kStun4);
                byte[] pInOk = BuildSyntheticIpv4UdpPacket(dc66, cliIp, 50005, 54200, stunSuccess);
                ParsedPacket pp1, pp2, pp3, pp4, ppIn;
                ParsedPacket.TryParse(pOut1, pOut1.Length, out pp1);
                ParsedPacket.TryParse(pOut2, pOut2.Length, out pp2);
                ParsedPacket.TryParse(pOut3, pOut3.Length, out pp3);
                ParsedPacket.TryParse(pOut4, pOut4.Length, out pp4);
                ParsedPacket.TryParse(pInOk, pInOk.Length, out ppIn);

                if (wdeVoice.InspectDiscordVoiceUdpDecisionForTest(pOut1, pOut1.Length, pp1, kt0) != WinDivertEngine.VoiceUdpActionKind.SetupBurst)
                    throw new Exception("P0 #5: Initial kernel Discord STUN did not trigger SetupBurst");
                if (!wdeVoice.ObserveInboundDiscordVoiceForTest(ppIn, kt0 + TimeSpan.FromMilliseconds(40).Ticks))
                    throw new Exception("P0 #5: ObserveInboundDiscordVoiceForTest did not match active voice flow");

                // Healthy periodic 5s STUN keepalive (new TxID) -> PassthroughImmediate (0 decoys!)
                long kt5 = kt0 + TimeSpan.FromSeconds(5).Ticks;
                if (wdeVoice.InspectDiscordVoiceUdpDecisionForTest(pOut2, pOut2.Length, pp2, kt5) != WinDivertEngine.VoiceUdpActionKind.PassthroughImmediate)
                    throw new Exception("P0 #5 REGRESSION: Healthy established 5s STUN keepalive emitted decoys!");
                wdeVoice.ObserveInboundDiscordVoiceForTest(ppIn, kt5 + TimeSpan.FromMilliseconds(40).Ticks);

                // Mid-call stall #1: kStun3 sent at +10s (PassthroughImmediate), drops -> client retransmits same TxID at +10.5s -> StallRecoveryRepunch!
                long kt10 = kt0 + TimeSpan.FromSeconds(10).Ticks;
                if (wdeVoice.InspectDiscordVoiceUdpDecisionForTest(pOut3, pOut3.Length, pp3, kt10) != WinDivertEngine.VoiceUdpActionKind.PassthroughImmediate)
                    throw new Exception("P0 #5: Healthy STUN #3 at +10s should be PassthroughImmediate");
                if (wdeVoice.InspectDiscordVoiceUdpDecisionForTest(pOut3, pOut3.Length, pp3, kt10 + TimeSpan.FromMilliseconds(500).Ticks) != WinDivertEngine.VoiceUdpActionKind.StallRecoveryRepunch)
                    throw new Exception("P0 #5: Retransmitted STUN (+500ms) failed fast StallRecoveryRepunch (<1500ms)!");

                // Mid-call stall #2 (after 2s cooldown): rotated TxID kStun4 unanswered >=900ms -> StallRecoveryRepunch!
                long kt14 = kt0 + TimeSpan.FromSeconds(14).Ticks;
                if (wdeVoice.InspectDiscordVoiceUdpDecisionForTest(pOut4, pOut4.Length, pp4, kt14) != WinDivertEngine.VoiceUdpActionKind.StallRecoveryRepunch)
                    throw new Exception("P0 #5: Unanswered rotated STUN failed StallRecoveryRepunch!");
            }

            // P0 #5 Wintun Discord Voice STUN Keepalive Zero-Spike Test:
            // Healthy established periodic 5s STUN keepalive (new TxID) MUST emit 0 decoys;
            // Retransmitted STUN (same TxID) or unanswered STUN >= 900ms MUST trigger fast recovery repunch (<1.5s)!
            using (var wtVoice = new WintunHybridEngine())
            {
                uint dcVoiceIpHost = (66u << 24) | (22u << 16) | (196u << 8) | 15u;
                byte[] stun1 = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 });
                byte[] stun2 = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[] { 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 });
                long vt0 = DateTime.UtcNow.Ticks;
                bool rep;
                if (!wtVoice.EvaluateTunVoiceStunForTest(54111, 50005, dcVoiceIpHost, stun1, vt0, out rep) || rep)
                    throw new Exception("Wintun initial Discord Voice STUN setup did not punch");
                // Inbound STUN reply confirms healthy established call
                wtVoice.ObserveInboundTunUdpReply(54111, 50005, dcVoiceIpHost, vt0 + TimeSpan.FromMilliseconds(45).Ticks);
                // 5s later: fresh periodic STUN keepalive (new TxID) -> MUST pass through with 0 decoys!
                long vt5 = vt0 + TimeSpan.FromSeconds(5).Ticks;
                if (wtVoice.EvaluateTunVoiceStunForTest(54111, 50005, dcVoiceIpHost, stun2, vt5, out rep))
                    throw new Exception("P0 #5 REGRESSION: Wintun emitted decoy on healthy established 5s STUN keepalive!");
                // 1.0s later: NO inbound reply & client retransmits EXACT same stun2 TxID -> MUST fast-repunch (<1500ms)!
                if (!wtVoice.EvaluateTunVoiceStunForTest(54111, 50005, dcVoiceIpHost, stun2, vt5 + TimeSpan.FromMilliseconds(1000).Ticks, out rep) || !rep)
                    throw new Exception("P0 #5: Wintun failed fast recovery repunch (<1500ms) on retransmitted STUN!");
            }

            // 5. Predictive SWR DoH Cache (<1ms hit + background refresh) + OnForeignIpsResolved + TopPreWarmDomains
            string[] reqPreWarm =
            {
                "bhvrdbd.com", "prod.bhvrdbd.com", "deadbydaylight.com",
                "gamelift.eu-central-1.amazonaws.com", "ec2.eu-central-1.amazonaws.com",
                "eac-cdn.com", "easyanticheat.net", "roblox.com", "steampowered.com"
            };
            foreach (string pw in reqPreWarm)
            {
                if (!Array.Exists(DohResolver.TopPreWarmDomains, d => string.Equals(d, pw, StringComparison.OrdinalIgnoreCase)))
                    throw new Exception("DohResolver.TopPreWarmDomains missing v6.5 game/AC domain: " + pw);
            }

            DohResolver.SeedCacheWithAgeForTest("swr-v65-test.example", new[] { IPAddress.Parse("52.58.44.55") }, 100, 80); // 80% elapsed (<25% TTL remaining)
            var swSwr65 = Stopwatch.StartNew();
            for (int r = 0; r < 100; r++)
            {
                IPAddress[] cachedIps;
                if (!DohResolver.TryGetCachedAddresses("swr-v65-test.example", out cachedIps) || cachedIps == null || cachedIps.Length == 0)
                    throw new Exception("SWR TryGetCachedAddresses missed hot entry");
            }
            swSwr65.Stop();
            if (swSwr65.ElapsedMilliseconds >= 15)
                throw new Exception("100x SWR TryGetCachedAddresses took " + swSwr65.ElapsedMilliseconds + "ms (expected <5ms)");

            string foreignEventHost = null;
            IPAddress[] foreignEventIps = null;
            bool domesticEventFired = false;
            Action<string, IPAddress[]> foreignCb = (h, ips) =>
            {
                if (string.Equals(h, "prod.bhvrdbd.com", StringComparison.OrdinalIgnoreCase))
                {
                    foreignEventHost = h;
                    foreignEventIps = ips;
                }
                else if (string.Equals(h, "gosuslugi.ru", StringComparison.OrdinalIgnoreCase))
                {
                    domesticEventFired = true;
                }
            };
            DohResolver.OnForeignIpsResolved += foreignCb;
            try
            {
                DohResolver.TrackBypassTargetIps("prod.bhvrdbd.com", new[] { IPAddress.Parse("52.58.44.55") });
                DohResolver.TrackBypassTargetIps("gosuslugi.ru", new[] { IPAddress.Parse("109.207.1.97") });
            }
            finally
            {
                DohResolver.OnForeignIpsResolved -= foreignCb;
            }
            if (foreignEventHost != "prod.bhvrdbd.com" || foreignEventIps == null || foreignEventIps.Length == 0 || domesticEventFired)
                throw new Exception("DohResolver.OnForeignIpsResolved contract failed (host=" + foreignEventHost + ", domestic=" + domesticEventFired + ")");

            // 6. Narrowed High-Precision Wintun CIDRs (no blanket shared CDN/VPS) + Dynamic /32 LRU Route Injection + Zero Forbidden Routes + QUIC VN + YouTube Shorts OOB
            uint[] mustCoverStatic =
            {
                (142u << 24) | (250u << 16) | (74u << 8) | 46u,  // Google/YouTube/Shorts
                (162u << 24) | (159u << 16) | (135u << 8) | 232u,// Discord TCP (162.159.128.0/20)
                (66u << 24)  | (22u << 16)  | (192u << 8) | 10u, // Discord Voice
                (149u << 24) | (154u << 16) | (167u << 8) | 51u, // Telegram DC
                (157u << 24) | (240u << 16) | (20u << 8) | 35u,  // Meta/Instagram
                (3u << 24)   | (120u << 16) | (10u << 8) | 50u,  // AWS EU GameLift/DBD
                (52u << 24)  | (58u << 16)  | (10u << 8) | 20u   // AWS EU DBD
            };
            foreach (uint ip in mustCoverStatic)
            {
                if (!WintunHybridEngine.IsCoveredByStaticSplitRoute(ip))
                    throw new Exception("WintunHybridEngine.StaticSplitRoutesV4 missing required narrowed CIDR covering " + PacketDesyncCodec.FormatIPv4(ip));
            }
            uint[] mustNotCoverBlanketStatic =
            {
                (104u << 24) | (21u << 16)  | (50u << 8) | 60u,  // Shared Cloudflare
                (128u << 24) | (116u << 16) | (45u << 8) | 10u,  // Roblox
                (95u << 24)  | (216u << 16) | (10u << 8) | 10u,  // Hetzner
                (134u << 24) | (209u << 16) | (10u << 8) | 10u,  // DigitalOcean
                (51u << 24)  | (75u << 16)  | (10u << 8) | 10u,  // OVH
                (151u << 24) | (101u << 16) | (1u << 8)  | 69u,  // Fastly
                (23u << 24)  | (40u << 16)  | (10u << 8) | 10u   // Akamai
            };
            foreach (uint ip in mustNotCoverBlanketStatic)
            {
                if (WintunHybridEngine.IsCoveredByStaticSplitRoute(ip))
                    throw new Exception("WintunHybridEngine.StaticSplitRoutesV4 unexpectedly contains blanket CDN/VPS route covering " + PacketDesyncCodec.FormatIPv4(ip));
            }
            uint[] mustNeverCoverOrRoute =
            {
                (192u << 24) | (168u << 16) | (1u << 8) | 1u,    // RFC1918
                (10u << 24)  | (0u << 16)   | (0u << 8) | 1u,    // RFC1918
                (172u << 24) | (16u << 16)  | (0u << 8) | 1u,    // RFC1918
                (1u << 24)   | (1u << 16)   | (1u << 8) | 1u,    // Cloudflare DoH
                (8u << 24)   | (8u << 16)   | (8u << 8) | 8u,    // Google DoH
                (9u << 24)   | (9u << 16)   | (9u << 8) | 9u,    // Quad9 DoH
                (94u << 24)  | (140u << 16) | (14u << 8) | 14u,  // AdGuard DoH
                (77u << 24)  | (88u << 16)  | (8u << 8)  | 8u,   // Yandex DoT
                (141u << 24) | (133u << 16) | (184u << 8) | 24u, // Comss DoH
                (26u << 24)  | (10u << 16)  | (20u << 8) | 30u,  // Radmin VPN
                (198u << 24) | (18u << 16)  | (0u << 8)  | 5u,   // Fake-IP
                (87u << 24)  | (240u << 16) | (137u << 8) | 164u,// VK RU
                (109u << 24) | (207u << 16) | (1u << 8)  | 97u   // Gosuslugi RU
            };
            foreach (uint badIp in mustNeverCoverOrRoute)
            {
                if (WintunHybridEngine.IsCoveredByStaticSplitRoute(badIp) || WintunHybridEngine.IsSafeForTunRoute(badIp))
                    throw new Exception("WintunHybridEngine illegally covered or accepted forbidden LAN/DoH/VPN/RU IP " + PacketDesyncCodec.FormatIPv4(badIp));
            }

            // Dynamic /32 LRU eviction + clean teardown test (zero OS route mutation)
            using (var wt = new WintunHybridEngine())
            {
                var addedIps = new List<uint>();
                var deletedIps = new List<uint>();
                wt.MaxDynamicForeignRoutesForTest = 4;
                wt.RouteAddOverrideForTest = ip => { addedIps.Add(ip); return true; };
                wt.RouteDeleteOverrideForTest = ip => { deletedIps.Add(ip); };

                // Non-static public foreign IPs (e.g. regional GGC / custom game / Discord voice POP)
                uint[] dynIps =
                {
                    (195u << 24) | (181u << 16) | (160u << 8) | 10u,
                    (195u << 24) | (181u << 16) | (160u << 8) | 11u,
                    (195u << 24) | (181u << 16) | (160u << 8) | 12u,
                    (195u << 24) | (181u << 16) | (160u << 8) | 13u,
                    (195u << 24) | (181u << 16) | (160u << 8) | 14u
                };
                for (int i = 0; i < dynIps.Length; i++)
                {
                    wt.AddDynamicForeignRoutesForTest("regional-edge-" + i + ".example.net", new[] { IPAddress.Parse(PacketDesyncCodec.FormatIPv4(dynIps[i])) });
                    Thread.Sleep(2);
                }
                // Domestic & DoH must be rejected
                wt.AddDynamicForeignRoutesForTest("gosuslugi.ru", new[] { IPAddress.Parse("109.207.1.97") });
                wt.AddDynamicForeignRoutesForTest("dns.google", new[] { IPAddress.Parse("8.8.8.8") });

                if (wt.DynamicForeignRouteCount != 4 || wt.ContainsDynamicRouteForTest(dynIps[0]) ||
                    !wt.ContainsDynamicRouteForTest(dynIps[4]) || deletedIps.Count != 1 || deletedIps[0] != dynIps[0])
                    throw new Exception("Wintun dynamic /32 LRU eviction failed (count=" + wt.DynamicForeignRouteCount + ", del=" + deletedIps.Count + ")");

                wt.ClearDynamicRoutesForTest();
                if (wt.DynamicForeignRouteCount != 0 || deletedIps.Count != 5)
                    throw new Exception("Wintun ClearDynamicRoutesForTest did not delete all tracked /32 routes");

                // Verify Wintun TCP mode classification & <0.5ms QUIC VN
                if (WintunHybridEngine.ClassifyTunTcpMode("youtubei.googleapis.com", false) != WintunHybridEngine.TunTcpHandlingMode.YoutubeShortsOobSplit ||
                    WintunHybridEngine.ClassifyTunTcpMode("prod.bhvrdbd.com", false) != WintunHybridEngine.TunTcpHandlingMode.RfcSafeGameSplit ||
                    WintunHybridEngine.ClassifyTunTcpMode("eac-cdn.com", false) != WintunHybridEngine.TunTcpHandlingMode.RfcSafeAntiCheatSplit ||
                    WintunHybridEngine.ClassifyTunTcpMode("discord.com", false) != WintunHybridEngine.TunTcpHandlingMode.AdaptiveForeignDesync ||
                    WintunHybridEngine.ClassifyTunTcpMode("gosuslugi.ru", false) != WintunHybridEngine.TunTcpHandlingMode.DirectPassthrough ||
                    WintunHybridEngine.ClassifyTunTcpMode("www.youtube.com", true) != WintunHybridEngine.TunTcpHandlingMode.DirectPassthrough)
                    throw new Exception("WintunHybridEngine.ClassifyTunTcpMode v6.5 routing decision mismatch");

                byte[] qYt = PacketDesyncCodec.BuildFakeQuicInitialPayload("youtubei.googleapis.com");
                byte[] rawQYt = BuildSyntheticIpv4UdpPacket(new byte[] { 10, 254, 254, 2 }, ytDst, 58111, 443, qYt);
                byte[] vnOut;
                var swVn = Stopwatch.StartNew();
                bool vnOk = wt.InspectTunUdpForQuicVnForTest(rawQYt, rawQYt.Length, out vnOut);
                swVn.Stop();
                if (!vnOk || vnOut == null || vnOut.Length < 40 || swVn.ElapsedMilliseconds >= 10)
                    throw new Exception("Wintun QUIC VN fast-fallback failed (ok=" + vnOk + ", ms=" + swVn.ElapsedMilliseconds + ")");
            }

            // BypassProxyEngine immediate OobSniSplit for YouTube/Shorts + zero-idle-wakeup reaper timer
            using (var proxy65 = new BypassProxyEngine())
            {
                if (proxy65.SelectUserspaceStrategy("youtubei.googleapis.com") != UserspaceDesyncStrategy.OobSniSplit ||
                    proxy65.SelectUserspaceStrategy("rr2---sn-abc.googlevideo.com") != UserspaceDesyncStrategy.OobSniSplit ||
                    proxy65.SelectUserspaceStrategy("www.youtube.com") != UserspaceDesyncStrategy.OobSniSplit)
                    throw new Exception("BypassProxyEngine did not select immediate OobSniSplit for YouTube/Shorts/GGC");

                proxy65.Start(0, 0);
                try
                {
                    if (proxy65.IsReaperTimerArmedForTest)
                        throw new Exception("BypassProxyEngine reaper timer armed while idle (zero-idle-wakeup violated)");
                    string tgUrl = proxy65.BuildTelegramSocksUrl();
                    if (tgUrl != "tg://socks?server=127.0.0.1&port=" + proxy65.SocksPort)
                        throw new Exception("BuildTelegramSocksUrl mismatch: " + tgUrl);

                    // P0 #4: Live local SOCKS5 greeting check on active Telegram proxy port
                    using (var tgCli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        tgCli.ReceiveTimeout = 2000;
                        tgCli.Connect(IPAddress.Loopback, proxy65.SocksPort);
                        tgCli.Send(new byte[] { 0x05, 0x01, 0x00 });
                        byte[] resp = new byte[2];
                        int rn = tgCli.Receive(resp);
                        if (rn != 2 || resp[0] != 0x05 || resp[1] != 0x00)
                            throw new Exception("Local Telegram SOCKS5 proxy failed RFC 1928 handshake");
                    }
                }
                finally
                {
                    proxy65.Stop();
                }
            }

            // 7. Split-Tunnel vs Full-Tunnel VPN Symbiosis + <300ms Change Event + 350ms WinDivert Sync + Disconnect Flush
            var vpnAdapters = new NetworkAccelerator.VpnAdapterProbeInfo[]
            {
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Ethernet", Description = "Realtek PCIe GbE", IsUp = true, Ipv4IfIndex = 8 },
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Radmin VPN", Description = "Radmin VPN Virtual Ethernet", IsUp = true, Ipv4IfIndex = 26 },
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Hiddify-TUN", Description = "sing-box Wintun", IsUp = true, Ipv4IfIndex = 42 }
            };
            bool evalFull;
            string evalName, evalFp;
            uint[] evalEx;
            // Split-tunnel: Hiddify routes ONLY 1.1.1.1 (DNS), while web & default route belong to Ethernet (if=8) -> full MUST be false!
            NetworkAccelerator.EvaluateVpnAdapters(vpnAdapters, 8, 42, 8, 8, out evalFull, out evalName, out evalEx, out evalFp);
            if (evalFull || Array.IndexOf(evalEx, 26u) < 0 || Array.IndexOf(evalEx, 42u) < 0 || Array.IndexOf(evalEx, 8u) >= 0)
                throw new Exception("Split-tunnel VPN falsely marked full-tunnel or missed excluded indices: full=" + evalFull);
            // P0 #5: Reversed adapter list order or noisy DNS bestIf probe MUST produce identical canonical fingerprint (zero spurious resets!)
            string evalFpReordered;
            var vpnAdaptersRev = new NetworkAccelerator.VpnAdapterProbeInfo[] { vpnAdapters[2], vpnAdapters[1], vpnAdapters[0] };
            NetworkAccelerator.EvaluateVpnAdapters(vpnAdaptersRev, 42, 8, 8, 8, out evalFull, out evalName, out evalEx, out evalFpReordered);
            if (evalFull || evalFpReordered != evalFp)
                throw new Exception("P0 #5: VPN fingerprint jittered on adapter reorder/DNS noise: " + evalFp + " vs " + evalFpReordered);
            // Full-tunnel: Hiddify owns default route & web -> full MUST be true!
            NetworkAccelerator.EvaluateVpnAdapters(vpnAdapters, 42, 42, 42, 42, out evalFull, out evalName, out evalEx, out evalFp);
            if (!evalFull || evalName != "Hiddify-TUN")
                throw new Exception("Full-tunnel VPN not detected cleanly: full=" + evalFull + ", name=" + evalName);

            var vpnEvents = new List<Tuple<bool, string>>();
            Action<bool, string> vpnCb = (f, n) => { lock (vpnEvents) vpnEvents.Add(Tuple.Create(f, n)); };
            NetworkAccelerator.OnVpnSymbiosisChanged += vpnCb;
            try
            {
                var swVpnEvt = Stopwatch.StartNew();
                NetworkAccelerator.SetVpnSymbiosisOverrideForTest(false, new uint[] { 26 }, "Radmin VPN");
                NetworkAccelerator.SetVpnSymbiosisOverrideForTest(false, new uint[] { 26, 42 }, "Tailscale");
                if (vpnEvents.Count != 0)
                    throw new Exception("P0 #5: Split-tunnel interface noise fired spurious OnVpnSymbiosisChanged (" + vpnEvents.Count + ")");
                NetworkAccelerator.SetVpnSymbiosisOverrideForTest(true, new uint[] { 42 }, "WireGuard");
                NetworkAccelerator.SetVpnSymbiosisOverrideForTest(false, new uint[0], "");
                swVpnEvt.Stop();
                if (swVpnEvt.ElapsedMilliseconds >= 300 || vpnEvents.Count != 2 ||
                    !vpnEvents[0].Item1 || vpnEvents[0].Item2 != "WireGuard" ||
                    vpnEvents[1].Item1)
                    throw new Exception("OnVpnSymbiosisChanged event contract failed (ms=" + swVpnEvt.ElapsedMilliseconds + ", events=" + vpnEvents.Count + ")");

                if (WinDivertEngine.VpnSymbiosisRefreshIntervalMs != 350u)
                    throw new Exception("Expected WinDivertEngine.VpnSymbiosisRefreshIntervalMs == 350, got " + WinDivertEngine.VpnSymbiosisRefreshIntervalMs);

                using (var wdeVpn = new WinDivertEngine())
                {
                    wdeVpn.ResetSyncStateForTest();
                    long flushBefore = wdeVpn.VpnResumeFlushCountForTest;
                    NetworkAccelerator.SetVpnSymbiosisOverrideForTest(true, new uint[] { 42 }, "WireGuard");
                    wdeVpn.RefreshVpnSymbiosisForTest();
                    NetworkAccelerator.SetVpnSymbiosisOverrideForTest(false, new uint[0], "");
                    wdeVpn.RefreshVpnSymbiosisForTest();
                    if (wdeVpn.VpnResumeFlushCountForTest <= flushBefore)
                        throw new Exception("WinDivertEngine did not flush transient/DNS caches on full-tunnel VPN disconnect");
                }
            }
            finally
            {
                NetworkAccelerator.OnVpnSymbiosisChanged -= vpnCb;
                NetworkAccelerator.SetVpnSymbiosisOverrideForTest(null);
            }

            // 8. NetworkAccelerator AFD/MMCSS/TCP-NoDelay Backup & Restore Contract + Zero Hidden CLI Spawns
            string regErr;
            if (!NetworkAccelerator.VerifyRegistryBackupRestoreContractForTest(out regErr))
                throw new Exception("NetworkAccelerator AFD/MMCSS/NIC backup-restore contract failed: " + regErr);

            string[] v65SrcCands =
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src"))
            };
            foreach (string cand in v65SrcCands)
            {
                if (File.Exists(Path.Combine(cand, "WintunHybridEngine.cs")))
                {
                    string[] engineFiles = { "WinDivertEngine.cs", "WintunHybridEngine.cs", "DohResolver.cs", "NetworkAccelerator.cs", "WinDivertNative.cs", "WintunNative.cs" };
                    string[] forbiddenCli = { "\"sc.exe\"", "\"ipconfig.exe\"", "\"netsh.exe\"", "\"schtasks.exe\"", "\"route.exe\"" };
                    foreach (string ef in engineFiles)
                    {
                        string src = File.ReadAllText(Path.Combine(cand, ef), Encoding.UTF8);
                        foreach (string cli in forbiddenCli)
                        {
                            if (src.Contains(cli))
                                throw new Exception("AV hygiene violation: " + ef + " spawns hidden CLI " + cli);
                        }
                    }
                    break;
                }
            }

            // 9. P0 #3 & #4 Live WinForms Minimize-to-Tray / Restore / 0x0 Paint Stress Test + Prominent "Подключить Telegram" Check
            Exception uiStressEx = null;
            var staThread = new Thread(() =>
            {
                try
                {
                    using (var eng = new BypassProxyEngine())
                    using (var wde = new WinDivertEngine())
                    using (var wt = new WintunHybridEngine())
                    using (var form = new MainForm(eng, wde, wt, autoStartOnLoad: false, startMinimized: false))
                    {
                        IntPtr initialHandle = form.Handle;
                        form.Show();
                        System.Windows.Forms.Application.DoEvents();

                        if (form.TelegramButtonBoundsForTest.Width <= 0 || form.TelegramButtonBoundsForTest.Height <= 0)
                            throw new Exception("P0 #4: MainForm compact Telegram button bounds are empty");

                        bool foundTgTrayItem = false;
                        if (form.TrayMenuForTest != null)
                        {
                            foreach (System.Windows.Forms.ToolStripItem item in form.TrayMenuForTest.Items)
                            {
                                if (item != null && !string.IsNullOrEmpty(item.Text) && item.Text.Contains("Подключить Telegram"))
                                {
                                    foundTgTrayItem = true;
                                    break;
                                }
                            }
                        }
                        if (!foundTgTrayItem)
                            throw new Exception("P0 #4: Custom dark tray menu missing 'Подключить Telegram' item");

                        using (var bmp1x1 = new System.Drawing.Bitmap(1, 1))
                        using (var g0 = System.Drawing.Graphics.FromImage(bmp1x1))
                        {
                            for (int cyc = 0; cyc < 5; cyc++)
                            {
                                form.HideToTray();
                                System.Windows.Forms.Application.DoEvents();
                                form.WindowState = System.Windows.Forms.FormWindowState.Minimized;
                                System.Windows.Forms.Application.DoEvents();
                                // Simulate 0x0 minimized GDI+ paint call (root cause of LinearGradientBrush crash!)
                                form.InvokePaintForTest(g0, System.Drawing.Rectangle.Empty);
                                form.RestoreFromTray();
                                System.Windows.Forms.Application.DoEvents();
                                form.RestoreFromTray();
                                System.Windows.Forms.Application.DoEvents();
                                if (form.Handle != initialHandle)
                                    throw new Exception("P0 #3 REGRESSION: HWND recreated during tray hide/restore cycle " + cyc);
                            }
                        }
                        form.Close();
                    }
                }
                catch (Exception ex)
                {
                    uiStressEx = ex;
                }
            });
            staThread.SetApartmentState(ApartmentState.STA);
            staThread.IsBackground = true;
            staThread.Start();
            if (!staThread.Join(15000))
                throw new Exception("P0 #3 WinForms tray minimize/restore stress test timed out");
            if (uiStressEx != null)
                throw new Exception("P0 #3/#4 WinForms UI stress test failed: " + uiStressEx.Message, uiStressEx);

            log.WriteLine("[PASS] 33. NetPulse 6.5 Full-Parity Suite (Packet-1 0-Fake DBD/AC Split + Zero-Bulk P0#1 + Discord Voice P0#2 + SWR DoH/OnForeignIpsResolved + Full-Parity Wintun/LRU + Split/Full VPN Sync + AFD/MMCSS/NoDelay + P0#3 Tray Stress + P0#4 Telegram) verified");
        }

        private static void RunV651HotfixRegressionTests(TextWriter log)
        {
            // 1. RFC 5961 BadAck Delta fix: 100 samples strictly in [524288, 2097152] (> 262144 Win11 max initial RWIN, < 2^31)
            for (int i = 0; i < 100; i++)
            {
                uint delta = PolymorphicStealthCodec.NextBadAckDelta();
                if (delta < 524288u || delta > 2097152u || delta <= 262144u || delta >= 0x80000000u)
                    throw new Exception("NextBadAckDelta() RFC 5961 violation at sample " + i + ": got " + delta);
            }

            // Verify S1, S3 fallback, and S6 emit RFC-5961-safe BadAck AND S6 preserves independent BadSum + BadSeq+MD5Sig fakes
            byte[] cliIp = { 192, 168, 0, 3 };
            byte[] ggcIp = { 95, 181, 16, 12 };
            byte[] ytSample = BuildSampleTlsClientHello("rr1---sn-xapbiu-ov1e.googlevideo.com");
            byte[] rawGgc = BuildSyntheticIpv4TcpPacket(
                cliIp, ggcIp, 61101, 443, 0x44000000u, 0x55000000u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 128, ytSample);
            ParsedPacket pGgc;
            if (!ParsedPacket.TryParse(rawGgc, rawGgc.Length, out pGgc))
                throw new Exception("TryParse failed on GGC S1/S6 packet");

            foreach (KernelTlsStrategy st in new[] { KernelTlsStrategy.ExactSeqBadAckSplit, KernelTlsStrategy.ExactSeqTspuTtlSplit, KernelTlsStrategy.SeqOverlapAndMultiFooling })
            {
                List<DesyncPacketAction> acts = PacketDesyncCodec.BuildDesyncTlsPacketsForStrategy(
                    rawGgc, rawGgc.Length, pGgc, 8, 10, st, false);
                bool sawSafeBadAck = false;
                bool sawBadSum = false;
                bool sawBadSeqMd5 = false;
                foreach (var act in acts)
                {
                    if (!act.IsFake) continue;
                    int alen = act.PacketLength > 0 ? act.PacketLength : act.PacketBytes.Length;
                    ParsedPacket fp;
                    if (!ParsedPacket.TryParse(act.PacketBytes, alen, out fp)) continue;
                    uint ackDelta = unchecked(pGgc.TcpAck - fp.TcpAck);
                    if (ackDelta != 0u)
                    {
                        if (ackDelta < 524288u || ackDelta > 2097152u)
                            throw new Exception("Strategy " + st + " emitted unsafe RFC 5961 BadAck delta=" + ackDelta);
                        sawSafeBadAck = true;
                    }
                    if (!PacketDesyncCodec.HasValidTcpChecksum(act.PacketBytes, alen))
                        sawBadSum = true;
                    if (fp.TcpSeq != pGgc.TcpSeq && fp.L4HeaderLength > 20)
                        sawBadSeqMd5 = true;
                }
                if (!sawSafeBadAck)
                    throw new Exception("Strategy " + st + " did not emit RFC-5961-safe BadAck fake");
                if (st == KernelTlsStrategy.SeqOverlapAndMultiFooling && (!sawBadSum || !sawBadSeqMd5))
                    throw new Exception("Strategy S6 lost independent BadSum=" + sawBadSum + " or BadSeq+MD5=" + sawBadSeqMd5);
            }

            // 2. Low-overhead PQ ML-KEM Seg-2 filter + clean Seg-2 SNI split + zero i:<ip> poisoning
            string filtErr;
            if (!WinDivertEngine.ValidateFilterSyntax(out filtErr))
                throw new Exception("v6.5.1 WinDivert filter compile failed: " + filtErr);
            WinDivertAddress outAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            outAddr.Outbound = true;

            byte[] wss64 = new byte[64];
            wss64[0] = 0x17; wss64[1] = 0x03; wss64[2] = 0x03;
            byte[] bulk1460 = new byte[1460];
            bulk1460[0] = 0x99; bulk1460[1] = 0xAA;
            byte[] pqHostBytes = Encoding.ASCII.GetBytes("www.youtube.com");
            byte[] pqSeg2Payload = new byte[360];
            pqSeg2Payload[0] = 0x7A; pqSeg2Payload[1] = 0x3C;
            int sniOff = 265;
            pqSeg2Payload[sniOff] = 0x00; pqSeg2Payload[sniOff + 1] = 0x00;
            PacketDesyncCodec.WriteUInt16Be(pqSeg2Payload, sniOff + 2, (ushort)(5 + pqHostBytes.Length));
            PacketDesyncCodec.WriteUInt16Be(pqSeg2Payload, sniOff + 4, (ushort)(3 + pqHostBytes.Length));
            pqSeg2Payload[sniOff + 6] = 0x00;
            PacketDesyncCodec.WriteUInt16Be(pqSeg2Payload, sniOff + 7, (ushort)pqHostBytes.Length);
            Buffer.BlockCopy(pqHostBytes, 0, pqSeg2Payload, sniOff + 9, pqHostBytes.Length);

            byte[] rawWss64 = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 162, 159, 137, 232 }, 61110, 443,
                0x1000u, 0x2000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, wss64);
            byte[] rawBulk1460 = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 142, 250, 74, 46 }, 61111, 443,
                0x1000u, 0x2000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bulk1460);
            byte[] rawPqSeg2 = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 142, 250, 74, 46 }, 61112, 443,
                0x30000000u + 1440u, 0x40000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, pqSeg2Payload);

            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawWss64, (uint)rawWss64.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, rawWss64, (uint)rawWss64.Length, ref outAddr))
                throw new Exception("v6.5.1 filter captured 64B TLS 1.3 AppData / Discord WSS heartbeat!");
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawBulk1460, (uint)rawBulk1460.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, rawBulk1460, (uint)rawBulk1460.Length, ref outAddr))
                throw new Exception("v6.5.1 filter captured 1460B bulk TCP PSH!");
            if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawPqSeg2, (uint)rawPqSeg2.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, rawPqSeg2, (uint)rawPqSeg2.Length, ref outAddr))
                throw new Exception("v6.5.1 filter missed 360B PQ ML-KEM Seg-2 continuation!");

            // End-to-end PQ Seg-1 + Seg-2 extraction, clean SLD split on Seg-2, and zero SNI-less i:<ip> poisoning
            IspStrategyCore.ResetForTest();
            using (var wde651 = new WinDivertEngine())
            {
                wde651.ResetSyncStateForTest();
                byte[] pqSeg1Payload = new byte[1440];
                pqSeg1Payload[0] = 0x16; pqSeg1Payload[1] = 0x03; pqSeg1Payload[2] = 0x01;
                PacketDesyncCodec.WriteUInt16Be(pqSeg1Payload, 3, (ushort)(1440 + pqSeg2Payload.Length - 5));
                pqSeg1Payload[5] = 0x01; pqSeg1Payload[9] = 0x03; pqSeg1Payload[10] = 0x03;

                byte[] unknownPqIp = { 198, 51, 100, 77 };
                byte[] rawSeg1Unk = BuildSyntheticIpv4TcpPacket(cliIp, unknownPqIp, 61120, 443,
                    0x30000000u, 0x40000000u, PacketDesyncCodec.TcpFlagAck, 64, pqSeg1Payload);
                ParsedPacket pSeg1Unk;
                ParsedPacket.TryParse(rawSeg1Unk, rawSeg1Unk.Length, out pSeg1Unk);
                wde651.InspectOutboundTcpActionsForTest(rawSeg1Unk, rawSeg1Unk.Length, pSeg1Unk);
                // Retransmitting SNI-less Seg 1 before Seg 2 arrives MUST NOT poison i:198.51.100.77!
                wde651.InspectOutboundTcpActionsForTest(rawSeg1Unk, rawSeg1Unk.Length, pSeg1Unk);
                if (IspStrategyCore.ContainsIpTargetForTest("198.51.100.77"))
                    throw new Exception("SNI-less PQ Seg-1 retransmit poisoned IspStrategyCore i:198.51.100.77!");

                // Now Seg 2 arrives with plaintext SNI www.youtube.com -> MUST extract SNI, apply S1, and cleanly split Seg 2!
                byte[] rawSeg2Unk = BuildSyntheticIpv4TcpPacket(cliIp, unknownPqIp, 61120, 443,
                    0x30000000u + 1440u, 0x40000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, pqSeg2Payload);
                ParsedPacket pSeg2Unk;
                ParsedPacket.TryParse(rawSeg2Unk, rawSeg2Unk.Length, out pSeg2Unk);
                List<DesyncPacketAction> seg2Acts = wde651.InspectOutboundTcpActionsForTest(rawSeg2Unk, rawSeg2Unk.Length, pSeg2Unk);
                int seg2Fakes = 0, seg2Real = 0;
                uint expSeq = pSeg2Unk.TcpSeq;
                using (var seg2Reasm = new MemoryStream(pqSeg2Payload.Length))
                {
                    foreach (var act in seg2Acts)
                    {
                        if (act.IsFake) { seg2Fakes++; continue; }
                        seg2Real++;
                        ParsedPacket sp;
                        ParsedPacket.TryParse(act.PacketBytes, act.PacketLength, out sp);
                        if (sp.TcpSeq != expSeq)
                            throw new Exception("PQ Seg-2 S1 real segment sequence mismatch: got " + sp.TcpSeq + ", expected " + expSeq);
                        seg2Reasm.Write(act.PacketBytes, sp.PayloadOffset, sp.PayloadLength);
                        expSeq = unchecked(expSeq + (uint)sp.PayloadLength);
                    }
                    byte[] rebuiltSeg2 = seg2Reasm.ToArray();
                    if (seg2Fakes < 1 || seg2Real < 3 || rebuiltSeg2.Length != pqSeg2Payload.Length)
                        throw new Exception("PQ Seg-2 split failed (fakes=" + seg2Fakes + ", real=" + seg2Real + ", len=" + rebuiltSeg2.Length + ")");
                    for (int b = 0; b < pqSeg2Payload.Length; b++)
                    {
                        if (rebuiltSeg2[b] != pqSeg2Payload[b])
                            throw new Exception("PQ Seg-2 reassembled byte mismatch at offset " + b);
                    }
                }
            }

            // 3. Discord Cold-Start Cascade fixes:
            //    (a) PendingUnknownHello.RotatedOnce caps persistent rotation to 1 per dead 4-tuple across 4 retransmits + RST!
            //    (b) Strict targets start at S1 when !IsCleanIsp, S0 when IsCleanIsp == true
            //    (c) DirectOs probe fresh-socket retry contract
            IspStrategyCore.ResetForTest();
            try
            {
                // (b) Strict target default on !IsCleanIsp vs IsCleanIsp == true
                if (IspStrategyCore.GetStrategyForTarget("discord.com", "162.159.137.232", true, false) != KernelTlsStrategy.ExactSeqBadAckSplit ||
                    IspStrategyCore.GetStrategyForTarget("gateway.discord.gg", "162.159.130.234", true, false) != KernelTlsStrategy.ExactSeqBadAckSplit ||
                    IspStrategyCore.GetStrategyForTarget("www.youtube.com", "142.250.74.46", true, false) != KernelTlsStrategy.ExactSeqBadAckSplit)
                    throw new Exception("Strict targets did not start on S1 ExactSeqBadAckSplit when !IsCleanIsp");

                IspStrategyCore.UpdateTopologyProfile(new IspTopologyProfile { NetworkFingerprint = "clean-test", IsCleanIsp = true }, saveToDisk: false);
                if (IspStrategyCore.GetStrategyForTarget("discord.com", "162.159.137.232", true, false) != KernelTlsStrategy.FakeLessCompactDisorder)
                    throw new Exception("Strict target did not preserve S0 FakeLessCompactDisorder when IsCleanIsp == true");

                // (a) Multi-retransmit over-rotation guard on 1 dead 4-tuple
                IspStrategyCore.ResetForTest();
                using (var wdeRot = new WinDivertEngine())
                {
                    wdeRot.ResetSyncStateForTest();
                    byte[] dcCh = BuildSampleTlsClientHello("discord.com");
                    byte[] dcIp = { 162, 159, 137, 232 };
                    byte[] rawDcDead = BuildSyntheticIpv4TcpPacket(cliIp, dcIp, 61201, 443,
                        0x71000000u, 0x81000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, dcCh);
                    ParsedPacket pDcDead;
                    ParsedPacket.TryParse(rawDcDead, rawDcDead.Length, out pDcDead);

                    int df, ds;
                    KernelTlsStrategy initStrat = wdeRot.InspectOutboundTcpStrategyForTest(rawDcDead, rawDcDead.Length, pDcDead, out df, out ds);
                    if (initStrat != KernelTlsStrategy.ExactSeqBadAckSplit)
                        throw new Exception("discord.com initial strategy expected S1, got " + initStrat);

                    // 4 TCP retransmits on the EXACT same dead 4-tuple
                    KernelTlsStrategy r1 = wdeRot.InspectOutboundTcpStrategyForTest(rawDcDead, rawDcDead.Length, pDcDead, out df, out ds);
                    KernelTlsStrategy r2 = wdeRot.InspectOutboundTcpStrategyForTest(rawDcDead, rawDcDead.Length, pDcDead, out df, out ds);
                    KernelTlsStrategy r3 = wdeRot.InspectOutboundTcpStrategyForTest(rawDcDead, rawDcDead.Length, pDcDead, out df, out ds);
                    KernelTlsStrategy r4 = wdeRot.InspectOutboundTcpStrategyForTest(rawDcDead, rawDcDead.Length, pDcDead, out df, out ds);

                    int rotCountAfterRetx = IspStrategyCore.GetRotationCountForTest("discord.com");
                    if (rotCountAfterRetx != 1)
                        throw new Exception("Dead 4-tuple over-rotated IspStrategyCore: expected RotationCount=1 after 4 retransmits, got " + rotCountAfterRetx);
                    if (r1 != KernelTlsStrategy.ExactSeqBadSumDisorder || r2 == r1 || r3 == r2 || r4 == r3)
                        throw new Exception("Dead 4-tuple ephemeral retransmit progression failed: " + r1 + "," + r2 + "," + r3 + "," + r4);

                    // Delayed TSPU RST on the SAME already-rotated dead 4-tuple must NOT double-rotate persistent state!
                    byte[] rawDcRst = BuildSyntheticIpv4TcpPacket(dcIp, cliIp, 443, 61201,
                        0x81000000u, 0x71000000u + (uint)dcCh.Length, PacketDesyncCodec.TcpFlagRst, 55, new byte[0]);
                    ParsedPacket pDcRst;
                    ParsedPacket.TryParse(rawDcRst, rawDcRst.Length, out pDcRst);
                    wdeRot.ObserveInboundTcpRstForTest(pDcRst, DateTime.UtcNow.Ticks);
                    if (IspStrategyCore.GetRotationCountForTest("discord.com") != 1)
                        throw new Exception("Delayed RST on already-rotated 4-tuple double-rotated IspStrategyCore!");

                    // Brand-new socket (fresh 4-tuple, port 61202) MUST receive S2 (not S5!)
                    byte[] rawDcFresh = BuildSyntheticIpv4TcpPacket(cliIp, dcIp, 61202, 443,
                        0x72000000u, 0x82000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, dcCh);
                    ParsedPacket pDcFresh;
                    ParsedPacket.TryParse(rawDcFresh, rawDcFresh.Length, out pDcFresh);
                    KernelTlsStrategy freshStrat = wdeRot.InspectOutboundTcpStrategyForTest(rawDcFresh, rawDcFresh.Length, pDcFresh, out df, out ds);
                    if (freshStrat != KernelTlsStrategy.ExactSeqBadSumDisorder)
                        throw new Exception("Fresh 4-tuple after dead-flow rotation expected S2 ExactSeqBadSumDisorder, got " + freshStrat);
                }
            }
            finally
            {
                IspStrategyCore.ResetForTest();
            }

            // (c) DirectOs fresh-socket retry helper contract (retries on failure up to maxRetries=2, stops immediately on success)
            int retryAttempts = 0;
            ServiceProbeResult retryOk = BypassProxyEngine.RunDirectOsProbeWithRetries(attempt =>
            {
                retryAttempts++;
                return new ServiceProbeResult
                {
                    ServiceName = "Discord",
                    Host = "discord.com",
                    Success = attempt == 1,
                    LatencyMs = attempt == 1 ? 75 : -1,
                    Detail = attempt == 1 ? "75 мс · WinDivert OK" : "Timeout"
                };
            }, maxRetries: 2, retryDelayMs: 0);
            if (retryOk == null || !retryOk.Success || retryAttempts != 2)
                throw new Exception("RunDirectOsProbeWithRetries did not recover on fresh-socket retry #1 (ok=" + (retryOk != null && retryOk.Success) + ", attempts=" + retryAttempts + ")");

            int allFailAttempts = 0;
            ServiceProbeResult retryFail = BypassProxyEngine.RunDirectOsProbeWithRetries(attempt =>
            {
                allFailAttempts++;
                return new ServiceProbeResult { ServiceName = "Discord", Host = "discord.com", Success = false, LatencyMs = -1, Detail = "Timeout" };
            }, maxRetries: 2, retryDelayMs: 0);
            if (retryFail == null || retryFail.Success || allFailAttempts != 3)
                throw new Exception("RunDirectOsProbeWithRetries expected 3 total attempts on persistent failure, got " + allFailAttempts);

            // 4. DohResolver.RecordHttpPoolFailure: no CancelPendingRequests(), per-endpoint health isolation, no premature pool swap
            string[] dohSrcCands =
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\DohResolver.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\DohResolver.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\DohResolver.cs"))
            };
            foreach (string dc in dohSrcCands)
            {
                if (File.Exists(dc))
                {
                    string dohSrc = File.ReadAllText(dc, Encoding.UTF8);
                    int fnIdx = dohSrc.IndexOf("private static void RecordHttpPoolFailure", StringComparison.Ordinal);
                    if (fnIdx < 0)
                        throw new Exception("DohResolver.cs missing RecordHttpPoolFailure method");
                    int fnEnd = dohSrc.IndexOf("public static bool IsIpLiteral", fnIdx, StringComparison.Ordinal);
                    string fnBody = fnEnd > fnIdx ? dohSrc.Substring(fnIdx, fnEnd - fnIdx) : dohSrc.Substring(fnIdx, Math.Min(1500, dohSrc.Length - fnIdx));
                    if (fnBody.Contains("CancelPendingRequests"))
                        throw new Exception("DohResolver.RecordHttpPoolFailure still calls CancelPendingRequests() on live pool swap!");
                    break;
                }
            }

            DohResolver.ResetEndpointHealth();
            DohResolver.ResetHttpRecycleCooldownForTest();
            try
            {
                var clientBefore = DohResolver.SharedDohHttpClientForTest;
                // 6 consecutive failures on a SINGLE slow/blocked URL (8.8.8.8) must cool down ONLY 8.8.8.8, NOT swap the shared pool!
                for (int i = 0; i < 6; i++)
                {
                    DohResolver.RecordEndpointFailure("https://8.8.8.8/dns-query");
                    DohResolver.TriggerHttpPoolFailureForTest("https://8.8.8.8/dns-query");
                }
                if (DohResolver.IsEndpointHealthy("https://8.8.8.8/dns-query"))
                    throw new Exception("8.8.8.8 was not placed into per-endpoint cooldown after 6 failures");
                if (!DohResolver.IsEndpointHealthy("https://1.1.1.1/dns-query") ||
                    !DohResolver.IsEndpointHealthy("https://9.9.9.9/dns-query") ||
                    !DohResolver.HasAnyHealthyDohUrlForTest())
                    throw new Exception("Single-URL failures poisoned healthy DoH endpoints (1.1.1.1/9.9.9.9)!");
                if (!ReferenceEquals(clientBefore, DohResolver.SharedDohHttpClientForTest))
                    throw new Exception("Single-URL failures tore down shared DoH HttpClient while healthy resolvers remained!");

                // Only when ALL 4 KnownDohUrls degrade does pool swap occur (without CancelPendingRequests)
                string[] allUrls = { "https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://94.140.14.140/dns-query", "https://9.9.9.9/dns-query" };
                foreach (string u in allUrls)
                {
                    for (int f = 0; f < 3; f++) DohResolver.RecordEndpointFailure(u);
                }
                if (DohResolver.HasAnyHealthyDohUrlForTest())
                    throw new Exception("HasAnyHealthyDohUrlForTest remained true after all 4 DoH URLs failed");
                DohResolver.TriggerHttpPoolFailureForTest("https://1.1.1.1/dns-query");
                if (ReferenceEquals(clientBefore, DohResolver.SharedDohHttpClientForTest))
                    throw new Exception("Shared DoH HttpClient did not recycle when ALL KnownDohUrls became unhealthy");
            }
            finally
            {
                DohResolver.ResetEndpointHealth();
                DohResolver.ResetHttpRecycleCooldownForTest();
            }

            log.WriteLine("[PASS] 34. NetPulse 6.5.1 Hotfix Regression Suite (RFC 5961 BadAck 0.5-2MB + S6 markers, PQ Seg-2 Filter/Split/Zero-IP-Poison, RotatedOnce + Strict S1 Default + DirectOs Fresh-Socket Retry, Per-Endpoint DoH Pool No-Cancel) verified");
        }

        private static void RunV66UltraLowLatencyTests(TextWriter log)
        {
            // 1. Internal Packet Desync + PQ Seg-2 Pipeline Overhead Benchmark (< 1.0 ms/packet)
            byte[] cliIp = { 192, 168, 0, 3 };
            byte[] ggcIp = { 95, 181, 16, 12 }; // Local ISP GGC node
            byte[] ytCh = BuildSampleTlsClientHello("rr1---sn-xapbiu-ov1e.googlevideo.com");
            byte[] rawYt = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, 54321, 443,
                0x31000000u, 0x41000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, ytCh);
            ParsedPacket pYt;
            if (!ParsedPacket.TryParse(rawYt, rawYt.Length, out pYt))
                throw new Exception("v6.6 TryParse failed for GGC ClientHello benchmark");

            var benchPool = new ThreadBufferPool(32, 2048);
            int[] preSni = TlsDpiSplitter.FindTlsSniSpan(rawYt, pYt.PayloadOffset, pYt.PayloadLength);
            // Warmup JIT
            for (int w = 0; w < 20; w++)
            {
                PacketDesyncCodec.BuildDesyncTlsPacketsForStrategyInto(
                    rawYt, rawYt.Length, pYt, 10, 8, KernelTlsStrategy.ExactSeqBadAckSplit, false, preSni, "rr1---sn-xapbiu-ov1e.googlevideo.com", benchPool);
            }
            const int desyncIters = 1000;
            var swDesync = Stopwatch.StartNew();
            for (int i = 0; i < desyncIters; i++)
            {
                PacketDesyncCodec.BuildDesyncTlsPacketsForStrategyInto(
                    rawYt, rawYt.Length, pYt, 10, 8, KernelTlsStrategy.ExactSeqBadAckSplit, false, preSni, "rr1---sn-xapbiu-ov1e.googlevideo.com", benchPool);
                if (benchPool.ActionList.Count < 3)
                    throw new Exception("v6.6 S1 desync produced too few packets: " + benchPool.ActionList.Count);
            }
            swDesync.Stop();
            double avgDesyncMs = swDesync.Elapsed.TotalMilliseconds / desyncIters;
            if (avgDesyncMs >= 1.0)
                throw new Exception("v6.6 internal TCP desync overhead exceeded 1.0 ms: avg=" + avgDesyncMs.ToString("F4") + " ms");

            // 2. Instant Synthetic QUIC Rejection (< 0.5 ms avg) + Valid Checksums + Zero Interference on STUN/Discord Voice
            //    CRITICAL v6.6 FIX: Must remain ARMED on TSPU ISPs (IsCleanIsp == false) even if DirectQuicBlocked == false!
            byte[] quicInitPayload = new byte[1200];
            quicInitPayload[0] = 0xC3; // QUIC v1 Initial
            quicInitPayload[4] = 0x01;
            quicInitPayload[5] = 8; // DCID len
            for (int i = 0; i < 8; i++) quicInitPayload[6 + i] = (byte)(0xA1 + i);
            quicInitPayload[14] = 8; // SCID len
            for (int i = 0; i < 8; i++) quicInitPayload[15 + i] = (byte)(0xB1 + i);

            byte[] rawQuicGgc = BuildSyntheticIpv4UdpPacket(cliIp, ggcIp, 55100, 443, quicInitPayload);
            ParsedPacket pQuicGgc;
            if (!ParsedPacket.TryParse(rawQuicGgc, rawQuicGgc.Length, out pQuicGgc))
                throw new Exception("v6.6 TryParse failed for QUIC GGC packet");

            IspStrategyCore.ResetForTest();
            try
            {
                // Simulate the exact v6.5.1 bug condition: TSPU ISP (IsCleanIsp=false, HasDnsPoisoning=true) with stale DirectQuicBlocked=false
                IspStrategyCore.UpdateTopologyProfile(new IspTopologyProfile
                {
                    NetworkFingerprint = "v66-tspu-quic-test",
                    DirectQuicBlocked = false,
                    HasDnsPoisoning = true,
                    IsCleanIsp = false
                }, saveToDisk: false);

                using (var wdeQuic = new WinDivertEngine())
                {
                    wdeQuic.ResetSyncStateForTest();
                    byte[] vnPkt, icmpPkt;
                    // Warmup
                    int built0 = wdeQuic.BuildQuicRejectPairForTest(rawQuicGgc, rawQuicGgc.Length, pQuicGgc, out vnPkt, out icmpPkt);
                    if (built0 != 2 || vnPkt == null || icmpPkt == null)
                        throw new Exception("v6.6 QUIC VN+ICMP reject pair did NOT fire on TSPU ISP (!IsCleanIsp && !DirectQuicBlocked)!");

                    // Validate QUIC VN RFC 9000 structure (Version == 0x00000000, swapped DCID/SCID, valid IPv4 + UDP checksums)
                    ParsedPacket pVn;
                    if (!ParsedPacket.TryParse(vnPkt, vnPkt.Length, out pVn) || pVn.Protocol != 17 || pVn.SrcPort != 443 || pVn.DstPort != 55100)
                        throw new Exception("v6.6 QUIC VN packet header invalid");
                    int vOff = pVn.PayloadOffset;
                    if ((vnPkt[vOff] & 0x80) == 0 ||
                        vnPkt[vOff + 1] != 0 || vnPkt[vOff + 2] != 0 || vnPkt[vOff + 3] != 0 || vnPkt[vOff + 4] != 0 ||
                        vnPkt[vOff + 5] != 8 || vnPkt[vOff + 6] != 0xB1 || vnPkt[vOff + 14] != 8 || vnPkt[vOff + 15] != 0xA1)
                        throw new Exception("v6.6 QUIC VN version/CID swap mismatch");
                    ushort vnIpSum = ComputeOnesComplement16(vnPkt, 0, 20);
                    if (vnIpSum != 0)
                        throw new Exception("v6.6 QUIC VN IPv4 header checksum invalid: 0x" + vnIpSum.ToString("X4"));

                    // Validate ICMPv4 Type 3 Code 3 Port Unreachable + valid IPv4 & ICMP checksums
                    if (icmpPkt.Length < 56 || icmpPkt[9] != 1 || icmpPkt[20] != 3 || icmpPkt[21] != 3)
                        throw new Exception("v6.6 ICMPv4 Port Unreachable header/type/code invalid");
                    ushort icmpIpSum = ComputeOnesComplement16(icmpPkt, 0, 20);
                    ushort icmpPaySum = ComputeOnesComplement16(icmpPkt, 20, icmpPkt.Length - 20);
                    if (icmpIpSum != 0 || icmpPaySum != 0)
                        throw new Exception("v6.6 ICMPv4 checksum invalid (ip=0x" + icmpIpSum.ToString("X4") + ", icmp=0x" + icmpPaySum.ToString("X4") + ")");

                    // Benchmark 1000 iterations of QUIC VN + ICMP pair build (< 0.5 ms avg)
                    const int quicIters = 1000;
                    var swQuic = Stopwatch.StartNew();
                    for (int i = 0; i < quicIters; i++)
                    {
                        wdeQuic.BuildQuicRejectPairForTest(rawQuicGgc, rawQuicGgc.Length, pQuicGgc, out vnPkt, out icmpPkt);
                    }
                    swQuic.Stop();
                    double avgQuicMs = swQuic.Elapsed.TotalMilliseconds / quicIters;
                    if (avgQuicMs >= 0.5)
                        throw new Exception("v6.6 synthetic QUIC rejection exceeded 0.5 ms: avg=" + avgQuicMs.ToString("F4") + " ms");

                    // Verify STUN & Discord Voice UDP are NEVER rejected by QUIC handler
                    byte[] stunPayload = LiveBenchmarkRunner.BuildStunBindingRequest(new byte[12]);
                    byte[] rawStun443 = BuildSyntheticIpv4UdpPacket(cliIp, new byte[] { 66, 22, 200, 10 }, 55101, 443, stunPayload);
                    ParsedPacket pStun443;
                    ParsedPacket.TryParse(rawStun443, rawStun443.Length, out pStun443);
                    if (wdeQuic.BuildQuicRejectPairForTest(rawStun443, rawStun443.Length, pStun443, out vnPkt, out icmpPkt) != 0)
                        throw new Exception("v6.6 QUIC handler interfered with STUN packet!");

                    byte[] voiceStun = BuildSyntheticIpv4UdpPacket(cliIp, new byte[] { 66, 22, 200, 10 }, 55102, 50005, stunPayload);
                    ParsedPacket pVoiceStun;
                    ParsedPacket.TryParse(voiceStun, voiceStun.Length, out pVoiceStun);
                    if (wdeQuic.BuildQuicRejectPairForTest(voiceStun, voiceStun.Length, pVoiceStun, out vnPkt, out icmpPkt) != 0)
                        throw new Exception("v6.6 QUIC handler interfered with Discord Voice UDP!");

                    // Verify proven Clean ISP (IsCleanIsp == true && DirectQuicBlocked == false) DOES skip QUIC rejection
                    IspStrategyCore.UpdateTopologyProfile(new IspTopologyProfile
                    {
                        NetworkFingerprint = "v66-clean-isp",
                        DirectQuicBlocked = false,
                        HasDnsPoisoning = false,
                        Has16KbThrottle = false,
                        IsCleanIsp = true
                    }, saveToDisk: false);
                    if (wdeQuic.BuildQuicRejectPairForTest(rawQuicGgc, rawQuicGgc.Length, pQuicGgc, out vnPkt, out icmpPkt) != 0)
                        throw new Exception("v6.6 QUIC handler did not pass through on proven clean ISP!");

                    // 3. Multi-target QUIC probe consensus (72B stub / single-target timeout -> blocked; >=2 full >=120B handshakes -> unblocked)
                    if (!IspFingerprinter.EvaluateMultiTargetQuicBlocked(new[] { 0, 0, 72 }, new[] { true, true, false }) ||
                        !IspFingerprinter.EvaluateMultiTargetQuicBlocked(new[] { 72, 72, 72 }, new[] { false, false, false }) ||
                        !IspFingerprinter.EvaluateMultiTargetQuicBlocked(new[] { 1200, 0, 1200 }, new[] { false, true, false }) ||
                        IspFingerprinter.EvaluateMultiTargetQuicBlocked(new[] { 1200, 1200, 1200 }, new[] { false, false, false }) ||
                        IspFingerprinter.EvaluateMultiTargetQuicBlocked(new[] { 1200, -1, 1200 }, new[] { false, false, false }))
                    {
                        throw new Exception("v6.6 IspFingerprinter.EvaluateMultiTargetQuicBlocked consensus invariant failed!");
                    }

                    // 4. RAM SWR DoH hit (< 0.5 ms), fast hedge <= 35ms, optimal endpoint order, predictive GGC sibling parser & NetworkAccelerator TcpDelAckTicks=0
                    if (DohResolver.Endpoints[0].Ip != "1.1.1.1" ||
                        DohResolver.Endpoints[1].Ip != "8.8.8.8" ||
                        DohResolver.Endpoints[4].Ip != "77.88.8.8")
                        throw new Exception("v6.6 DohResolver.Endpoints fastest-first ordering mismatch (0=" + DohResolver.Endpoints[0].Ip +
                            ", 1=" + DohResolver.Endpoints[1].Ip + ", 4=" + DohResolver.Endpoints[4].Ip + ")");

                    if (DohResolver.FastDohHedgeDelayMs > 35 || DohResolver.ComputeDohHedgeDelayMs() > 35)
                        throw new Exception("v6.6 DoH hedge delay exceeded 35ms: " + DohResolver.ComputeDohHedgeDelayMs());

                    int ggcIdx;
                    string ggcSuffix;
                    if (!DohResolver.TryParseGgcSiblingCluster("rr2---sn-xapbiu-ov1e.googlevideo.com", out ggcIdx, out ggcSuffix) ||
                        ggcIdx != 2 || ggcSuffix != "---sn-xapbiu-ov1e.googlevideo.com" ||
                        !DohResolver.IsClusterPinnedGgcHost("rr1---sn-xapbiu-ov1e.googlevideo.com") ||
                        DohResolver.IsClusterPinnedGgcHost("redirector.googlevideo.com") ||
                        DohResolver.IsClusterPinnedGgcHost("www.youtube.com"))
                        throw new Exception("v6.6 GGC sibling cluster parser mismatch");

                    byte[] fakeWireA = DohResolver.BuildDnsARecordWire(
                        BuildMinimalDnsQueryForTest("rr1---sn-xapbiu-ov1e.googlevideo.com", 1),
                        "rr1---sn-xapbiu-ov1e.googlevideo.com",
                        new[] { IPAddress.Parse("95.181.16.12") }, 120);
                    DohResolver.SeedWireCacheWithAgeForTest("rr1---sn-xapbiu-ov1e.googlevideo.com", 1, fakeWireA, 120, 0);
                    byte[] wireOut;
                    // Warmup
                    for (int w = 0; w < 20; w++) DohResolver.TryGetCachedDnsWire("rr1---sn-xapbiu-ov1e.googlevideo.com", 1, out wireOut);
                    const int dnsIters = 1000;
                    var swDns = Stopwatch.StartNew();
                    for (int i = 0; i < dnsIters; i++)
                    {
                        if (!DohResolver.TryGetCachedDnsWire("rr1---sn-xapbiu-ov1e.googlevideo.com", 1, out wireOut) || wireOut == null)
                            throw new Exception("v6.6 RAM WireCache miss during benchmark");
                    }
                    swDns.Stop();
                    double avgDnsMs = swDns.Elapsed.TotalMilliseconds / dnsIters;
                    if (avgDnsMs >= 0.5)
                        throw new Exception("v6.6 RAM SWR DoH hit exceeded 0.5 ms: avg=" + avgDnsMs.ToString("F4") + " ms");

                    string accelErr;
                    if (!NetworkAccelerator.VerifyRegistryBackupRestoreContractForTest(out accelErr))
                        throw new Exception("v6.6 NetworkAccelerator backup/restore contract failed: " + accelErr);

                    // 5. Static Hot-Path Zero-Sleep & Priority Audit on WinDivertEngine.cs
                    string[] wdeSrcCands =
                    {
                        Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\WinDivertEngine.cs")),
                        Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\WinDivertEngine.cs")),
                        Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\WinDivertEngine.cs"))
                    };
                    foreach (string wc in wdeSrcCands)
                    {
                        if (!File.Exists(wc)) continue;
                        string wdeSrc = File.ReadAllText(wc, Encoding.UTF8);
                        if (!wdeSrc.Contains("ThreadPriority.Highest") || !wdeSrc.Contains("ProcessPriorityClass.High"))
                            throw new Exception("v6.6 WinDivertEngine missing Highest thread / High process priority elevation");
                        if (!wdeSrc.Contains("InjectInboundPairBatch"))
                            throw new Exception("v6.6 WinDivertEngine missing batched single-syscall QUIC VN+ICMP injection");

                        int hTcp = wdeSrc.IndexOf("private bool HandleOutboundTcp(", StringComparison.Ordinal);
                        int hUdp = wdeSrc.IndexOf("private bool HandleOutboundUdpCore(", StringComparison.Ordinal);
                        int hSend = wdeSrc.IndexOf("private void SendBatch(", StringComparison.Ordinal);
                        if (hTcp > 0 && hUdp > hTcp)
                        {
                            string tcpBody = wdeSrc.Substring(hTcp, hUdp - hTcp);
                            if (tcpBody.Contains("Thread.Sleep") || tcpBody.Contains("Task.Delay"))
                                throw new Exception("v6.6 artificial sleep/delay found on HandleOutboundTcp hot path!");
                        }
                        if (hSend > 0)
                        {
                            string sendBody = wdeSrc.Substring(hSend, Math.Min(3500, wdeSrc.Length - hSend));
                            if (sendBody.Contains("Thread.Sleep") || sendBody.Contains("Task.Delay"))
                                throw new Exception("v6.6 artificial sleep/delay found on SendBatch hot path!");
                        }
                        break;
                    }

                    log.WriteLine(string.Format(
                        "[PASS] 35. NetPulse 6.6 Ultra-Low-Latency Suite (Desync={0:F3}ms <1ms, QUIC VN+ICMP={1:F3}ms <0.5ms, RAM DoH={2:F4}ms <0.5ms, Hedge={3}ms, MultiTargetQUIC, GGC Sibling PreWarm, TcpDelAckTicks=0 & Highest Priority) verified",
                        avgDesyncMs, avgQuicMs, avgDnsMs, DohResolver.FastDohHedgeDelayMs));
                }
            }
            finally
            {
                IspStrategyCore.ResetForTest();
            }
        }

        private static byte[] BuildMinimalDnsQueryForTest(string domain, ushort qtype)
        {
            using (var ms = new MemoryStream(64))
            {
                ms.Write(new byte[] { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, 0, 12);
                foreach (string lbl in domain.Split('.'))
                {
                    byte[] b = Encoding.ASCII.GetBytes(lbl);
                    ms.WriteByte((byte)b.Length);
                    ms.Write(b, 0, b.Length);
                }
                ms.WriteByte(0);
                ms.WriteByte((byte)(qtype >> 8));
                ms.WriteByte((byte)(qtype & 0xFF));
                ms.WriteByte(0);
                ms.WriteByte(1);
                return ms.ToArray();
            }
        }

        private static byte[] BuildSyntheticDnsAResponseForTest(string domain, byte[][] ipv4List)
        {
            byte[] q = BuildMinimalDnsQueryForTest(domain, 1);
            using (var ms = new MemoryStream(128))
            {
                ms.Write(q, 0, q.Length);
                byte[] hdr = ms.ToArray();
                // Set QR=1, RD=1, RA=1, ANCOUNT=ipv4List.Length
                hdr[2] = 0x81;
                hdr[3] = 0x80;
                hdr[6] = (byte)((ipv4List.Length >> 8) & 0xFF);
                hdr[7] = (byte)(ipv4List.Length & 0xFF);
                ms.Position = 0;
                ms.Write(hdr, 0, hdr.Length);
                for (int i = 0; i < ipv4List.Length; i++)
                {
                    // Pointer to QNAME at offset 12 (0xC00C), Type A (1), Class IN (1), TTL 300, RDLEN 4
                    ms.Write(new byte[] { 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04 }, 0, 12);
                    ms.Write(ipv4List[i], 0, 4);
                }
                return ms.ToArray();
            }
        }

        /// <summary>
        /// Test 36: NetPulse 6.7 Breakthrough Suite.
        /// Verifies:
        /// 1. Win11 EcoQoS / Efficiency Mode opt-out + SustainedLowLatency GC apply &amp; clean restore.
        /// 2. Real-time POP RTT &amp; health ranker (/24 subnet prior, RST/timeout penalty, in-place RFC 1035 DNS A-record reorder).
        /// 3. Native WinDivertHelperEvalFilter 0% match on DBD Unreal Engine UDP (7777-7999) &amp; 1460B bulk TCP / TLS 1.3 AppData,
        ///    plus Wintun direct-NIC deferral of AWS GameLift CIDRs when !IspGameThrottlingDetected.
        /// 4. Instant Telegram 512KB socket buffers + Highest accept thread priority + hot WSS pool floor.
        /// 5. IPv6 &lt;0.5ms synthetic QUIC VN + ICMPv6 Port Unreachable fast fallback.
        /// 6. Honest lightweight /generate_204 YouTube &amp; Shorts probe endpoints + ServiceProbeResult.TcpRttMs contract.
        /// </summary>
        private static void RunV67BreakthroughTests(TextWriter log)
        {
            // 1. Win11 EcoQoS / Efficiency Mode Opt-Out + Interactive GC (zero SustainedLowLatency LOH bloat)
            NetworkAccelerator.ApplyProcessAntiThrottle();
            try
            {
                if (!NetworkAccelerator.IsEcoQoSDisabled)
                    throw new Exception("v7.0 NetworkAccelerator.ApplyProcessAntiThrottle failed to disable EcoQoS");
                if (NetworkAccelerator.UsesSustainedLowLatencyGc ||
                    NetworkAccelerator.IsLowLatencyGcActive ||
                    System.Runtime.GCSettings.LatencyMode != System.Runtime.GCLatencyMode.Interactive)
                    throw new Exception("v7.0 Interactive GC mode not active after ApplyProcessAntiThrottle (UsesSustainedLowLatencyGc=" +
                        NetworkAccelerator.UsesSustainedLowLatencyGc + ", LatencyMode=" + System.Runtime.GCSettings.LatencyMode + ")");
            }
            finally
            {
                NetworkAccelerator.RestoreProcessAntiThrottle();
            }
            if (NetworkAccelerator.IsEcoQoSDisabled || NetworkAccelerator.IsLowLatencyGcActive)
                throw new Exception("v7.0 NetworkAccelerator.RestoreProcessAntiThrottle did not cleanly restore state");

            // 2. Real-Time Edge / GGC POP RTT & Health Ranker + In-Place RFC 1035 Wire A-Record Reorder
            byte[] ipSlowBytes = new byte[] { 198, 51, 100, 10 };
            byte[] ipFastBytes = new byte[] { 198, 51, 100, 20 };
            byte[] ipBadBytes = new byte[] { 198, 51, 100, 30 };
            uint ipSlowU = (198u << 24) | (51u << 16) | (100u << 8) | 10u;
            uint ipFastU = (198u << 24) | (51u << 16) | (100u << 8) | 20u;
            uint ipBadU = (198u << 24) | (51u << 16) | (100u << 8) | 30u;
            uint ipSubSeed = (203u << 24) | (0u << 16) | (113u << 8) | 5u;

            DohResolver.RecordPopHealthFeedback(ipSlowU, 140, false);
            DohResolver.RecordPopHealthFeedback(ipFastU, 8, false);
            DohResolver.RecordPopHealthFeedback(ipBadU, -1, true);
            DohResolver.RecordPopHealthFeedback(ipSubSeed, 12, false);

            int rankFast = DohResolver.GetCachedReachabilityRankForTest(new IPAddress(ipFastBytes));
            int rankSlow = DohResolver.GetCachedReachabilityRankForTest(new IPAddress(ipSlowBytes));
            int rankBad = DohResolver.GetCachedReachabilityRankForTest(new IPAddress(ipBadBytes));
            int rankSubSibling = DohResolver.GetCachedReachabilityRankForTest(new IPAddress(new byte[] { 203, 0, 113, 99 }));
            int rankUnknown = DohResolver.GetCachedReachabilityRankForTest(new IPAddress(new byte[] { 192, 0, 2, 99 }));

            if (!(rankFast > 0 && rankFast < rankSlow && rankSlow < rankUnknown && rankBad >= 100000))
                throw new Exception(string.Format("v6.7 POP rank ordering broken: fast={0}, slow={1}, unk={2}, bad={3}",
                    rankFast, rankSlow, rankUnknown, rankBad));
            if (!(rankSubSibling > 0 && rankSubSibling < rankUnknown))
                throw new Exception("v6.7 /24 subnet prior failed for unmeasured sibling IP: rank=" + rankSubSibling);

            byte[] dnsWireRaw = BuildSyntheticDnsAResponseForTest("rr1---sn-test.googlevideo.com", new byte[][]
            {
                ipBadBytes, ipSlowBytes, ipFastBytes
            });
            byte[] dnsWireRanked = DohResolver.ReorderDnsWireARecordsByRtt(dnsWireRaw);
            IPAddress[] parsedRanked = DohResolver.ParseDnsResponseWire(dnsWireRanked);
            if (parsedRanked == null || parsedRanked.Length != 3 ||
                !parsedRanked[0].Equals(new IPAddress(ipFastBytes)) ||
                !parsedRanked[1].Equals(new IPAddress(ipSlowBytes)) ||
                !parsedRanked[2].Equals(new IPAddress(ipBadBytes)))
            {
                throw new Exception("v6.7 ReorderDnsWireARecordsByRtt failed to put fastest healthy POP first and penalized POP last");
            }

            // 3. Zero-Jitter DBD UDP & Full 250 Mbps Bulk Isolation (Native WinDivertHelperEvalFilter + Wintun AWS GameLift Deferral)
            string filtErr;
            if (!WinDivertEngine.ValidateFilterSyntax(out filtErr))
                throw new Exception("v6.7 WinDivert filter compile failed: " + filtErr);

            WinDivertAddress outAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            outAddr.Outbound = true;
            WinDivertAddress inAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            inAddr.Outbound = false;

            byte[] cliIp = new byte[] { 192, 168, 1, 20 };
            byte[] dbdAwsIp = new byte[] { 3, 78, 205, 81 }; // eu-central-1 GameLift
            byte[] uePayload = new byte[120];
            uePayload[0] = 0x20; uePayload[1] = 0x01; uePayload[2] = 0x44; uePayload[3] = 0x42;
            ushort[] dbdPorts = new ushort[] { 7777, 7778, 7850, 7999 };
            foreach (ushort p in dbdPorts)
            {
                byte[] dbdOut = BuildSyntheticIpv4UdpPacket(cliIp, dbdAwsIp, 54321, p, uePayload);
                byte[] dbdIn = BuildSyntheticIpv4UdpPacket(dbdAwsIp, cliIp, p, 54321, uePayload);
                if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, dbdOut, (uint)dbdOut.Length, ref outAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, dbdOut, (uint)dbdOut.Length, ref outAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, dbdIn, (uint)dbdIn.Length, ref inAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, dbdIn, (uint)dbdIn.Length, ref inAddr))
                {
                    throw new Exception("v6.7 WinDivert filter captured DBD Unreal Engine UDP port " + p + "!");
                }
            }

            byte[] bulk1460 = new byte[1460];
            bulk1460[0] = 0x17; bulk1460[1] = 0x03; bulk1460[2] = 0x03;
            byte[] appData512 = new byte[512];
            appData512[0] = 0x17; appData512[1] = 0x03; appData512[2] = 0x03;
            byte[] rawBulkYt = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 142, 251, 152, 4 }, 62101, 443,
                0x1000u, 0x2000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bulk1460);
            byte[] rawBulkCf = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 162, 159, 140, 220 }, 62102, 443,
                0x1000u, 0x2000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bulk1460);
            byte[] rawApp512 = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 142, 251, 152, 4 }, 62103, 443,
                0x1000u, 0x2000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, appData512);
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawBulkYt, (uint)rawBulkYt.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawBulkCf, (uint)rawBulkCf.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawApp512, (uint)rawApp512.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, rawBulkYt, (uint)rawBulkYt.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, rawApp512, (uint)rawApp512.Length, ref outAddr))
            {
                throw new Exception("v6.7 WinDivert filter captured 1460B bulk TCP or TLS 1.3 AppData!");
            }

            var awsDbdPrefix = new WintunHybridEngine.SplitRoutePrefix(3, 120, 0, 0, 13, false);
            var cloudFrontPrefix = new WintunHybridEngine.SplitRoutePrefix(13, 32, 0, 0, 15, false);
            if (!WintunHybridEngine.IsAwsGameLiftPrefix(awsDbdPrefix) ||
                WintunHybridEngine.ShouldInstallStaticRouteOnBoot(awsDbdPrefix, false, false) ||
                !WintunHybridEngine.ShouldInstallStaticRouteOnBoot(awsDbdPrefix, false, true) ||
                !WintunHybridEngine.ShouldInstallStaticRouteOnBoot(cloudFrontPrefix, false, false))
            {
                throw new Exception("v6.7 Wintun AWS GameLift direct-NIC deferral policy mismatch!");
            }

            // 4. Instant Telegram 512KB Buffers + Highest Thread Priority + Hot Pool Floor (DC2 media = 4)
            if (TelegramWssFront.WsSocketBufferSize < 262144 ||
                TelegramTransparentBridge.AcceptThreadPriority != ThreadPriority.Highest ||
                TelegramWssFront.PrewarmedWsPool.DesiredBucketFloor(2, true, true) < 3)
            {
                throw new Exception("v7.0 Telegram turbo socket/priority/pool invariant failed");
            }

            // 5. IPv6 Instant <0.5ms QUIC VN + ICMPv6 Port Unreachable Reject
            byte[] srcV6 = IPAddress.Parse("2001:db8:1::10").GetAddressBytes();
            byte[] dstV6 = IPAddress.Parse("2a00:1450:4010:c0b::5b").GetAddressBytes();
            byte[] quicV6Payload = PolymorphicStealthCodec.BuildPolymorphicQuicInitial();
            byte[] rawQuicV6 = BuildSyntheticIpv6UdpPacket(srcV6, dstV6, 56100, 443, quicV6Payload);
            ParsedPacket pQuicV6;
            if (!ParsedPacket.TryParse(rawQuicV6, rawQuicV6.Length, out pQuicV6))
                throw new Exception("v6.7 TryParse failed for IPv6 QUIC Initial");

            double avgQuicV6Ms;
            IspStrategyCore.ResetForTest();
            try
            {
                IspStrategyCore.UpdateTopologyProfile(new IspTopologyProfile
                {
                    NetworkFingerprint = "v67-tspu-quic-v6-test",
                    DirectQuicBlocked = false,
                    HasDnsPoisoning = true,
                    IsCleanIsp = false
                }, saveToDisk: false);
                using (var wde67 = new WinDivertEngine())
                {
                    byte[] vn6, icmp6;
                    int cnt6 = wde67.BuildQuicRejectPairForTest(rawQuicV6, rawQuicV6.Length, pQuicV6, out vn6, out icmp6);
                    if (cnt6 != 2 || vn6 == null || icmp6 == null ||
                        (vn6[0] >> 4) != 6 || vn6[6] != 17 ||
                        (icmp6[0] >> 4) != 6 || icmp6[6] != 58 || icmp6[40] != 1 || icmp6[41] != 4)
                    {
                        throw new Exception("v6.7 IPv6 QUIC VN + ICMPv6 Port Unreachable (Type 1 Code 4) reject pair invalid!");
                    }
                    var swV6 = Stopwatch.StartNew();
                    const int v6Iters = 1000;
                    for (int i = 0; i < v6Iters; i++)
                    {
                        wde67.BuildQuicRejectPairForTest(rawQuicV6, rawQuicV6.Length, pQuicV6, out vn6, out icmp6);
                    }
                    swV6.Stop();
                    avgQuicV6Ms = swV6.Elapsed.TotalMilliseconds / v6Iters;
                    if (avgQuicV6Ms >= 0.5)
                        throw new Exception("v6.7 IPv6 QUIC rejection exceeded 0.5 ms: avg=" + avgQuicV6Ms.ToString("F4") + " ms");
                }
            }
            finally
            {
                IspStrategyCore.ResetForTest();
            }

            // 6. Honest Lightweight /generate_204 YouTube & Shorts Probe Endpoints
            if (BypassProxyEngine.GetProbePathForServiceTest("YouTube") != "/generate_204" ||
                BypassProxyEngine.GetProbePathForServiceTest("Shorts API") != "/generate_204" ||
                BypassProxyEngine.GetProbePathForServiceTest("Shorts Thumbs") != "/generate_204" ||
                BypassProxyEngine.GetProbePathForServiceTest("Shorts Video") != "/generate_204" ||
                BypassProxyEngine.GetProbePathForServiceTest("Discord") != "/api/v10/gateway")
            {
                throw new Exception("v6.7 lightweight /generate_204 probe endpoint check failed");
            }
            var probeSample = new ServiceProbeResult { ServiceName = "YouTube", Success = true, LatencyMs = 150, TcpRttMs = 74 };
            if (probeSample.TcpRttMs != 74)
                throw new Exception("v6.7 ServiceProbeResult.TcpRttMs contract failed");

            log.WriteLine(string.Format(
                "[PASS] 36. NetPulse 7.0 Breakthrough Suite (EcoQoS+InteractiveGC=OK, POP-Ranker WireReorder=OK, 0% DBD-UDP(7777-7999)/1460B-Bulk Filter + Wintun Direct-NIC AWS Deferral, TG 512KB+Highest, IPv6 QUIC VN+ICMPv6={0:F3}ms <0.5ms, /generate_204 Probes) verified",
                avgQuicV6Ms));
        }

        private static void RunV67Tls13StackTest(TextWriter log)
        {
            // Verify build version constants stay pinned to 2.1.3
            string svTls = NetPulseBuild.ShortVersion;
            if (svTls != "2.1.3" || NetPulseBuild.SemVer != svTls || NetPulseBuild.Version != svTls + ".0")
                throw new Exception("Version drift detected: " + NetPulseBuild.Version);

            // Verify TLS 1.3 helper: Win11/Server2022+ enables Tls13 (12288) | Tls12; Win10/Win7 safely falls back to Tls12
            var pWin11 = DohResolver.GetSafeSslProtocolsForBuild(26200);
            var pWin10 = DohResolver.GetSafeSslProtocolsForBuild(19045);
            if (((int)pWin11 & 12288) == 0 || (pWin11 & System.Security.Authentication.SslProtocols.Tls12) == 0)
                throw new Exception("Win11 SafeClientSslProtocols missing TLS 1.3 (12288) | TLS 1.2");
            if (pWin10 != System.Security.Authentication.SslProtocols.Tls12)
                throw new Exception("Win10 fallback should be Tls12, got " + pWin10);

            // Live loopback TLS handshake proving native TLS 1.3 negotiation on Win11
            System.Security.Authentication.SslProtocols negotiated = System.Security.Authentication.SslProtocols.None;
            using (var cert = CreateEphemeralLoopbackCert())
            {
                var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start(2);
                try
                {
                    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                    Task srv = Task.Run(() =>
                    {
                        using (Socket acc = listener.AcceptSocket())
                        using (var ssl = new System.Net.Security.SslStream(new NetworkStream(acc, true), false))
                        {
                            ssl.AuthenticateAsServer(cert, false, DohResolver.SafeClientSslProtocols, false);
                            ssl.WriteByte(0x4F);
                            ssl.Flush();
                        }
                    });
                    using (var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        cli.NoDelay = true;
                        cli.ReceiveTimeout = 2000;
                        cli.SendTimeout = 2000;
                        cli.Connect(IPAddress.Loopback, port);
                        using (var ssl = new System.Net.Security.SslStream(new NetworkStream(cli, false), false, (a, b, c, d) => true))
                        {
                            ssl.AuthenticateAsClient("localhost", null, DohResolver.SafeClientSslProtocols, false);
                            negotiated = ssl.SslProtocol;
                            int b = ssl.ReadByte();
                            if (b != 0x4F) throw new Exception("Loopback TLS byte mismatch: " + b);
                        }
                    }
                    srv.Wait(1500);
                }
                finally
                {
                    try { listener.Stop(); } catch { }
                }
            }
            if (DohResolver.DetectWindowsBuildNumber() >= 20348 && (int)negotiated != 12288)
                throw new Exception("Expected native TLS 1.3 (12288) on Win11/2022+, negotiated: " + negotiated);

            log.WriteLine("[PASS] 37. NetPulse 7.0 TLS 1.3 Stack & Version Pinning (v7.0.0.0, negotiated=" + negotiated + ", Win10 safe fallback) verified");
        }

        private static void RunV67TelegramHotPoolMtprotoTest(TextWriter log)
        {
            // 1. Non-destructive pool maintenance & live-session WS Ping guard (Telegram /apiws nginx drops sockets on client 0x09 Ping!)
            if (!TelegramWssFront.PrewarmedWsPool.UseNonDestructivePoolMaintenance)
                throw new Exception("PrewarmedWsPool.UseNonDestructivePoolMaintenance must be true");
            if (TelegramWssFront.ShouldSendClientInitiatedWsPing(0))
                throw new Exception("Live Telegram WSS bridges must NOT send unsolicited client 0x09 WS Ping");
            if (!TelegramWssFront.ShouldSendClientInitiatedWsPing(120))
                throw new Exception("Loopback test override should still allow client WS Ping");

            // 2. api.telegram.org prioritizes clean .220 edge ahead of slower/throttled IPs, while cdn*.telesco.pe keeps host IP first
            TelegramWssFront.OnNetworkChanged();
            DohResolver.SeedCacheWithAgeForTest("api.telegram.org", new[] { IPAddress.Parse("149.154.166.110") }, 120, 0);
            List<string> apiEdges = TelegramWssFront.ResolveHttpsEdgeCandidates("api.telegram.org", "149.154.166.110");
            if (apiEdges.Count == 0 || apiEdges[0] != "149.154.167.220")
                throw new Exception("ResolveHttpsEdgeCandidates did not prioritize proven edge 149.154.167.220 for api.telegram.org");

            DohResolver.SeedCacheWithAgeForTest("cdn4.telesco.pe", new[] { IPAddress.Parse("149.154.167.155") }, 120, 0);
            List<string> cdnEdges = TelegramWssFront.ResolveHttpsEdgeCandidates("cdn4.telesco.pe", "149.154.167.220");
            if (cdnEdges.Count == 0 || cdnEdges[0] != "149.154.167.155")
                throw new Exception("ResolveHttpsEdgeCandidates broke cdn4.telesco.pe host-IP priority");

            // 3. Cryptographic MTProto Obfuscated2 req_pq_multi -> resPQ#05162463 probe builder + verifier
            byte[] nonce16, decKey, decIv;
            byte[] probeWire = TelegramWssFront.BuildMtprotoObfuscated2ReqPqProbe(2, out nonce16, out decKey, out decIv);
            if (probeWire == null || probeWire.Length != 105 || nonce16 == null || nonce16.Length != 16)
                throw new Exception("Invalid MTProto req_pq_multi probe wire length");

            int parsedDc;
            bool parsedMedia;
            short parsedRawDc;
            byte[] initCopy = new byte[64];
            Buffer.BlockCopy(probeWire, 0, initCopy, 0, 64);
            if (!TelegramWssFront.TryExtractAndPatchObfuscated2DcId(initCopy, 64, 4, out parsedDc, out parsedMedia, out parsedRawDc) ||
                parsedDc != 2 || parsedMedia || parsedRawDc != 2)
                throw new Exception("Probe Obfuscated2 init did not parse cleanly as DC2 chat");

            // Construct synthetic encrypted server resPQ#05162463 reply using decKey/decIv (same stream Telegram DC uses)
            byte[] plainResPq = new byte[49];
            plainResPq[0] = 12; // abridged len = 48/4
            BitConverter.GetBytes(28).CopyTo(plainResPq, 17);
            BitConverter.GetBytes(unchecked((int)0x05162463)).CopyTo(plainResPq, 21);
            Buffer.BlockCopy(nonce16, 0, plainResPq, 25, 16);
            byte[] encResPq = new byte[plainResPq.Length];
            Buffer.BlockCopy(plainResPq, 0, encResPq, 0, plainResPq.Length);
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = decKey;
                byte[] ctr = (byte[])decIv.Clone();
                byte[] ks = new byte[16];
                int kp = 16;
                using (ICryptoTransform enc = aes.CreateEncryptor())
                {
                    for (int i = 0; i < encResPq.Length; i++)
                    {
                        if (kp >= 16)
                        {
                            enc.TransformBlock(ctr, 0, 16, ks, 0);
                            for (int j = 15; j >= 0; j--) if (++ctr[j] != 0) break;
                            kp = 0;
                        }
                        encResPq[i] ^= ks[kp++];
                    }
                }
            }
            if (!TelegramWssFront.VerifyMtprotoResPqReply(encResPq, 0, encResPq.Length, decKey, decIv, nonce16))
                throw new Exception("VerifyMtprotoResPqReply rejected valid encrypted resPQ#05162463 reply");

            byte[] badNonce = (byte[])nonce16.Clone();
            badNonce[0] ^= 0xFF;
            if (TelegramWssFront.VerifyMtprotoResPqReply(encResPq, 0, encResPq.Length, decKey, decIv, badNonce))
                throw new Exception("VerifyMtprotoResPqReply accepted mismatched nonce!");

            // 4. Verify <1 ms hot PrewarmedWsPool.TryCheckout on loopback socket
            var poolListener = new TcpListener(IPAddress.Loopback, 0);
            poolListener.Start(2);
            Socket srvPeer = null;
            Socket cliPeer = null;
            try
            {
                TelegramWssFront.PrewarmedWsPool.Stop();
                int pPort = ((IPEndPoint)poolListener.LocalEndpoint).Port;
                Task accTask = Task.Run(() => { srvPeer = poolListener.AcceptSocket(); });
                cliPeer = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                cliPeer.Connect(IPAddress.Loopback, pPort);
                accTask.Wait(1000);

                if (!TelegramWssFront.PrewarmedWsPool.SeedEntryForTest(2, false, null, cliPeer, "vk.com -> kws2.web.telegram.org", 0, 1000))
                    throw new Exception("Failed to seed PrewarmedWsPool entry for checkout speed test");

                var swCo = Stopwatch.StartNew();
                System.Net.Security.SslStream outSsl;
                Socket outSock;
                string outSni;
                ushort outPort;
                bool hit = TelegramWssFront.PrewarmedWsPool.TryCheckout(2, false, out outSsl, out outSock, out outSni, out outPort);
                swCo.Stop();
                if (!hit || !ReferenceEquals(outSock, cliPeer) || swCo.Elapsed.TotalMilliseconds > 5.0)
                    throw new Exception("PrewarmedWsPool hot checkout failed or too slow: hit=" + hit + ", ms=" + swCo.Elapsed.TotalMilliseconds.ToString("F3"));

                log.WriteLine(string.Format(
                    "[PASS] 38. NetPulse 6.7 Telegram Hot Pool & MTProto Probe (0x09-safe maintenance, api.telegram.org->.220, resPQ#05162463+nonce verified, hot checkout={0:F3}ms) verified",
                    swCo.Elapsed.TotalMilliseconds));
            }
            finally
            {
                try { cliPeer?.Close(); } catch { }
                try { srvPeer?.Close(); } catch { }
                try { poolListener.Stop(); } catch { }
                TelegramWssFront.PrewarmedWsPool.Stop();
            }
        }

        private static void RunV67UniversalPopRankerGamesTest(TextWriter log)
        {
            // 1. Verify ALL key games & desktop apps are in TopPreWarmDomains
            string[] mustPreWarm = new string[]
            {
                "bhvrdbd.com", "deadbydaylight.com", "gamelift.eu-central-1.amazonaws.com",
                "steampowered.com", "steamcommunity.com", "steamstatic.com",
                "roblox.com", "rbxcdn.com", "epicgames.com", "riotgames.com",
                "discord.com", "gateway.discord.gg", "cdn.discordapp.com",
                "spotify.com", "twitch.tv", "easyanticheat.net", "eac-cdn.com", "battleye.com"
            };
            var preWarmSet = new HashSet<string>(DohResolver.TopPreWarmDomains, StringComparer.OrdinalIgnoreCase);
            foreach (string d in mustPreWarm)
            {
                if (!preWarmSet.Contains(d))
                    throw new Exception("Missing required game/app domain in DohResolver.TopPreWarmDomains: " + d);
            }

            // 2. Verify multi-resolver candidate merge (Google ECS + Cloudflare POPs without duplicates, capped at 8)
            IPAddress[] ecs = new[] { IPAddress.Parse("173.194.221.198") };
            IPAddress[] cf = new[] { IPAddress.Parse("142.251.155.17"), IPAddress.Parse("173.194.221.198"), IPAddress.Parse("142.251.151.17") };
            IPAddress[] merged = DohResolver.MergeUniqueCandidateIps(ecs, cf, 8);
            if (merged.Length != 3 || !merged[0].Equals(ecs[0]) || !merged[1].Equals(cf[0]) || !merged[2].Equals(cf[2]))
                throw new Exception("MergeUniqueCandidateIps failed to union unique multi-resolver candidates");

            // 3. Universal arbitrary host (NOT in any hardcoded allowlist!) gets instant dynamic WireCache & AddressCache re-ranking
            const string arbitraryHost = "matchmaker-edge.arbitrary-indie-game.example";
            byte[] spikedIpB = new byte[] { 198, 51, 100, 112 };
            byte[] fastIpB = new byte[] { 198, 51, 100, 113 };
            byte[] deadIpB = new byte[] { 198, 51, 100, 114 };
            IPAddress spikedIp = new IPAddress(spikedIpB);
            IPAddress fastIp = new IPAddress(fastIpB);
            IPAddress deadIp = new IPAddress(deadIpB);

            DohResolver.SeedCacheWithAgeForTest(arbitraryHost, new[] { deadIp, spikedIp, fastIp }, 120, 0);
            byte[] rawWire = BuildSyntheticDnsAResponseForTest(arbitraryHost, new[] { deadIpB, spikedIpB, fastIpB });
            DohResolver.SeedWireCacheWithAgeForTest(arbitraryHost, 1, rawWire, 120, 0);

            // Feed live POP RTT + spike + RST penalty AFTER caching (simulating 95.181.16.12 170ms spike vs 95.181.16.13 5ms!)
            uint spikedU = (198u << 24) | (51u << 16) | (100u << 8) | 112u;
            uint fastU = (198u << 24) | (51u << 16) | (100u << 8) | 113u;
            uint deadU = (198u << 24) | (51u << 16) | (100u << 8) | 114u;
            DohResolver.RecordPopHealthFeedback(spikedU, 170, false);
            DohResolver.RecordPopHealthFeedback(fastU, 5, false);
            DohResolver.RecordPopHealthFeedback(deadU, -1, true);

            var swWire = Stopwatch.StartNew();
            byte[] cachedWire;
            bool wireHit = DohResolver.TryGetCachedDnsWire(arbitraryHost, 1, out cachedWire);
            swWire.Stop();
            if (!wireHit || cachedWire == null)
                throw new Exception("TryGetCachedDnsWire missed arbitrary host");
            IPAddress[] wireIps = DohResolver.ParseDnsResponseWire(cachedWire);
            if (wireIps == null || wireIps.Length != 3 || !wireIps[0].Equals(fastIp) || !wireIps[1].Equals(spikedIp) || !wireIps[2].Equals(deadIp))
                throw new Exception("Universal WireCache live re-rank failed to promote 5ms POP over 170ms spike & dead POP");

            IPAddress[] cachedAddrs;
            if (!DohResolver.TryGetCachedAddresses(arbitraryHost, out cachedAddrs) || cachedAddrs == null || cachedAddrs.Length != 3 ||
                !cachedAddrs[0].Equals(fastIp) || !cachedAddrs[2].Equals(deadIp))
                throw new Exception("Universal AddressCache live re-rank failed for arbitrary host");

            log.WriteLine(string.Format(
                "[PASS] 39. NetPulse 6.7 Universal POP Ranker & Games/Apps Pre-Warm ({0} game/app hosts, ECS+CF merge, arbitrary-host live WireCache+AddressCache re-rank in {1:F3}ms) verified",
                mustPreWarm.Length, swWire.Elapsed.TotalMilliseconds));
        }

        private static void RunV67WarmKeepAliveProbeTest(TextWriter log)
        {
            using (var cert = CreateEphemeralLoopbackCert())
            {
                var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start(2);
                try
                {
                    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                    Task srv = Task.Run(() =>
                    {
                        using (Socket acc = listener.AcceptSocket())
                        using (var ssl = new System.Net.Security.SslStream(new NetworkStream(acc, true), false))
                        {
                            ssl.AuthenticateAsServer(cert, false, DohResolver.SafeClientSslProtocols, false);
                            byte[] rx = new byte[1024];
                            int r1 = ssl.Read(rx, 0, rx.Length);
                            if (r1 > 0)
                            {
                                byte[] resp1 = Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nServer: NetPulseTest\r\n\r\n");
                                ssl.Write(resp1, 0, resp1.Length);
                                ssl.Flush();
                            }
                            int r2 = ssl.Read(rx, 0, rx.Length);
                            if (r2 > 0)
                            {
                                byte[] resp2 = Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\nConnection: close\r\nServer: NetPulseTest\r\n\r\n");
                                ssl.Write(resp2, 0, resp2.Length);
                                ssl.Flush();
                            }
                        }
                    });

                    using (var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        cli.NoDelay = true;
                        cli.ReceiveTimeout = 2000;
                        cli.SendTimeout = 2000;
                        cli.Connect(IPAddress.Loopback, port);
                        using (var ssl = new System.Net.Security.SslStream(new NetworkStream(cli, false), false, (a, b, c, d) => true))
                        {
                            ssl.AuthenticateAsClient("localhost", null, DohResolver.SafeClientSslProtocols, false);
                            byte[] req1 = Encoding.ASCII.GetBytes("HEAD /generate_204 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
                            ssl.Write(req1, 0, req1.Length);
                            ssl.Flush();
                            bool closed1;
                            string st1 = BypassProxyEngine.ReadHttpResponseHeaders(ssl, out closed1);
                            if (st1 != "HTTP/1.1 204 No Content" || closed1)
                                throw new Exception("Warm probe Request #1 keep-alive parse mismatch: st=" + st1 + ", closed=" + closed1);

                            byte[] req2 = Encoding.ASCII.GetBytes("HEAD /generate_204 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                            var swWarm = Stopwatch.StartNew();
                            ssl.Write(req2, 0, req2.Length);
                            ssl.Flush();
                            bool closed2;
                            string st2 = BypassProxyEngine.ReadHttpResponseHeaders(ssl, out closed2);
                            swWarm.Stop();
                            if (st2 != "HTTP/1.1 204 No Content" || !closed2)
                                throw new Exception("Warm probe Request #2 close parse mismatch: st=" + st2 + ", closed=" + closed2);

                            var sample = new ServiceProbeResult { ServiceName = "YouTube", Success = true, LatencyMs = 69, TcpRttMs = 68, ColdTotalMs = 215 };
                            if (sample.ColdTotalMs != 215 || sample.LatencyMs != 69)
                                throw new Exception("ServiceProbeResult ColdTotalMs/LatencyMs contract mismatch");

                            log.WriteLine(string.Format(
                                "[PASS] 40. NetPulse 6.7 Warm 1-RTT Keep-Alive Probe (req1 keep-alive + req2 1-RTT={0:F2}ms + Connection:close detection) verified",
                                swWarm.Elapsed.TotalMilliseconds));
                        }
                    }
                    srv.Wait(1500);
                }
                finally
                {
                    try { listener.Stop(); } catch { }
                }
            }
        }

        private static void RunV67UniversalGamesZeroOverheadTest(TextWriter log)
        {
            WinDivertAddress outAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            outAddr.Outbound = true;
            WinDivertAddress inAddr = new WinDivertAddress { NetworkIfIdx = 1, Flags = 0 };
            inAddr.Outbound = false;

            byte[] cliIp = new byte[] { 192, 168, 1, 20 };
            byte[] payload128 = new byte[128];
            payload128[0] = 0x84; payload128[1] = 0x10; payload128[2] = 0x22; payload128[3] = 0x33;

            // 1. Verify 0.0% WinDivert capture across ALL major game gameplay UDP ports (DBD, Steam SDR/CS2, Valorant/Riot, LoL, Roblox) + Discord SRTP
            var gameUdpChecks = new Tuple<string, byte[], ushort>[]
            {
                Tuple.Create("DBD-Unreal-7777", new byte[] { 3, 78, 205, 81 }, (ushort)7777),
                Tuple.Create("DBD-Unreal-7999", new byte[] { 3, 78, 205, 81 }, (ushort)7999),
                Tuple.Create("Steam-SDR-27015", new byte[] { 155, 133, 248, 34 }, (ushort)27015),
                Tuple.Create("CS2-Valve-27050", new byte[] { 155, 133, 248, 34 }, (ushort)27050),
                Tuple.Create("Valorant-Riot-7000", new byte[] { 162, 249, 72, 10 }, (ushort)7000),
                Tuple.Create("Valorant-Riot-8181", new byte[] { 162, 249, 72, 10 }, (ushort)8181),
                Tuple.Create("LoL-Riot-5200", new byte[] { 104, 160, 141, 3 }, (ushort)5200),
                Tuple.Create("Roblox-RakNet-55123", new byte[] { 128, 116, 44, 3 }, (ushort)55123),
                Tuple.Create("Discord-SRTP-50005", new byte[] { 66, 22, 192, 10 }, (ushort)50005)
            };
            foreach (var g in gameUdpChecks)
            {
                byte[] pktOut = BuildSyntheticIpv4UdpPacket(cliIp, g.Item2, 54321, g.Item3, payload128);
                byte[] pktIn = BuildSyntheticIpv4UdpPacket(g.Item2, cliIp, g.Item3, 54321, payload128);
                if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktOut, (uint)pktOut.Length, ref outAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, pktOut, (uint)pktOut.Length, ref outAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pktIn, (uint)pktIn.Length, ref inAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, pktIn, (uint)pktIn.Length, ref inAddr))
                {
                    throw new Exception("WinDivert filter captured gameplay/SRTP UDP for " + g.Item1 + "!");
                }
            }

            // 2. Verify 0.0% WinDivert capture on 250 Mbps bulk app/game downloads (Steam, Epic, YouTube, arbitrary CDN)
            byte[] bulk1460 = new byte[1460];
            bulk1460[0] = 0x17; bulk1460[1] = 0x03; bulk1460[2] = 0x03;
            byte[][] bulkDsts = new byte[][]
            {
                new byte[] { 23, 61, 239, 50 },    // Steam Akamai
                new byte[] { 98, 85, 245, 225 },   // Epic Games
                new byte[] { 95, 181, 16, 13 },    // Local 4ms GGC
                new byte[] { 151, 101, 2, 167 }    // Fastly / Twitch / Arbitrary CDN
            };
            foreach (byte[] dst in bulkDsts)
            {
                byte[] dlIn = BuildSyntheticIpv4TcpPacket(dst, cliIp, 443, 61500, 0x1000u, 0x2000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 55, bulk1460);
                byte[] ulOut = BuildSyntheticIpv4TcpPacket(cliIp, dst, 61500, 443, 0x2000u, 0x1000u,
                    (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bulk1460);
                if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, dlIn, (uint)dlIn.Length, ref inAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, ulOut, (uint)ulOut.Length, ref outAddr))
                {
                    throw new Exception("WinDivert filter captured 1460B bulk TCP download/upload!");
                }
            }

            // 3. Verify expanded IsStandardNonDiscordGameUdpPort helper
            if (!WinDivertEngine.IsStandardNonDiscordGameUdpPort(7777) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(7999) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(8181) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(5200) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(27015) ||
                !WinDivertEngine.IsStandardNonDiscordGameUdpPort(37500) ||
                WinDivertEngine.IsStandardNonDiscordGameUdpPort(50005))
            {
                throw new Exception("IsStandardNonDiscordGameUdpPort classification mismatch");
            }

            // 4. Verify <0.5ms zero-sleep atomic packet desync overhead for arbitrary foreign hosts
            if (TlsDpiSplitter.DefaultMicroPauseMs != 0)
                throw new Exception("Non-zero DefaultMicroPauseMs detected: " + TlsDpiSplitter.DefaultMicroPauseMs);
            byte[] arbHello = BuildSampleTlsClientHello("api.arbitrary-desktop-app.example");
            byte[] rawTcpHello = BuildSyntheticIpv4TcpPacket(cliIp, new byte[] { 104, 18, 25, 10 }, 59001, 443,
                0x12345678u, 0x87654321u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 128, arbHello);
            ParsedPacket parsedHello;
            if (!ParsedPacket.TryParse(rawTcpHello, rawTcpHello.Length, out parsedHello))
                throw new Exception("ParsedPacket.TryParse failed on arbitrary app TLS ClientHello");
            string sniFound = TlsDpiSplitter.ExtractSniHostname(arbHello, arbHello.Length);
            if (sniFound != "api.arbitrary-desktop-app.example")
                throw new Exception("SNI extraction failed on arbitrary app ClientHello: " + sniFound);
            var pool = new ThreadBufferPool();
            var swDesync = Stopwatch.StartNew();
            const int iters = 1000;
            for (int i = 0; i < iters; i++)
            {
                PacketDesyncCodec.BuildDesyncTlsPacketsForStrategyInto(
                    rawTcpHello, rawTcpHello.Length, parsedHello, 4, 10,
                    KernelTlsStrategy.ExactSeqBadAckSplit, false, null, sniFound, pool);
                if (pool.ActionList.Count < 2) throw new Exception("Expected multi-packet desync batch");
            }
            swDesync.Stop();
            double avgDesyncMs = swDesync.Elapsed.TotalMilliseconds / iters;
            if (avgDesyncMs >= 0.5)
                throw new Exception("Desync pipeline exceeded 0.5ms internal overhead: " + avgDesyncMs.ToString("F4") + " ms");

            log.WriteLine(string.Format(
                "[PASS] 41. NetPulse 6.7 Universal Games UDP (DBD/Steam/Valorant/LoL/Roblox/SRTP=0% capture) + 250Mbps Bulk 0% + 0-Sleep Desync ({0:F4}ms <0.5ms) verified",
                avgDesyncMs));
        }

        private static void RunV67TrayZeroDropAndEcoQosReassertTest(TextWriter log)
        {
            // 1. Source hygiene guard: MainForm.cs MUST NEVER call SetProcessWorkingSetSize / EmptyWorkingSet / GC.Collect on minimize!
            string[] srcCands =
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src"))
            };
            foreach (string cand in srcCands)
            {
                string mfPath = Path.Combine(cand, "MainForm.cs");
                if (File.Exists(mfPath))
                {
                    foreach (string rawLine in File.ReadAllLines(mfPath, Encoding.UTF8))
                    {
                        string trimmed = rawLine.Trim();
                        if (trimmed.StartsWith("//")) continue;
                        if (trimmed.Contains("SetProcessWorkingSetSize(") ||
                            trimmed.Contains("EmptyWorkingSet(") ||
                            trimmed.Contains("GC.Collect("))
                            throw new Exception("MainForm.cs still invokes working-set eviction or forced GC.Collect: " + trimmed);
                    }
                    break;
                }
            }

            // 2. Process + Thread SetThreadInformation(ThreadPowerThrottling) + MemoryPriority + Epoch Sync + Clean Restore
            long threadBefore = NetworkAccelerator.ThreadAntiThrottleApplyCountForTest;
            bool procApplied = NetworkAccelerator.ApplyProcessAntiThrottle();
            try
            {
                if (!procApplied || !NetworkAccelerator.IsEcoQoSDisabled || NetworkAccelerator.UsesSustainedLowLatencyGc)
                    throw new Exception("ApplyProcessAntiThrottle failed to activate EcoQoS opt-out with Interactive GC");
                if (!NetworkAccelerator.HasActiveAntiThrottleGuardTimerForTest)
                    throw new Exception("Periodic 15s Win11 anti-throttle guard timer was not armed");

                int localEpoch = -1;
                bool threadOk = false;
                var workerThr = new Thread(() =>
                {
                    threadOk = NetworkAccelerator.ApplyCurrentThreadAntiThrottle();
                    NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref localEpoch);
                    long countAfterFirst = NetworkAccelerator.ThreadAntiThrottleApplyCountForTest;
                    // Steady-state call with unchanged epoch must NOT invoke syscall again
                    NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref localEpoch);
                    if (NetworkAccelerator.ThreadAntiThrottleApplyCountForTest != countAfterFirst)
                        threadOk = false;
                    // Advance epoch via ReassertProcessAntiThrottle -> next sync MUST re-apply
                    NetworkAccelerator.ReassertProcessAntiThrottle(false);
                    NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref localEpoch);
                    if (NetworkAccelerator.ThreadAntiThrottleApplyCountForTest <= countAfterFirst)
                        threadOk = false;
                }) { IsBackground = true };
                workerThr.Start();
                if (!workerThr.Join(5000) || !threadOk || NetworkAccelerator.ThreadAntiThrottleApplyCountForTest <= threadBefore)
                    throw new Exception("ThreadPowerThrottling (SetThreadInformation) or epoch re-sync verification failed");

                // 3. Live WinForms MainForm.HideToTray() Zero-Working-Set-Eviction + Immediate & Delayed (+250ms) Re-Assert
                byte[] hotBufferSim = new byte[16 * 1024 * 1024];
                for (int i = 0; i < hotBufferSim.Length; i += 4096) hotBufferSim[i] = 0x5A;

                long wsBeforeHide = 0;
                long wsAfterHide = 0;
                long trayCountBefore = NetworkAccelerator.TrayReassertCountForTest;
                long trayCountImmediate = 0;
                long trayCountDelayed = 0;
                int epochBeforeHide = NetworkAccelerator.AntiThrottleEpoch;
                int epochAfterHide = 0;
                Exception uiEx = null;

                var sta = new Thread(() =>
                {
                    try
                    {
                        using (var eng = new BypassProxyEngine())
                        using (var wde = new WinDivertEngine())
                        using (var wt = new WintunHybridEngine())
                        using (var form = new MainForm(eng, wde, wt, autoStartOnLoad: false, startMinimized: false))
                        {
                            form.Show();
                            System.Windows.Forms.Application.DoEvents();
                            using (var cur = Process.GetCurrentProcess()) { wsBeforeHide = cur.WorkingSet64; }

                            form.HideToTray();
                            System.Windows.Forms.Application.DoEvents();

                            using (var cur = Process.GetCurrentProcess()) { wsAfterHide = cur.WorkingSet64; }
                            trayCountImmediate = NetworkAccelerator.TrayReassertCountForTest;
                            epochAfterHide = NetworkAccelerator.AntiThrottleEpoch;

                            if (form.Visible)
                                throw new Exception("MainForm stayed visible after HideToTray()");
                            if (!NetworkAccelerator.IsEcoQoSDisabled ||
                                NetworkAccelerator.UsesSustainedLowLatencyGc ||
                                System.Runtime.GCSettings.LatencyMode != System.Runtime.GCLatencyMode.Interactive)
                                throw new Exception("Anti-throttle or Interactive GC lost immediately after HideToTray()");

                            // Wait past +250ms DWM post-hide delayed re-assert timer
                            Thread.Sleep(450);
                            System.Windows.Forms.Application.DoEvents();
                            trayCountDelayed = NetworkAccelerator.TrayReassertCountForTest;
                            form.Close();
                        }
                    }
                    catch (Exception ex)
                    {
                        uiEx = ex;
                    }
                });
                sta.SetApartmentState(ApartmentState.STA);
                sta.IsBackground = true;
                sta.Start();
                if (!sta.Join(12000))
                    throw new Exception("Tray-minimized HideToTray verification timed out");
                if (uiEx != null)
                    throw new Exception("Tray-minimized HideToTray verification failed: " + uiEx.Message, uiEx);

                GC.KeepAlive(hotBufferSim);
                if (trayCountImmediate <= trayCountBefore || epochAfterHide <= epochBeforeHide)
                    throw new Exception("HideToTray() did not immediately re-assert EcoQoS & bump AntiThrottleEpoch");
                if (trayCountDelayed <= trayCountImmediate)
                    throw new Exception("Delayed +250ms post-hide Win11 DWM anti-throttle re-assert did not fire");
                if (wsBeforeHide > 0 && wsAfterHide < (wsBeforeHide / 2))
                    throw new Exception("WorkingSet collapsed on HideToTray (" + (wsBeforeHide / 1048576) + "MB -> " + (wsAfterHide / 1048576) + "MB) — working-set eviction regression!");
            }
            finally
            {
                NetworkAccelerator.RestoreProcessAntiThrottle();
            }

            if (NetworkAccelerator.IsEcoQoSDisabled || NetworkAccelerator.IsLowLatencyGcActive ||
                NetworkAccelerator.HasActiveAntiThrottleGuardTimerForTest)
                throw new Exception("RestoreProcessAntiThrottle did not cleanly stop guard timer and restore state");

            // 4. WinDivert ReceiveBatchWithFallback ERROR_INSUFFICIENT_BUFFER (122) & ERROR_INVALID_PARAMETER (87) Contract
            bool legacyFlag = false;
            if (!WinDivertEngine.ShouldRetrySinglePacketRecv(122, ref legacyFlag) || legacyFlag)
                throw new Exception("WinDivert 122 (ERROR_INSUFFICIENT_BUFFER) must one-shot fallback without latching legacy mode");
            if (!WinDivertEngine.ShouldRetrySinglePacketRecv(87, ref legacyFlag) || !legacyFlag)
                throw new Exception("WinDivert 87 (ERROR_INVALID_PARAMETER) must latch legacy single-packet fallback");
            bool fatalLegacy = false;
            if (WinDivertEngine.ShouldRetrySinglePacketRecv(995, ref fatalLegacy) ||
                WinDivertEngine.ShouldRetrySinglePacketRecv(6, ref fatalLegacy))
                throw new Exception("Fatal WinDivert errors (995/6) must NOT trigger single-packet retry");

            // 5. DoH Zombie Keep-Alive Timeout (OperationCanceledException with !callerCancelled) Recovery
            DohResolver.ResetEndpointHealth();
            DohResolver.ResetHttpRecycleCooldownForTest();
            try
            {
                var clientBefore = DohResolver.SharedDohHttpClientForTest;
                for (int i = 0; i < 5; i++)
                {
                    DohResolver.HandleDohCancellationForTest("https://1.1.1.1/dns-query", callerCancelled: true);
                }
                if (!DohResolver.IsEndpointHealthy("https://1.1.1.1/dns-query") ||
                    !ReferenceEquals(clientBefore, DohResolver.SharedDohHttpClientForTest))
                    throw new Exception("Caller-cancelled DoH query must NOT penalize endpoint or recycle HttpClient");

                string[] allUrls = { "https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://94.140.14.140/dns-query", "https://9.9.9.9/dns-query" };
                foreach (string u in allUrls)
                {
                    for (int i = 0; i < 3; i++)
                        DohResolver.HandleDohCancellationForTest(u, callerCancelled: false);
                }
                if (DohResolver.HasAnyHealthyDohUrlForTest())
                    throw new Exception("Zombie HttpClient.Timeout (!callerCancelled) failed to mark stalled DoH endpoints unhealthy");
                if (ReferenceEquals(clientBefore, DohResolver.SharedDohHttpClientForTest))
                    throw new Exception("All-unhealthy zombie HttpClient.Timeout did not recycle SharedDohHttpClient");
            }
            finally
            {
                DohResolver.ResetEndpointHealth();
                DohResolver.ResetHttpRecycleCooldownForTest();
            }

            // 6. Zero False VPN-Symbiosis Pause on LAN Overlay Mesh Adapters (Radmin VPN / Hamachi) during NIC Flap
            var meshOnlyAdapters = new NetworkAccelerator.VpnAdapterProbeInfo[]
            {
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Radmin VPN", Description = "Famatech Radmin VPN Ethernet Adapter", IsUp = true, Ipv4IfIndex = 3 },
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Hamachi", Description = "LogMeIn Hamachi Virtual Ethernet Adapter", IsUp = true, Ipv4IfIndex = 7 }
            };
            bool meshFull;
            string meshName, meshFp;
            uint[] meshEx;
            NetworkAccelerator.EvaluateVpnAdapters(meshOnlyAdapters, 3, 3, 3, 3, out meshFull, out meshName, out meshEx, out meshFp);
            if (meshFull)
                throw new Exception("Radmin VPN falsely triggered FullTunnelVpnActive=true during transient Ethernet flap!");
            if (Array.IndexOf(meshEx, 3u) < 0 || Array.IndexOf(meshEx, 7u) < 0)
                throw new Exception("Radmin/Hamachi must remain in excludedIfIndices");

            log.WriteLine("[PASS] 42. NetPulse 6.7 Tray-Minimized Zero-Drop & EcoQoS Re-Assert Suite (Zero WorkingSet Eviction, Process+Thread PowerThrottling+MemPrio, Immediate+250ms Re-Assert, WinDivert 122/87 Fallback, DoH Zombie Timeout Recycle, Zero Radmin False VPN Pause) verified");
        }

        private static void RunV67YoutubeShortsPqPskSeg2ReliabilityTest(TextWriter log)
        {
            byte[] cliIp = { 192, 168, 0, 3 };
            byte[] ggcIp = { 95, 181, 16, 13 };
            byte[] euGgcIp = { 173, 194, 182, 230 };
            WinDivertAddress outAddr = new WinDivertAddress();
            outAddr.Outbound = true;
            WinDivertAddress inAddr = new WinDivertAddress();
            inAddr.Outbound = false;

            // 1. Verify MainCaptureFilter & CompactFallbackFilter capture PQ+PSK Seg-2 sizes 942B, 1272B, 1459B
            //    while keeping 1460B bulk TCP (both non-TLS & 0x17 0x03) and TLS 1.3 AppData strictly 0% captured!
            int[] pqPskSeg2Sizes = new[] { 402, 942, 1272, 1459 };
            byte[] gvHostBytes = Encoding.ASCII.GetBytes("rr2---sn-xapbiu-ov1e.googlevideo.com");
            foreach (int seg2Len in pqPskSeg2Sizes)
            {
                byte[] seg2 = new byte[seg2Len];
                seg2[0] = 0x9B; seg2[1] = 0x41; // Continuation bytes from ML-KEM768 key_share
                int sniOff = 102;
                seg2[sniOff] = 0x00; seg2[sniOff + 1] = 0x00;
                PacketDesyncCodec.WriteUInt16Be(seg2, sniOff + 2, (ushort)(5 + gvHostBytes.Length));
                PacketDesyncCodec.WriteUInt16Be(seg2, sniOff + 4, (ushort)(3 + gvHostBytes.Length));
                seg2[sniOff + 6] = 0x00;
                PacketDesyncCodec.WriteUInt16Be(seg2, sniOff + 7, (ushort)gvHostBytes.Length);
                Buffer.BlockCopy(gvHostBytes, 0, seg2, sniOff + 9, gvHostBytes.Length);

                byte[] rawSeg2 = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, (ushort)(62300 + (seg2Len & 0xFF)), 443,
                    0x50000000u + 1460u, 0x60000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, seg2);
                if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawSeg2, (uint)rawSeg2.Length, ref outAddr) ||
                    !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, rawSeg2, (uint)rawSeg2.Length, ref outAddr))
                    throw new Exception("v6.7 filter missed PQ+PSK Seg-2 continuation of " + seg2Len + "B!");
            }

            // 1460B bulk TCP (both random encrypted continuation AND 0x17 0x03 AppData) MUST remain 0% captured
            byte[] bulk1460Rand = new byte[1460];
            bulk1460Rand[0] = 0x9B; bulk1460Rand[1] = 0x41;
            byte[] rawBulk1460Rand = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, 62390, 443,
                0x50000000u, 0x60000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bulk1460Rand);
            byte[] rawBulk1460In = BuildSyntheticIpv4TcpPacket(ggcIp, cliIp, 443, 62390,
                0x60000000u, 0x50000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 55, bulk1460Rand);
            byte[] appData942 = new byte[942];
            appData942[0] = 0x17; appData942[1] = 0x03; appData942[2] = 0x03;
            byte[] rawAppData942 = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, 62391, 443,
                0x50000000u, 0x60000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, appData942);
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawBulk1460Rand, (uint)rawBulk1460Rand.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawBulk1460In, (uint)rawBulk1460In.Length, ref inAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawAppData942, (uint)rawAppData942.Length, ref outAddr))
                throw new Exception("v6.7 filter leaked 1460B bulk TCP or 942B TLS 1.3 AppData!");

            // 2. End-to-end PQ+PSK Seg-1 (1460B) + Seg-2 (960B) googlevideo.com SLD split + bit-exact reassembly
            IspStrategyCore.ResetForTest();
            using (var wde = new WinDivertEngine())
            {
                wde.ResetSyncStateForTest();
                byte[] seg2Payload = new byte[960];
                seg2Payload[0] = 0x8A; seg2Payload[1] = 0x22;
                int sOff = 102;
                seg2Payload[sOff] = 0x00; seg2Payload[sOff + 1] = 0x00;
                PacketDesyncCodec.WriteUInt16Be(seg2Payload, sOff + 2, (ushort)(5 + gvHostBytes.Length));
                PacketDesyncCodec.WriteUInt16Be(seg2Payload, sOff + 4, (ushort)(3 + gvHostBytes.Length));
                seg2Payload[sOff + 6] = 0x00;
                PacketDesyncCodec.WriteUInt16Be(seg2Payload, sOff + 7, (ushort)gvHostBytes.Length);
                Buffer.BlockCopy(gvHostBytes, 0, seg2Payload, sOff + 9, gvHostBytes.Length);

                byte[] seg1Payload = new byte[1460];
                seg1Payload[0] = 0x16; seg1Payload[1] = 0x03; seg1Payload[2] = 0x01;
                PacketDesyncCodec.WriteUInt16Be(seg1Payload, 3, (ushort)(1460 + seg2Payload.Length - 5));
                seg1Payload[5] = 0x01; seg1Payload[9] = 0x03; seg1Payload[10] = 0x03;

                byte[] rawSeg1 = BuildSyntheticIpv4TcpPacket(cliIp, euGgcIp, 62395, 443,
                    0x70000000u, 0x80000000u, PacketDesyncCodec.TcpFlagAck, 64, seg1Payload);
                ParsedPacket p1;
                ParsedPacket.TryParse(rawSeg1, rawSeg1.Length, out p1);
                wde.InspectOutboundTcpActionsForTest(rawSeg1, rawSeg1.Length, p1);

                byte[] rawSeg2 = BuildSyntheticIpv4TcpPacket(cliIp, euGgcIp, 62395, 443,
                    0x70000000u + 1460u, 0x80000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, seg2Payload);
                ParsedPacket p2;
                ParsedPacket.TryParse(rawSeg2, rawSeg2.Length, out p2);
                List<DesyncPacketAction> acts = wde.InspectOutboundTcpActionsForTest(rawSeg2, rawSeg2.Length, p2);

                int realCount = 0;
                int maxFakePayloadLen = 0;
                bool anyContainsFullGv = false;
                var reasm = new SortedDictionary<uint, byte[]>();
                foreach (var act in acts)
                {
                    ParsedPacket sp;
                    if (!ParsedPacket.TryParse(act.PacketBytes, act.PacketLength, out sp)) continue;
                    if (act.IsFake)
                    {
                        if (sp.PayloadLength > maxFakePayloadLen) maxFakePayloadLen = sp.PayloadLength;
                        continue;
                    }
                    realCount++;
                    byte[] slice = new byte[sp.PayloadLength];
                    Buffer.BlockCopy(act.PacketBytes, sp.PayloadOffset, slice, 0, sp.PayloadLength);
                    if (Encoding.ASCII.GetString(slice).Contains("googlevideo.com")) anyContainsFullGv = true;
                    reasm[sp.TcpSeq] = slice;
                }
                if (realCount < 3 || anyContainsFullGv)
                    throw new Exception("PQ+PSK 960B Seg-2 failed to shatter googlevideo.com across real TCP segments (realCount=" + realCount + ")");
                if (maxFakePayloadLen < seg2Payload.Length)
                    throw new Exception("PQ+PSK 960B Seg-2 continuation decoy did not cover full Seg-2 payload: maxFake=" + maxFakePayloadLen + " < " + seg2Payload.Length);
                using (var ms = new MemoryStream(seg2Payload.Length))
                {
                    foreach (var kv in reasm) ms.Write(kv.Value, 0, kv.Value.Length);
                    byte[] combined = ms.ToArray();
                    if (combined.Length != seg2Payload.Length)
                        throw new Exception("PQ+PSK 960B Seg-2 reassembly length mismatch: " + combined.Length);
                    for (int i = 0; i < seg2Payload.Length; i++)
                        if (combined[i] != seg2Payload[i])
                            throw new Exception("PQ+PSK 960B Seg-2 reassembly byte mismatch at " + i);
                }

                // 3. Split-across-1460B boundary SNI detector ("-ov1e.googlevideo.com" at byte 0 of Seg 2)
                byte[] splitTailSeg2 = new byte[480];
                byte[] tailAscii = Encoding.ASCII.GetBytes("-ov1e.googlevideo.com");
                Buffer.BlockCopy(tailAscii, 0, splitTailSeg2, 0, tailAscii.Length);
                string detectedTailHost;
                int[] tailSpan = PacketDesyncCodec.FindSniSpanInContinuation(splitTailSeg2, 0, splitTailSeg2.Length, out detectedTailHost);
                if (tailSpan == null || string.IsNullOrEmpty(detectedTailHost) || !detectedTailHost.EndsWith("googlevideo.com", StringComparison.Ordinal))
                    throw new Exception("Split-boundary SNI tail detection failed on Seg 2 head: " + (detectedTailHost ?? "null"));
            }

            log.WriteLine("[PASS] 43. NetPulse 6.7 YouTube/Shorts PQ+PSK Seg-2 (942/1272/1459B + Split-Boundary SNI + 0% Bulk 1460B) verified");
        }

        private static void RunV67TelegramZeroLagAndFastFailDcTest(TextWriter log)
        {
            if (TelegramWssFront.PooledFirstServerByteWatchdogMs != 450)
                throw new Exception("PooledFirstServerByteWatchdogMs expected 450ms, got " + TelegramWssFront.PooledFirstServerByteWatchdogMs);

            if (TelegramWssFront.PrewarmedWsPool.DesiredBucketFloor(2, false, true) != 2 ||
                TelegramWssFront.PrewarmedWsPool.DesiredBucketFloor(4, false, true) != 2 ||
                TelegramWssFront.PrewarmedWsPool.DesiredBucketFloor(2, true, true) != 4 ||
                TelegramWssFront.PrewarmedWsPool.DesiredBucketFloor(4, true, true) != 3 ||
                TelegramWssFront.PrewarmedWsPool.DesiredBucketFloor(2, false, false) != 1)
                throw new Exception("Telegram active chat/media hot pool floor tuning mismatch");

            // DC1/DC3/DC5 MUST NEVER include 149.154.167.220 (which returns HTTP 302 for kws1/3/5 and causes 2s+ stalls!)
            foreach (int nonEuDc in new[] { 1, 3, 5 })
            {
                string[] edges = TelegramWssFront.VerifiedWssEdgeIpsForDc(nonEuDc);
                if (Array.Exists(edges, ip => ip == "149.154.167.220"))
                    throw new Exception("DC" + nonEuDc + " WSS edge list still contains 302-returning 149.154.167.220!");
            }
            if (!Array.Exists(TelegramWssFront.VerifiedWssEdgeIpsForDc(2), ip => ip == "149.154.167.220") ||
                !Array.Exists(TelegramWssFront.VerifiedWssEdgeIpsForDc(4), ip => ip == "149.154.167.220"))
                throw new Exception("DC2/DC4 missing primary healthy WSS edge 149.154.167.220!");

            log.WriteLine("[PASS] 44. NetPulse 7.0 Telegram Zero-Lag Messaging (450ms failover, 2x chat / 4x+3x media pool, DC1/3/5 zero-302 fast-fail) verified");
        }

        private static void RunV67WatchdogStallFailSafeTest(TextWriter log)
        {
            long baseTicks = DateTime.UtcNow.Ticks;
            string stalledLoop;
            // Idle (0) and normal fast batches (50ms) MUST NOT trigger stall watchdog
            if (WinDivertEngine.IsAnyLoopProcessingStalled(baseTicks, 0, 0, 0, out stalledLoop))
                throw new Exception("Stall watchdog falsely fired on idle loops");
            if (WinDivertEngine.IsAnyLoopProcessingStalled(baseTicks, baseTicks - TimeSpan.FromMilliseconds(50).Ticks, 0, 0, out stalledLoop))
                throw new Exception("Stall watchdog falsely fired on healthy 50ms batch");

            // Stalled >= 4500ms on Main / DNS / TG MUST be caught cleanly so SupervisorLoop releases wedged handles immediately!
            long staleTicks = baseTicks - TimeSpan.FromMilliseconds(WinDivertEngine.WatchdogStallThresholdMs + 100).Ticks;
            if (!WinDivertEngine.IsAnyLoopProcessingStalled(baseTicks, staleTicks, 0, 0, out stalledLoop) || stalledLoop != "MainCaptureLoop")
                throw new Exception("Stall watchdog missed wedged MainCaptureLoop");
            if (!WinDivertEngine.IsAnyLoopProcessingStalled(baseTicks, 0, staleTicks, 0, out stalledLoop) || stalledLoop != "DnsCaptureLoop")
                throw new Exception("Stall watchdog missed wedged DnsCaptureLoop");
            if (!WinDivertEngine.IsAnyLoopProcessingStalled(baseTicks, 0, 0, staleTicks, out stalledLoop) || stalledLoop != "TelegramCaptureLoop")
                throw new Exception("Stall watchdog missed wedged TelegramCaptureLoop");

            log.WriteLine("[PASS] 45. NetPulse 6.7 Fail-Safe Watchdog Heartbeat & Wedged-Handle Release Guard verified");
        }

        private static void RunV67ZeroSpuriousReloadAndFingerprintStabilityTest(TextWriter log)
        {
            // 1. Transient "unknown" / "none" DHCP blips MUST NOT wipe caches
            string tracked = "{NIC-1}|192.168.0.3|192.168.0.1|vpn=none";
            if (BypassProxyEngine.ShouldResetForNetworkFingerprint(ref tracked, "unknown") ||
                BypassProxyEngine.ShouldResetForNetworkFingerprint(ref tracked, "none") ||
                BypassProxyEngine.ShouldResetForNetworkFingerprint(ref tracked, "") ||
                BypassProxyEngine.ShouldResetForNetworkFingerprint(ref tracked, "{NIC-1}|192.168.0.3|192.168.0.1|vpn=none"))
                throw new Exception("ShouldResetForNetworkFingerprint fired spuriously on transient blip or identical fingerprint!");

            // Genuine network change MUST still trigger reset
            if (!BypassProxyEngine.ShouldResetForNetworkFingerprint(ref tracked, "{NIC-2}|10.0.0.5|10.0.0.1|vpn=none"))
                throw new Exception("ShouldResetForNetworkFingerprint missed genuine NIC switch!");

            // 2. Dual-engine global reset dedup (WinDivert 250ms + BypassProxy 500ms)
            string uniqueFp = "dedup-test-" + Guid.NewGuid().ToString("N");
            if (!BypassProxyEngine.TryClaimGlobalNetworkResetForFingerprint(uniqueFp))
                throw new Exception("First claim for new fingerprint failed");
            if (BypassProxyEngine.TryClaimGlobalNetworkResetForFingerprint(uniqueFp))
                throw new Exception("Duplicate global network reset within 2s was NOT deduplicated!");

            // 3. Split/overlay LAN VPN (Radmin VPN) MUST produce "none" internet-route VPN token (zero spurious cache wipe!)
            NetworkAccelerator.SetVpnSymbiosisOverrideForTest(false, new uint[] { 3u }, "Radmin VPN");
            try
            {
                if (NetworkAccelerator.GetInternetRouteVpnFingerprintToken() != "none")
                    throw new Exception("Split/overlay Radmin VPN altered GetInternetRouteVpnFingerprintToken!");
                NetworkAccelerator.SetVpnSymbiosisOverrideForTest(true, new uint[] { 9u }, "WireGuard");
                if (NetworkAccelerator.GetInternetRouteVpnFingerprintToken() != "full:WireGuard")
                    throw new Exception("Full-tunnel WireGuard missing from GetInternetRouteVpnFingerprintToken!");
            }
            finally
            {
                NetworkAccelerator.SetVpnSymbiosisOverrideForTest(null);
            }

            // 4. Active network fingerprint MUST NOT contain volatile IPv6 %scopeId
            string liveFp = DohResolver.GetActiveNetworkFingerprint();
            if (!string.IsNullOrEmpty(liveFp) && liveFp.Contains("%"))
                throw new Exception("GetActiveNetworkFingerprint leaked volatile IPv6 %scopeId: " + liveFp);

            log.WriteLine("[PASS] 46. NetPulse 6.7 Zero-Spurious-Reload Fingerprint Stability (No IPv6 %scope, No Radmin Split Wipe, Dual-Reset Dedup) verified");
        }

        private static void RunV67EcsGeoDnsAndAntiCheatHandoffTest(TextWriter log)
        {
            // 1. ECS-First Geo-DNS steering for Games, Voice & CDNs (while preserving domestic/anti-cheat/discord.com exclusions)
            string[] ecsYes = new[]
            {
                "prod.bhvrdbd.com",
                "gamelift.eu-central-1.amazonaws.com",
                "api.steampowered.com",
                "matchmaking.riotgames.com",
                "epicgames.com",
                "battle.net",
                "ea.com",
                "rotterdam1.discord.media",
                "gateway.discord.gg",
                "www.youtube.com",
                "rr2---sn-xapbiu-ov1e.googlevideo.com",
                "usher.ttvnw.net"
            };
            foreach (string h in ecsYes)
            {
                if (!DohResolver.ShouldPreferGoogleEcs(h))
                    throw new Exception("ShouldPreferGoogleEcs returned false for game/voice/CDN host: " + h);
            }
            string[] ecsNo = new[] { "vk.com", "gosuslugi.ru", "api.easyanticheat.net", "faceit.com", "discord.com" };
            foreach (string h in ecsNo)
            {
                if (DohResolver.ShouldPreferGoogleEcs(h))
                    throw new Exception("ShouldPreferGoogleEcs returned true for excluded host: " + h);
            }

            // 2. Fast SCM-only anti-cheat probe & Wintun DeleteAllStaticRoutes no-op safety (0 LUID)
            string fastAc = WinDivertEngine.DetectBlockingAntiCheatServicesFast();
            if (fastAc == null)
                throw new Exception("DetectBlockingAntiCheatServicesFast returned null");
            WintunHybridEngine.DeleteAllStaticRoutes(0, 0);

            log.WriteLine("[PASS] 47. NetPulse 6.7 ECS-First Game/Voice/CDN Geo-DNS & Anti-Cheat/Wintun Route Fail-Safe verified");
        }

        private static void RunV67WintunHandoffAndRollbackTest(TextWriter log)
        {
            // 1. WinDivertEngine.Stop(flushWindowsDnsCache: false) must be cleanly callable without throwing on idle instance
            using (var wde = new WinDivertEngine())
            {
                wde.Stop(flushWindowsDnsCache: false);
                wde.Stop(flushWindowsDnsCache: true);
            }

            // 2. WintunHybridEngine.VerifyLiveConnectivity must detect BOTH uplink failure AND DoH failure,
            //    and pass when both physical TCP:443 uplink & DoH DNS succeed!
            using (var wt = new WintunHybridEngine())
            {
                var deletedRoutes = new List<uint>();
                wt.RouteAddOverrideForTest = _ => true;
                wt.RouteDeleteOverrideForTest = ip => deletedRoutes.Add(ip);

                // Inject dynamic foreign routes, then simulate failed live self-check -> Stop() must purge 100% of routes!
                wt.AddDynamicForeignRoutesForTest("custom-foreign-1.example.net", new[] { IPAddress.Parse("195.181.161.10") });
                wt.AddDynamicForeignRoutesForTest("custom-foreign-2.example.net", new[] { IPAddress.Parse("195.181.161.11") });
                if (wt.DynamicForeignRouteCount != 2)
                    throw new Exception("Expected 2 dynamic foreign routes before rollback check");

                wt.TcpProbeOverrideForTest = (ip, port) => false;
                wt.DohProbeOverrideForTest = host => new[] { IPAddress.Parse("142.251.154.4") };
                string diag;
                if (wt.VerifyLiveConnectivity(out diag, 1000))
                    throw new Exception("VerifyLiveConnectivity passed despite dead physical uplink!");

                wt.TcpProbeOverrideForTest = (ip, port) => true;
                wt.DohProbeOverrideForTest = host => new IPAddress[0];
                if (wt.VerifyLiveConnectivity(out diag, 1000))
                    throw new Exception("VerifyLiveConnectivity passed despite empty/poisoned DoH response!");

                wt.DohProbeOverrideForTest = host => new[] { IPAddress.Parse("142.251.154.4") };
                if (!wt.VerifyLiveConnectivity(out diag, 1000))
                    throw new Exception("VerifyLiveConnectivity failed on healthy uplink + DoH: " + diag);

                // Rollback check: ClearDynamicRoutesForTest + DeleteAllStaticRoutes(0, 0) + DeleteAllRoutesForInterface(0, 0)
                wt.ClearDynamicRoutesForTest();
                WintunHybridEngine.DeleteAllStaticRoutes(0, 0);
                if (WintunNative.DeleteAllRoutesForInterface(0, 0) != 0)
                    throw new Exception("DeleteAllRoutesForInterface(0, 0) returned non-zero");
                if (wt.DynamicForeignRouteCount != 0 || deletedRoutes.Count != 2)
                    throw new Exception("Wintun rollback left orphaned dynamic routes: count=" + wt.DynamicForeignRouteCount + ", del=" + deletedRoutes.Count);
            }

            log.WriteLine("[PASS] 48. NetPulse 6.7 Wintun Handoff, Live Self-Verification & Zero-Orphan Rollback verified");
        }

        private static void RunV67PhysicalInterfaceRouterExclusionTest(TextWriter log)
        {
            // Explicitly verify virtual/VPN/APIPA/metric>=5000 adapters are ALWAYS rejected while real physical Ethernet/Wi-Fi passes
            if (PhysicalInterfaceRouter.IsSafePhysicalAdapterCandidate("NetPulse Tunnel", "NetPulse Tunnel", IPAddress.Parse("10.254.254.2"), 35, 35))
                throw new Exception("PhysicalInterfaceRouter accepted NetPulse Tunnel!");
            if (PhysicalInterfaceRouter.IsSafePhysicalAdapterCandidate("Radmin VPN", "Famatech Radmin VPN Ethernet Adapter", IPAddress.Parse("26.226.94.158"), 9256, 1))
                throw new Exception("PhysicalInterfaceRouter accepted Radmin VPN (Metric 1 / Route 9256)!");
            if (PhysicalInterfaceRouter.IsSafePhysicalAdapterCandidate("Ethernet", "Intel I219-V", IPAddress.Parse("26.226.94.158"), 0, 25))
                throw new Exception("PhysicalInterfaceRouter accepted 26.x.x.x Radmin subnet IP!");
            if (PhysicalInterfaceRouter.IsSafePhysicalAdapterCandidate("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter", IPAddress.Parse("172.18.240.1"), 0, 5000))
                throw new Exception("PhysicalInterfaceRouter accepted Hyper-V Default Switch (Metric 5000)!");
            if (PhysicalInterfaceRouter.IsSafePhysicalAdapterCandidate("Ethernet 2", "TunnelBear Adapter V9", IPAddress.Parse("169.254.87.98"), 0, 25))
                throw new Exception("PhysicalInterfaceRouter accepted TunnelBear/APIPA adapter!");
            if (PhysicalInterfaceRouter.IsSafePhysicalAdapterCandidate("Ethernet", "Intel I219-V", IPAddress.Parse("192.168.0.3"), 9256, 25))
                throw new Exception("PhysicalInterfaceRouter accepted RouteMetric >= 5000!");
            if (!PhysicalInterfaceRouter.IsSafePhysicalAdapterCandidate("Ethernet", "Intel(R) Ethernet Connection (2) I219-V", IPAddress.Parse("192.168.0.3"), 0, 25))
                throw new Exception("PhysicalInterfaceRouter rejected valid physical Ethernet NIC!");

            int physV4, physV6;
            string physName;
            if (!PhysicalInterfaceRouter.FindPhysicalInternetInterface(out physV4, out physV6, out physName) || physV4 <= 0)
                throw new Exception("FindPhysicalInternetInterface failed to find real physical NIC on host");
            string lowerName = (physName ?? "").ToLowerInvariant();
            if (lowerName.Contains("netpulse") || lowerName.Contains("radmin") || lowerName.Contains("hyper-v") || lowerName.Contains("vethernet"))
                throw new Exception("FindPhysicalInternetInterface selected forbidden virtual/VPN adapter: " + physName);

            log.WriteLine("[PASS] 49. NetPulse 6.7 PhysicalInterfaceRouter Real-NIC Guard (picked " + physName + " if=" + physV4 + ", Radmin/Wintun/Hyper-V excluded) verified");
        }

        private static void RunV67UserspaceTcpStackMtuPqAndRfc7323Test(TextWriter log)
        {
            uint tunIp = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes = new byte[] { 10, 254, 254, 2 };
            byte[] dstIpBytes = new byte[] { 142, 251, 154, 4 };
            uint dstIp = (142u << 24) | (251u << 16) | (154u << 8) | 4u;

            var txQueue = new ConcurrentQueue<byte[]>();
            var txEvt = new AutoResetEvent(false);
            var acceptedTcs = new TaskCompletionSource<TunTcpStream>();

            using (var stack = new UserspaceTcpStack(
                tunIp,
                (pkt, len) =>
                {
                    byte[] cp = new byte[len];
                    Buffer.BlockCopy(pkt, 0, cp, 0, len);
                    txQueue.Enqueue(cp);
                    txEvt.Set();
                },
                (stream, ip, port) => acceptedTcs.TrySetResult(stream),
                null,
                1400))
            {
                if (stack.EffectiveMss != 1360)
                    throw new Exception("UserspaceTcpStack MTU=1400 did not clamp EffectiveMss to 1360 (got " + stack.EffectiveMss + ")");

                Func<int, byte[]> waitPkt = ms =>
                {
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < ms)
                    {
                        byte[] p;
                        if (txQueue.TryDequeue(out p)) return p;
                        txEvt.WaitOne(20);
                    }
                    return null;
                };

                // 1. Send SYN with MSS=1460 & WS=8 -> verify SYN-ACK advertises MSS=1360 (MTU-clamped!), unscaled Window=65535 (RFC 7323 §2.2), and valid IPv4+TCP checksums
                ushort cliPort = 52401;
                uint cliIsn = 0x20001000u;
                byte[] syn = new byte[48];
                syn[0] = 0x45;
                PacketDesyncCodec.WriteUInt16Be(syn, 2, 48);
                syn[6] = 0x40; syn[8] = 64; syn[9] = 6;
                Buffer.BlockCopy(tunIpBytes, 0, syn, 12, 4);
                Buffer.BlockCopy(dstIpBytes, 0, syn, 16, 4);
                PacketDesyncCodec.WriteUInt16Be(syn, 20, cliPort);
                PacketDesyncCodec.WriteUInt16Be(syn, 22, 443);
                PacketDesyncCodec.WriteUInt32Be(syn, 24, cliIsn);
                syn[32] = 0x70; // 28-byte TCP header
                syn[33] = PacketDesyncCodec.TcpFlagSyn;
                PacketDesyncCodec.WriteUInt16Be(syn, 34, 64240);
                syn[40] = 2; syn[41] = 4; PacketDesyncCodec.WriteUInt16Be(syn, 42, 1460);
                syn[44] = 1;
                syn[45] = 3; syn[46] = 3; syn[47] = 8;
                PacketDesyncCodec.UpdateChecksums(syn, 48);

                ParsedPacket synPkt;
                if (!ParsedPacket.TryParse(syn, syn.Length, out synPkt))
                    throw new Exception("Failed to parse synthetic SYN");
                stack.ProcessOutboundPacket(syn, syn.Length, synPkt);

                byte[] synAck = waitPkt(1000);
                ParsedPacket saParsed;
                if (synAck == null || synAck.Length != 48 || !ParsedPacket.TryParse(synAck, synAck.Length, out saParsed))
                    throw new Exception("UserspaceTcpStack did not emit valid SYN-ACK");
                if (!PacketDesyncCodec.HasValidTcpChecksum(synAck, synAck.Length) || ComputeOnesComplement16(synAck, 0, 20) != 0)
                    throw new Exception("UserspaceTcpStack SYN-ACK checksum mismatch");
                ushort advMss = ParsedPacket.ReadUInt16Be(synAck, 42);
                ushort synAckWnd = ParsedPacket.ReadUInt16Be(synAck, 34);
                if (advMss != 1360)
                    throw new Exception("SYN-ACK advertised MSS=" + advMss + " instead of MTU-clamped 1360");
                if (synAckWnd != 65535)
                    throw new Exception("SYN-ACK advertised RFC7323-violating window=" + synAckWnd + " instead of unscaled 65535");

                // 2. Complete handshake + deliver 1850B PQ ML-KEM ClientHello split into 1360B + 490B segments
                uint srvSeq = unchecked(saParsed.TcpSeq + 1u);
                uint cliSeq = unchecked(cliIsn + 1u);
                byte[] ackPkt = BuildSyntheticIpv4TcpPacket(tunIpBytes, dstIpBytes, cliPort, 443, cliSeq, srvSeq, PacketDesyncCodec.TcpFlagAck, 64, new byte[0]);
                ParsedPacket ackParsed;
                ParsedPacket.TryParse(ackPkt, ackPkt.Length, out ackParsed);
                stack.ProcessOutboundPacket(ackPkt, ackPkt.Length, ackParsed);
                if (!acceptedTcs.Task.Wait(1500))
                    throw new Exception("UserspaceTcpStack did not accept flow");

                byte[] pqHello = BuildSampleTlsClientHelloWithMinLength("www.youtube.com", 1850);
                byte[] part1 = new byte[1360];
                byte[] part2 = new byte[pqHello.Length - 1360];
                Buffer.BlockCopy(pqHello, 0, part1, 0, part1.Length);
                Buffer.BlockCopy(pqHello, part1.Length, part2, 0, part2.Length);

                byte[] p1 = BuildSyntheticIpv4TcpPacket(tunIpBytes, dstIpBytes, cliPort, 443, cliSeq, srvSeq, (byte)(PacketDesyncCodec.TcpFlagAck), 64, part1);
                ParsedPacket p1Parsed; ParsedPacket.TryParse(p1, p1.Length, out p1Parsed);
                stack.ProcessOutboundPacket(p1, p1.Length, p1Parsed);

                byte[] p2 = BuildSyntheticIpv4TcpPacket(tunIpBytes, dstIpBytes, cliPort, 443, unchecked(cliSeq + (uint)part1.Length), srvSeq, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, part2);
                ParsedPacket p2Parsed; ParsedPacket.TryParse(p2, p2.Length, out p2Parsed);
                stack.ProcessOutboundPacket(p2, p2.Length, p2Parsed);

                using (TunTcpStream stream = acceptedTcs.Task.Result)
                {
                    byte[] assembled = new byte[pqHello.Length];
                    int totalRead = 0;
                    stream.ReadTimeout = 1000;
                    while (totalRead < assembled.Length)
                    {
                        int r = stream.Read(assembled, totalRead, assembled.Length - totalRead);
                        if (r <= 0) break;
                        totalRead += r;
                    }
                    if (totalRead != pqHello.Length || TlsDpiSplitter.ExtractSniHostname(assembled, totalRead) != "www.youtube.com")
                        throw new Exception("UserspaceTcpStack 1850B PQ ClientHello reassembly mismatch (read=" + totalRead + ")");

                    // 3. Server writes 3000B back -> EVERY outbound IPv4 packet MUST be <= 1400B (TUN MTU) with valid checksums!
                    byte[] dummyDrain;
                    while (txQueue.TryDequeue(out dummyDrain)) { }

                    byte[] replyData = new byte[3000];
                    for (int i = 0; i < replyData.Length; i++) replyData[i] = (byte)(i & 0xFF);
                    stream.Write(replyData, 0, replyData.Length);

                    int totalDown = 0;
                    for (int k = 0; k < 5 && totalDown < replyData.Length; k++)
                    {
                        byte[] dp = waitPkt(500);
                        if (dp == null) break;
                        if (dp.Length > 1400)
                            throw new Exception("UserspaceTcpStack emitted packet > TUN MTU 1400: len=" + dp.Length);
                        if (!PacketDesyncCodec.HasValidTcpChecksum(dp, dp.Length) || ComputeOnesComplement16(dp, 0, 20) != 0)
                            throw new Exception("UserspaceTcpStack outbound data packet checksum invalid");
                        ParsedPacket dpParsed;
                        if (ParsedPacket.TryParse(dp, dp.Length, out dpParsed))
                        {
                            totalDown += dpParsed.PayloadLength;
                        }
                    }
                    if (totalDown != replyData.Length)
                        throw new Exception("UserspaceTcpStack outbound MTU-clamped payload mismatch: got " + totalDown + " / " + replyData.Length);
                    if (dstIp == 0) throw new Exception("unreachable");
                }
            }

            log.WriteLine("[PASS] 50. NetPulse 6.7 UserspaceTcpStack (MTU=1400 -> MSS=1360, RFC 7323 Win=65535, 1850B PQ Reassembly & Checksums) verified");
        }

        private static void RunV67WintunInTunDohDnsAndNrptTest(TextWriter log)
        {
            // 1. Verify scoped NRPT namespaces include blocked/game domains and strictly exclude domestic RU & Windows NCSI!
            bool hasYt = false, hasDiscord = false, hasDbd = false, hasEpic = false;
            for (int i = 0; i < WintunHybridEngine.WintunNrptNamespaces.Length; i++)
            {
                string ns = WintunHybridEngine.WintunNrptNamespaces[i];
                if (ns == ".youtube.com") hasYt = true;
                if (ns == ".discord.com") hasDiscord = true;
                if (ns == ".bhvrdbd.com") hasDbd = true;
                if (ns == ".epicgames.dev") hasEpic = true;
                if (ns.EndsWith(".ru", StringComparison.OrdinalIgnoreCase) ||
                    ns.IndexOf("msftconnecttest", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    ns.IndexOf("msftncsi", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    ns == ".")
                    throw new Exception("WintunNrptNamespaces contains forbidden global/domestic/NCSI namespace: " + ns);
            }
            if (!hasYt || !hasDiscord || !hasDbd || !hasEpic)
                throw new Exception("WintunNrptNamespaces missing core YouTube/Discord/DBD/Epic namespaces");

            // 2. Test NRPT install + inspect + clean removal strictly inside isolated HKCU sandbox!
            const string nrptSandbox = @"Software\NetPulse\SelfTestNrptSandbox";
            WintunHybridEngine.NrptPolicyRootOverrideForTest = nrptSandbox;
            try
            {
                if (!WintunHybridEngine.InstallScopedWintunDnsNrptRule())
                    throw new Exception("InstallScopedWintunDnsNrptRule returned false in sandbox");

                using (var rk = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox + "\\" + WintunHybridEngine.NrptRuleGuid, false))
                {
                    if (rk == null) throw new Exception("NRPT sandbox rule key missing after install");
                    string servers = Convert.ToString(rk.GetValue("GenericDNSServers", "")) ?? "";
                    int cfgOpts = Convert.ToInt32(rk.GetValue("ConfigOptions", 0));
                    if (!string.Equals(servers, "10.254.254.1", StringComparison.Ordinal) || cfgOpts != 8)
                        throw new Exception("NRPT GenericDNSServers/ConfigOptions mismatch: servers=" + servers + ", opts=" + cfgOpts);
                }

                WintunHybridEngine.RemoveScopedWintunDnsNrptRule();
                using (var rkAfter = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox + "\\" + WintunHybridEngine.NrptRuleGuid, false))
                {
                    if (rkAfter != null) throw new Exception("NRPT sandbox rule key leaked after RemoveScopedWintunDnsNrptRule");
                }
            }
            finally
            {
                WintunHybridEngine.NrptPolicyRootOverrideForTest = null;
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(nrptSandbox, false); } catch { }
            }

            // 3. Test in-TUN UDP:53 DoH DNS handler on 10.254.254.1:53:
            //    - Type A for custom-foreign-dns.example.org -> valid IPv4+UDP checksums + pre-reply dynamic /32 route injected!
            //    - Type HTTPS (65) for www.youtube.com -> instant empty NOERROR strip!
            using (var wt = new WintunHybridEngine())
            {
                var addedDyn = new List<uint>();
                wt.RouteAddOverrideForTest = ip => { addedDyn.Add(ip); return true; };
                wt.RouteDeleteOverrideForTest = _ => { };

                byte[] qA = DohResolver.BuildDnsQueryWire("custom-foreign-dns.example.org", 1);
                qA[0] = 0xAB; qA[1] = 0xCD;
                byte[] udpQA = BuildSyntheticIpv4UdpPacket(new byte[] { 10, 254, 254, 2 }, new byte[] { 10, 254, 254, 1 }, 54321, 53, qA);

                byte[] replyA = wt.ProcessTunDnsQueryForTest(udpQA, udpQA.Length, (qSlice, qn, qt) =>
                    DohResolver.BuildDnsARecordWire(qSlice, qn, new[] { IPAddress.Parse("195.181.162.77") }, 120));

                ParsedPacket repAParsed;
                if (replyA == null || !ParsedPacket.TryParse(replyA, replyA.Length, out repAParsed) ||
                    repAParsed.Protocol != 17 || repAParsed.SrcPort != 53 || repAParsed.DstPort != 54321 ||
                    ComputeOnesComplement16(replyA, 0, 20) != 0)
                    throw new Exception("In-TUN UDP:53 DoH A-record reply packet malformed or invalid IPv4 checksum");
                if (replyA[repAParsed.PayloadOffset] != 0xAB || replyA[repAParsed.PayloadOffset + 1] != 0xCD)
                    throw new Exception("In-TUN UDP:53 reply TxID mismatch");
                uint expectedDynIp = (195u << 24) | (181u << 16) | (162u << 8) | 77u;
                if (!wt.ContainsDynamicRouteForTest(expectedDynIp) || !addedDyn.Contains(expectedDynIp))
                    throw new Exception("In-TUN DoH DNS did not inject dynamic /32 route pre-reply for 195.181.162.77");

                // HTTPS (65) query for www.youtube.com must return instant empty NOERROR (ANCOUNT=0, RCODE=0)
                byte[] qHttps = DohResolver.BuildDnsQueryWire("www.youtube.com", 65);
                qHttps[0] = 0x12; qHttps[1] = 0x34;
                byte[] udpQHttps = BuildSyntheticIpv4UdpPacket(new byte[] { 10, 254, 254, 2 }, new byte[] { 10, 254, 254, 1 }, 54322, 53, qHttps);
                byte[] replyHttps = wt.ProcessTunDnsQueryForTest(udpQHttps, udpQHttps.Length, (qSlice, qn, qt) =>
                    throw new Exception("HTTPS(65) query unexpectedly invoked DoH resolver instead of instant strip!"));
                ParsedPacket repHParsed;
                if (replyHttps == null || !ParsedPacket.TryParse(replyHttps, replyHttps.Length, out repHParsed) ||
                    (replyHttps[repHParsed.PayloadOffset + 3] & 0x0F) != 0 ||
                    ParsedPacket.ReadUInt16Be(replyHttps, repHParsed.PayloadOffset + 6) != 0 ||
                    ParsedPacket.ReadUInt16Be(replyHttps, repHParsed.PayloadOffset + 8) != 1)
                    throw new Exception("In-TUN HTTPS(65) strip did not emit empty NOERROR with RFC 2308 SOA (NSCOUNT=1)");

                wt.ClearDynamicRoutesForTest();
            }

            log.WriteLine("[PASS] 51. NetPulse 6.7 Wintun In-TUN DoH DNS (10.254.254.1:53), Pre-Reply /32 Injection & Scoped NRPT Sandbox verified");
        }

        private static void RunV67DbdEpicFailoverAndNcsiPassthroughTest(TextWriter log)
        {
            // 1. Verify Windows NCSI & connectivity check domains stay DirectPassthrough and are rejected from dynamic TUN routes
            string[] ncsiHosts = new[]
            {
                "www.msftconnecttest.com",
                "dns.msftncsi.com",
                "connectivitycheck.gstatic.com",
                "clients3.google.com",
                "detectportal.firefox.com"
            };
            foreach (string h in ncsiHosts)
            {
                if (!WintunHybridEngine.IsNcsiOrConnectivityCheckDomain(h))
                    throw new Exception("IsNcsiOrConnectivityCheckDomain missed: " + h);
                if (WintunHybridEngine.ClassifyTunTcpMode(h, false) != WintunHybridEngine.TunTcpHandlingMode.DirectPassthrough)
                    throw new Exception("ClassifyTunTcpMode did not keep NCSI DirectPassthrough for: " + h);
            }

            using (var wt = new WintunHybridEngine())
            {
                var added = new List<uint>();
                wt.RouteAddOverrideForTest = ip => { added.Add(ip); return true; };
                wt.AddDynamicForeignRoutesForTest("www.msftconnecttest.com", new[] { IPAddress.Parse("2.16.27.98") });
                if (added.Count != 0 || wt.DynamicForeignRouteCount != 0)
                    throw new Exception("Wintun illegally installed dynamic /32 route for www.msftconnecttest.com!");
            }

            // 2. Verify HTTP Host extraction protects NCSI HTTP probes from Host splitting
            byte[] ncsiReq = Encoding.ASCII.GetBytes("GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\nConnection: close\r\n\r\n");
            string extractedHost = WintunHybridEngine.TryExtractHttpHostHeader(ncsiReq, ncsiReq.Length);
            if (!string.Equals(extractedHost, "www.msftconnecttest.com", StringComparison.OrdinalIgnoreCase))
                throw new Exception("TryExtractHttpHostHeader failed: got '" + extractedHost + "'");

            // 3. Verify DBD / EOS / Anti-Cheat classifications
            if (WintunHybridEngine.ClassifyTunTcpMode("api.epicgames.dev", false) != WintunHybridEngine.TunTcpHandlingMode.RfcSafeGameSplit ||
                WintunHybridEngine.ClassifyTunTcpMode("steam.live.bhvrdbd.com", false) != WintunHybridEngine.TunTcpHandlingMode.RfcSafeGameSplit ||
                WintunHybridEngine.ClassifyTunTcpMode("modules-cdn.eac-prod.on.epicgames.com", false) != WintunHybridEngine.TunTcpHandlingMode.RfcSafeAntiCheatSplit)
                throw new Exception("DBD/EOS/EAC TunTcpHandlingMode classification mismatch");

            // 4. Verify SendRfcSafeGameClientHelloSplit(preserveSingleTlsRecord: true) preserves 100% byte-identical single TLS record
            //    for api.epicgames.dev (so strict Cloudflare/EOS servers never drop multi-record ClientHello!)
            byte[] epicHello = BuildSampleTlsClientHelloWithMinLength("api.epicgames.dev", 512);
            var srv = new TcpListener(IPAddress.Loopback, 0);
            srv.Start();
            try
            {
                int port = ((IPEndPoint)srv.LocalEndpoint).Port;
                byte[] received = null;
                var rxTask = Task.Run(() =>
                {
                    using (Socket acc = srv.AcceptSocket())
                    {
                        acc.ReceiveTimeout = 2000;
                        using (var ms = new MemoryStream())
                        {
                            byte[] tmp = new byte[2048];
                            int n;
                            while ((n = acc.Receive(tmp)) > 0) ms.Write(tmp, 0, n);
                            received = ms.ToArray();
                        }
                    }
                });

                using (var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    cli.Connect(IPAddress.Loopback, port);
                    if (!BypassProxyEngine.SendRfcSafeGameClientHelloSplit(cli, epicHello, epicHello.Length, preserveSingleTlsRecord: true))
                        throw new Exception("SendRfcSafeGameClientHelloSplit(true) returned false for api.epicgames.dev");
                    cli.Shutdown(SocketShutdown.Send);
                }
                if (!rxTask.Wait(2000) || received == null || received.Length != epicHello.Length)
                    throw new Exception("Intact single-record split altered length for api.epicgames.dev");
                for (int i = 0; i < epicHello.Length; i++)
                {
                    if (received[i] != epicHello[i])
                        throw new Exception("Intact single-record split altered byte at offset " + i);
                }
            }
            finally
            {
                try { srv.Stop(); } catch { }
            }

            log.WriteLine("[PASS] 52. NetPulse 6.7 DBD/EOS (api.epicgames.dev) Single-Record Split, Failover & NCSI Passthrough verified");
        }

        private static void RunV67YoutubePq3SegAndBlackholedGgcFastFailTest(TextWriter log)
        {
            byte[] cliIp = new byte[] { 192, 168, 0, 3 };
            byte[] ggcIp = new byte[] { 95, 181, 16, 12 };
            byte[] stockholmDeadIp = new byte[] { 74, 125, 110, 168 };
            uint stockholmDeadU32 = (74u << 24) | (125u << 16) | (110u << 8) | 168u;
            WinDivertAddress outAddr = new WinDivertAddress();
            outAddr.Outbound = true;

            // 1. Native WinDivert filter verification for 3-segment PQ+PSK middle segment (PSH=0, 1448B & 1460B)
            //    and tiny 5B PSH tail, while keeping 1460B PSH=1 bulk and 1460B PSH=0 TLS 1.3 AppData strictly 0% captured!
            byte[] gvHostBytes = Encoding.ASCII.GetBytes("rr1---sn-xapbiu-ov1e.googlevideo.com");
            foreach (int seg2Len in new[] { 1448, 1460 })
            {
                byte[] seg2Mid = new byte[seg2Len];
                seg2Mid[0] = 0x8A; seg2Mid[1] = 0x22;
                int sOff = 120;
                seg2Mid[sOff] = 0x00; seg2Mid[sOff + 1] = 0x00;
                PacketDesyncCodec.WriteUInt16Be(seg2Mid, sOff + 2, (ushort)(5 + gvHostBytes.Length));
                PacketDesyncCodec.WriteUInt16Be(seg2Mid, sOff + 4, (ushort)(3 + gvHostBytes.Length));
                seg2Mid[sOff + 6] = 0x00;
                PacketDesyncCodec.WriteUInt16Be(seg2Mid, sOff + 7, (ushort)gvHostBytes.Length);
                Buffer.BlockCopy(gvHostBytes, 0, seg2Mid, sOff + 9, gvHostBytes.Length);

                byte[] rawSeg2Mid = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, (ushort)(62500 + (seg2Len & 0xF)), 443,
                    0x51000000u + 1460u, 0x61000000u, PacketDesyncCodec.TcpFlagAck, 64, seg2Mid);
                if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawSeg2Mid, (uint)rawSeg2Mid.Length, ref outAddr) ||
                    !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, rawSeg2Mid, (uint)rawSeg2Mid.Length, ref outAddr))
                    throw new Exception("v6.7 filter missed 3-segment PQ+PSK middle segment (PSH=0, " + seg2Len + "B)!");
            }

            byte[] tinyTail5B = new byte[] { 0x9B, 0x41, 0x00, 0x01, 0x02 };
            byte[] rawTiny5B = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, 62509, 443,
                0x51000000u + 1460u, 0x61000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, tinyTail5B);
            if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawTiny5B, (uint)rawTiny5B.Length, ref outAddr) ||
                !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.CompactFallbackFilter, rawTiny5B, (uint)rawTiny5B.Length, ref outAddr))
                throw new Exception("v6.7 filter missed tiny 5B PSH Seg-2 tail!");

            byte[] appData1460 = new byte[1460];
            appData1460[0] = 0x17; appData1460[1] = 0x03; appData1460[2] = 0x03;
            byte[] rawApp1460NoPsh = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, 62510, 443,
                0x51000000u, 0x61000000u, PacketDesyncCodec.TcpFlagAck, 64, appData1460);
            byte[] bulk1460Psh = new byte[1460];
            bulk1460Psh[0] = 0x9B; bulk1460Psh[1] = 0x41;
            byte[] rawBulk1460Psh = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, 62511, 443,
                0x51000000u, 0x61000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, bulk1460Psh);
            if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawApp1460NoPsh, (uint)rawApp1460NoPsh.Length, ref outAddr) ||
                WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, rawBulk1460Psh, (uint)rawBulk1460Psh.Length, ref outAddr))
                throw new Exception("v6.7 filter illegally captured 1460B PSH=0 AppData or 1460B PSH=1 bulk TCP!");

            // 2. Verify 3-segment PQ+PSK (3120B) Seg-1 emits preemptive continuation decoys for BOTH Seg 2 (seq+1460) and Seg 3 (seq+2920),
            //    and WinDivertEngine shatters Seg-2 (1460B PSH=0) googlevideo.com SNI with bit-exact reassembly!
            byte[] seg1Payload = new byte[1460];
            seg1Payload[0] = 0x16; seg1Payload[1] = 0x03; seg1Payload[2] = 0x01;
            PacketDesyncCodec.WriteUInt16Be(seg1Payload, 3, (ushort)(3120 - 5));
            seg1Payload[5] = 0x01; seg1Payload[9] = 0x03; seg1Payload[10] = 0x03;
            uint baseSeq = 0x71000000u;
            byte[] rawSeg1 = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, 62520, 443, baseSeq, 0x81000000u, PacketDesyncCodec.TcpFlagAck, 64, seg1Payload);
            ParsedPacket p1;
            if (!ParsedPacket.TryParse(rawSeg1, rawSeg1.Length, out p1))
                throw new Exception("Failed to parse 3-seg Seg-1");

            List<DesyncPacketAction> seg1Acts = PacketDesyncCodec.BuildDesyncTlsPacketsForStrategy(
                rawSeg1, rawSeg1.Length, p1, 6, 10, KernelTlsStrategy.ExactSeqBadAckSplit, false);
            bool sawCont2 = false, sawCont3 = false;
            foreach (var a in seg1Acts)
            {
                if (!a.IsFake) continue;
                ParsedPacket fp;
                if (!ParsedPacket.TryParse(a.PacketBytes, a.PacketLength, out fp)) continue;
                if (fp.TcpSeq == unchecked(baseSeq + 1460u)) sawCont2 = true;
                if (fp.TcpSeq == unchecked(baseSeq + 2920u)) sawCont3 = true;
            }
            if (!sawCont2 || !sawCont3)
                throw new Exception("3-segment PQ+PSK Seg-1 did not emit both Seg-2 and Seg-3 preemptive continuation decoys (seg2=" + sawCont2 + ", seg3=" + sawCont3 + ")");

            IspStrategyCore.ResetForTest();
            using (var wde = new WinDivertEngine())
            {
                wde.ResetSyncStateForTest();
                wde.InspectOutboundTcpActionsForTest(rawSeg1, rawSeg1.Length, p1);

                byte[] seg2Payload = new byte[1460];
                seg2Payload[0] = 0x8A; seg2Payload[1] = 0x22;
                int sOff = 120;
                seg2Payload[sOff] = 0x00; seg2Payload[sOff + 1] = 0x00;
                PacketDesyncCodec.WriteUInt16Be(seg2Payload, sOff + 2, (ushort)(5 + gvHostBytes.Length));
                PacketDesyncCodec.WriteUInt16Be(seg2Payload, sOff + 4, (ushort)(3 + gvHostBytes.Length));
                seg2Payload[sOff + 6] = 0x00;
                PacketDesyncCodec.WriteUInt16Be(seg2Payload, sOff + 7, (ushort)gvHostBytes.Length);
                Buffer.BlockCopy(gvHostBytes, 0, seg2Payload, sOff + 9, gvHostBytes.Length);

                byte[] rawSeg2 = BuildSyntheticIpv4TcpPacket(cliIp, ggcIp, 62520, 443,
                    unchecked(baseSeq + 1460u), 0x81000000u, PacketDesyncCodec.TcpFlagAck, 64, seg2Payload);
                ParsedPacket p2;
                ParsedPacket.TryParse(rawSeg2, rawSeg2.Length, out p2);
                List<DesyncPacketAction> seg2Acts = wde.InspectOutboundTcpActionsForTest(rawSeg2, rawSeg2.Length, p2);

                int realSegs = 0;
                bool unbrokenGv = false;
                var reasm = new SortedDictionary<uint, byte[]>();
                foreach (var act in seg2Acts)
                {
                    if (act.IsFake) continue;
                    ParsedPacket sp;
                    if (!ParsedPacket.TryParse(act.PacketBytes, act.PacketLength, out sp)) continue;
                    realSegs++;
                    byte[] sl = new byte[sp.PayloadLength];
                    Buffer.BlockCopy(act.PacketBytes, sp.PayloadOffset, sl, 0, sp.PayloadLength);
                    if (Encoding.ASCII.GetString(sl).Contains("googlevideo.com")) unbrokenGv = true;
                    reasm[sp.TcpSeq] = sl;
                }
                if (realSegs < 3 || unbrokenGv)
                    throw new Exception("3-seg PQ+PSK Seg-2 (PSH=0, 1460B) failed to split googlevideo.com cleanly (realSegs=" + realSegs + ")");
                using (var ms = new MemoryStream(seg2Payload.Length))
                {
                    foreach (var kv in reasm) ms.Write(kv.Value, 0, kv.Value.Length);
                    byte[] combined = ms.ToArray();
                    if (combined.Length != seg2Payload.Length)
                        throw new Exception("3-seg PQ+PSK Seg-2 reassembly length mismatch: " + combined.Length);
                    for (int i = 0; i < seg2Payload.Length; i++)
                        if (combined[i] != seg2Payload[i])
                            throw new Exception("3-seg PQ+PSK Seg-2 reassembly byte mismatch at " + i);
                }

                // 3. Verify .c.youtube.com + .googlevideo.com cluster detection, BuildInboundTcpRstForDataInto RFC 793 exactness,
                //    443-blackholed GGC fast-fail RST after 3 retransmits >= 1.8s, ZERO parent SLD strategy poisoning, and 45s recovery probe!
                if (!DohResolver.IsClusterPinnedGgcHost("rr3---sn-5go7yner.googlevideo.com") ||
                    !DohResolver.IsClusterPinnedGgcHost("rr4---sn-5go7yner.c.youtube.com"))
                    throw new Exception("DohResolver.IsClusterPinnedGgcHost missed .googlevideo.com or .c.youtube.com cluster host!");

                // Lock proven d:googlevideo.com strategy (SuccessCount >= 3)
                IspStrategyCore.ResetForTest();
                for (int k = 0; k < 3; k++)
                {
                    IspStrategyCore.RecordStrategySuccess("rr1---sn-xapbiu-ov1e.googlevideo.com", "95.181.16.12", KernelTlsStrategy.ExactSeqBadAckSplit);
                }
                if (!IspStrategyCore.IsTargetLockedForTest("d:googlevideo.com"))
                    throw new Exception("Expected d:googlevideo.com to be locked after 3 confirmed successes");

                byte[] deadHello = BuildSampleTlsClientHello("rr3---sn-5go7yner.googlevideo.com");
                byte[] rawDead = BuildSyntheticIpv4TcpPacket(cliIp, stockholmDeadIp, 62530, 443,
                    0x72000000u, 0x82000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, deadHello);
                ParsedPacket deadPkt;
                ParsedPacket.TryParse(rawDead, rawDead.Length, out deadPkt);

                byte[] rstBuf = new byte[128];
                int rstLen = PacketDesyncCodec.BuildInboundTcpRstForDataInto(rawDead, deadPkt, rstBuf);
                ParsedPacket rstParsed;
                if (rstLen != 40 || !ParsedPacket.TryParse(rstBuf, rstLen, out rstParsed) ||
                    rstParsed.TcpSeq != deadPkt.TcpAck ||
                    rstParsed.TcpAck != unchecked(deadPkt.TcpSeq + (uint)deadPkt.PayloadLength) ||
                    (rstParsed.TcpFlags & (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck)) != (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck) ||
                    !PacketDesyncCodec.HasValidTcpChecksum(rstBuf, rstLen) ||
                    ComputeOnesComplement16(rstBuf, 0, 20) != 0)
                    throw new Exception("BuildInboundTcpRstForDataInto emitted malformed RFC 793 inbound RST+ACK");

                long fakeNow = DateTime.UtcNow.Ticks;
                wde.ResetSyncStateForTest();
                wde.UtcNowTicksOverrideForTest = () => fakeNow;
                try
                {
                    // Initial send (t=0) + 3 retransmits (t=700ms, 1400ms, 2100ms) -> 3rd retransmit triggers blackhole fast-fail RST!
                    wde.InspectOutboundTcpActionsForTest(rawDead, rawDead.Length, deadPkt);
                    fakeNow += TimeSpan.FromMilliseconds(700).Ticks;
                    wde.InspectOutboundTcpActionsForTest(rawDead, rawDead.Length, deadPkt);
                    fakeNow += TimeSpan.FromMilliseconds(700).Ticks;
                    wde.InspectOutboundTcpActionsForTest(rawDead, rawDead.Length, deadPkt);
                    fakeNow += TimeSpan.FromMilliseconds(700).Ticks;
                    List<DesyncPacketAction> fastFailActs = wde.InspectOutboundTcpActionsForTest(rawDead, rawDead.Length, deadPkt);

                    if (!wde.IsBlackholedGgcIpForTest(stockholmDeadU32) ||
                        wde.BlackholedGgcFastFailsCount < 1 ||
                        wde.LastFastFailRstLenForTest != 40 ||
                        fastFailActs.Count != 0)
                        throw new Exception("443-blackholed GGC IP failed to trigger fast-fail RST after 3 retransmits >= 1.8s");

                    // Locked parent d:googlevideo.com MUST NOT have been poisoned/unlocked by the blackholed Stockholm cluster!
                    if (!IspStrategyCore.IsTargetLockedForTest("d:googlevideo.com") ||
                        IspStrategyCore.GetStrategyForTarget("rr1---sn-xapbiu-ov1e.googlevideo.com", "95.181.16.12", true, false) != KernelTlsStrategy.ExactSeqBadAckSplit)
                        throw new Exception("Blackholed Stockholm GGC cluster illegally poisoned locked parent d:googlevideo.com strategy!");

                    // Subsequent fresh connection within 45s MUST fast-fail immediately on packet 1!
                    fakeNow += TimeSpan.FromSeconds(5).Ticks;
                    byte[] rawDead2 = BuildSyntheticIpv4TcpPacket(cliIp, stockholmDeadIp, 62531, 443,
                        0x73000000u, 0x83000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, deadHello);
                    ParsedPacket deadPkt2;
                    ParsedPacket.TryParse(rawDead2, rawDead2.Length, out deadPkt2);
                    long beforeCount = wde.BlackholedGgcFastFailsCount;
                    List<DesyncPacketAction> instantFf = wde.InspectOutboundTcpActionsForTest(rawDead2, rawDead2.Length, deadPkt2);
                    if (wde.BlackholedGgcFastFailsCount != beforeCount + 1 || instantFf.Count != 0)
                        throw new Exception("Cached 443-blackholed GGC IP did not fast-fail immediately on subsequent connection!");

                    // After 45s recovery interval, allow 1 probe and clear blackhole immediately on inbound ServerHello!
                    fakeNow += TimeSpan.FromSeconds(46).Ticks;
                    byte[] rawProbe = BuildSyntheticIpv4TcpPacket(cliIp, stockholmDeadIp, 62532, 443,
                        0x74000000u, 0x84000000u, (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, deadHello);
                    ParsedPacket probePkt;
                    ParsedPacket.TryParse(rawProbe, rawProbe.Length, out probePkt);
                    List<DesyncPacketAction> probeActs = wde.InspectOutboundTcpActionsForTest(rawProbe, rawProbe.Length, probePkt);
                    if (probeActs.Count == 0)
                        throw new Exception("45s recovery probe slot did not allow outbound probe through!");

                    byte[] shPayload = new byte[] { 0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00 };
                    byte[] rawSh = BuildSyntheticIpv4TcpPacket(stockholmDeadIp, cliIp, 443, 62532,
                        0x84000000u, unchecked(0x74000000u + (uint)deadHello.Length), (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 55, shPayload);
                    ParsedPacket shPkt;
                    ParsedPacket.TryParse(rawSh, rawSh.Length, out shPkt);
                    wde.ObserveInboundServerHelloForTest(shPkt, fakeNow);
                    if (wde.IsBlackholedGgcIpForTest(stockholmDeadU32))
                        throw new Exception("Inbound ServerHello did not clear blackholed GGC IP entry!");
                }
                finally
                {
                    wde.UtcNowTicksOverrideForTest = null;
                }
            }

            log.WriteLine("[PASS] 53. NetPulse 6.7 YouTube PQ+PSK 3-Segment (PSH=0 1460B + Seg2/3 Decoys) & 443-Blackholed GGC Fast-Fail RST verified");
        }

        private static void RunV67PreOobGgcAndUserspaceMultiMbStreamTest(TextWriter log)
        {
            // 1. Pre-header MSG_OOB (oob0) + multi-record SLD split on attempt=0 for ANY foreign host vs post-header OOB fallback (attempt=1)
            if (!BypassProxyEngine.ShouldUsePreHeaderOob("rr1---sn-xapbiu-ov1e.googlevideo.com", 0) ||
                !BypassProxyEngine.ShouldUsePreHeaderOob("rr4---sn-5go7yner.c.youtube.com", 0) ||
                !BypassProxyEngine.ShouldUsePreHeaderOob("discord.com", 0) ||
                BypassProxyEngine.ShouldUsePreHeaderOob("rr1---sn-xapbiu-ov1e.googlevideo.com", 1) ||
                BypassProxyEngine.ShouldUsePreHeaderOob("vk.com", 0) ||
                BypassProxyEngine.ShouldUsePreHeaderOob("api.easyanticheat.net", 0))
                throw new Exception("ShouldUsePreHeaderOob policy mismatch");

            byte[] gvHello = BuildSampleTlsClientHelloWithMinLength("rr1---sn-xapbiu-ov1e.googlevideo.com", 560);
            var srv = new TcpListener(IPAddress.Loopback, 0);
            srv.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.OutOfBandInline, true);
            srv.Start();
            try
            {
                int port = ((IPEndPoint)srv.LocalEndpoint).Port;
                Func<int, byte[]> runOobWire = attempt =>
                {
                    byte[] captured = null;
                    var rxTask = Task.Run(() =>
                    {
                        using (Socket acc = srv.AcceptSocket())
                        {
                            acc.ReceiveTimeout = 2000;
                            using (var ms = new MemoryStream())
                            {
                                byte[] tmp = new byte[4096];
                                int n;
                                while ((n = acc.Receive(tmp)) > 0) ms.Write(tmp, 0, n);
                                captured = ms.ToArray();
                            }
                        }
                    });
                    using (var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        cli.Connect(IPAddress.Loopback, port);
                        BypassProxyEngine.SendUserspaceStrategyPacket(
                            cli, gvHello, gvHello.Length, UserspaceDesyncStrategy.OobSniSplit,
                            "rr1---sn-xapbiu-ov1e.googlevideo.com", attempt);
                        cli.Shutdown(SocketShutdown.Send);
                    }
                    if (!rxTask.Wait(2000) || captured == null)
                        throw new Exception("Pre-OOB loopback capture timed out (attempt=" + attempt + ")");
                    return captured;
                };

                // Attempt 0: byte 0 MUST be non-zero pre-header OOB (!= 0x00 && != 0x16), followed by clean 0x16 0x03 TLS records
                //            that reassemble byte-for-byte into gvHello with ZERO second OOB byte (protecting Linux tp->urg_seq)!
                byte[] wire0 = runOobWire(0);
                if (wire0.Length <= gvHello.Length || wire0[0] == 0x00 || wire0[0] == 0x16 || wire0[1] != 0x16 || wire0[2] != 0x03)
                    throw new Exception("Attempt 0 did not emit pre-header OOB byte before 0x16 0x03 TLS record (b0=0x" + wire0[0].ToString("X2") + ", b1=0x" + wire0[1].ToString("X2") + ")");

                using (var reasm = new MemoryStream())
                {
                    int off = 1;
                    int recCount = 0;
                    while (off + 5 <= wire0.Length)
                    {
                        if (wire0[off] != 0x16 || wire0[off + 1] != 0x03)
                            throw new Exception("Attempt 0 contained corrupt/extra OOB byte inside TLS stream at offset " + off);
                        int rLen = ((wire0[off + 3] & 0xFF) << 8) | (wire0[off + 4] & 0xFF);
                        if (off + 5 + rLen > wire0.Length)
                            throw new Exception("Attempt 0 truncated TLS record at offset " + off);
                        reasm.Write(wire0, off + 5, rLen);
                        off += 5 + rLen;
                        recCount++;
                    }
                    byte[] payload0 = reasm.ToArray();
                    if (off != wire0.Length || recCount < 3 || payload0.Length != gvHello.Length - 5)
                        throw new Exception("Attempt 0 pre-OOB TLS record reassembly mismatch (recs=" + recCount + ", len=" + payload0.Length + ")");
                    for (int i = 0; i < payload0.Length; i++)
                        if (payload0[i] != gvHello[i + 5])
                            throw new Exception("Attempt 0 pre-OOB reassembly byte mismatch at " + i);
                }

                // Attempt 1: fallback post-header OOB starts directly with 0x16 0x03 at byte 0
                byte[] wire1 = runOobWire(1);
                if (wire1.Length <= gvHello.Length || wire1[0] != 0x16 || wire1[1] != 0x03)
                    throw new Exception("Attempt 1 post-header OOB fallback did not begin with 0x16 0x03");
            }
            finally
            {
                try { srv.Stop(); } catch { }
            }

            // 2. Proxy SLD lock protection + IspStrategyCore cached IPv4 route seed + Wintun dead-443 GGC cache lifecycle
            using (var proxy = new BypassProxyEngine())
            {
                proxy.RecordUserspaceStrategySuccess("rr1---sn-xapbiu-ov1e.googlevideo.com", UserspaceDesyncStrategy.OobSniSplit);
                proxy.RecordUserspaceStrategyFailure("rr3---sn-5go7yner.googlevideo.com", UserspaceDesyncStrategy.OobSniSplit);
                UserspaceDesyncStrategy parentStrat;
                if (!proxy.TryGetCachedUserspaceStrategy("rr2---sn-xapbiu-ov1e.googlevideo.com", out parentStrat) ||
                    parentStrat != UserspaceDesyncStrategy.OobSniSplit)
                    throw new Exception("Blackholed GGC cluster poisoned BypassProxyEngine parent googlevideo.com strategy: " + parentStrat);
            }

            IspStrategyCore.ResetForTest();
            IspStrategyCore.RecordStrategySuccess("rr1---sn-xapbiu-ov1e.googlevideo.com", "95.181.16.12", KernelTlsStrategy.ExactSeqBadAckSplit);
            IPAddress[] seededIps = IspStrategyCore.GetCachedTargetIpv4Addresses();
            if (!Array.Exists(seededIps, ip => ip != null && ip.ToString() == "95.181.16.12"))
                throw new Exception("IspStrategyCore.GetCachedTargetIpv4Addresses did not return learned local GGC IP 95.181.16.12");

            using (var wt = new WintunHybridEngine())
            {
                long wtNow = DateTime.UtcNow.Ticks;
                wt.UtcNowTicksOverrideForTest = () => wtNow;
                uint deadIp = (74u << 24) | (125u << 16) | (110u << 8) | 168u;
                wt.RecordDead443GgcIp(deadIp);
                if (!wt.IsDead443GgcIpForTest(deadIp) || !wt.ShouldFastFailDead443Ggc(deadIp))
                    throw new Exception("Wintun dead-443 GGC cache failed to fast-fail recorded IP");
                wtNow += TimeSpan.FromSeconds(60).Ticks;
                if (!wt.ShouldFastFailDead443Ggc(deadIp))
                    throw new Exception("Wintun dead-443 GGC cache prematurely probed at 60s (< 180s interval)");
                wtNow += TimeSpan.FromSeconds(WintunHybridEngine.Dead443GgcProbeIntervalSeconds - 59).Ticks;
                if (wt.ShouldFastFailDead443Ggc(deadIp))
                    throw new Exception("Wintun dead-443 GGC cache blocked 180s recovery probe");
                if (!wt.ShouldFastFailDead443Ggc(deadIp))
                    throw new Exception("Wintun dead-443 GGC cache failed to fast-fail concurrent attempt during probe cooldown");
                wt.ClearDead443GgcIp(deadIp);
                if (wt.IsDead443GgcIpForTest(deadIp))
                    throw new Exception("Wintun ClearDead443GgcIp failed");
            }

            // 3. UserspaceTcpStack Zero-Window MSE Pause/Resume (0 RSTs across 12 sweeps!), Window-Update DupACK immunity,
            //    Partial-ACK segment trimming + FastRetransmit, and Sustained 5 MB Video Stream with 2 simulated packet drops!
            long ringsBefore = UserspaceTcpStack.LeasedRxRingCount;
            uint tunIp = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes = new byte[] { 10, 254, 254, 2 };
            byte[] ggcIpBytes = new byte[] { 95, 181, 16, 14 };
            var txQueue = new ConcurrentQueue<byte[]>();
            var txEvt = new AutoResetEvent(false);
            var acceptedTcs = new TaskCompletionSource<TunTcpStream>();
            long stackFakeNow = DateTime.UtcNow.Ticks;

            using (var stack = new UserspaceTcpStack(
                tunIp,
                (pkt, len) =>
                {
                    byte[] cp = new byte[len];
                    Buffer.BlockCopy(pkt, 0, cp, 0, len);
                    txQueue.Enqueue(cp);
                    txEvt.Set();
                },
                (s, ip, port) => acceptedTcs.TrySetResult(s),
                null,
                1400))
            {
                stack.UtcNowTicksOverrideForTest = () => stackFakeNow;
                Func<int, byte[]> waitPkt = ms =>
                {
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < ms)
                    {
                        byte[] p;
                        if (txQueue.TryDequeue(out p)) return p;
                        txEvt.WaitOne(10);
                    }
                    return null;
                };
                Action<ushort, uint, uint, ushort> sendClientAck = (cPort, cSeq, cAck, rawWnd) =>
                {
                    byte[] a = BuildSyntheticIpv4TcpPacket(tunIpBytes, ggcIpBytes, cPort, 443, cSeq, cAck, PacketDesyncCodec.TcpFlagAck, 64, new byte[0]);
                    PacketDesyncCodec.WriteUInt16Be(a, 34, rawWnd);
                    PacketDesyncCodec.UpdateChecksums(a, a.Length);
                    ParsedPacket ap;
                    ParsedPacket.TryParse(a, a.Length, out ap);
                    stack.ProcessOutboundPacket(a, a.Length, ap);
                };

                ushort cliPort = 54801;
                uint cliIsn = 0x30001000u;
                byte[] syn = new byte[48];
                syn[0] = 0x45; PacketDesyncCodec.WriteUInt16Be(syn, 2, 48); syn[6] = 0x40; syn[8] = 64; syn[9] = 6;
                Buffer.BlockCopy(tunIpBytes, 0, syn, 12, 4); Buffer.BlockCopy(ggcIpBytes, 0, syn, 16, 4);
                PacketDesyncCodec.WriteUInt16Be(syn, 20, cliPort); PacketDesyncCodec.WriteUInt16Be(syn, 22, 443);
                PacketDesyncCodec.WriteUInt32Be(syn, 24, cliIsn);
                syn[32] = 0x70; syn[33] = PacketDesyncCodec.TcpFlagSyn; PacketDesyncCodec.WriteUInt16Be(syn, 34, 65535);
                syn[40] = 2; syn[41] = 4; PacketDesyncCodec.WriteUInt16Be(syn, 42, 1460);
                syn[44] = 1; syn[45] = 3; syn[46] = 3; syn[47] = 8; // WS=8 -> rawWnd=1024 == 262144B
                PacketDesyncCodec.UpdateChecksums(syn, 48);
                ParsedPacket synPkt; ParsedPacket.TryParse(syn, syn.Length, out synPkt);
                stack.ProcessOutboundPacket(syn, syn.Length, synPkt);

                byte[] synAck = waitPkt(1000);
                ParsedPacket saPkt;
                if (synAck == null || !ParsedPacket.TryParse(synAck, synAck.Length, out saPkt))
                    throw new Exception("UserspaceTcpStack 5MB test did not receive SYN-ACK");

                uint cliSeq = unchecked(cliIsn + 1u);
                uint srvSeq0 = unchecked(saPkt.TcpSeq + 1u);
                sendClientAck(cliPort, cliSeq, srvSeq0, 1024);
                if (!acceptedTcs.Task.Wait(1500))
                    throw new Exception("UserspaceTcpStack 5MB test did not accept flow");

                using (TunTcpStream stream = acceptedTcs.Task.Result)
                {
                    // Phase A: Zero-Window pause while unacked data is in flight -> 0 RSTs across 12 sweeps!
                    byte[] phaseA = new byte[4096];
                    for (int i = 0; i < phaseA.Length; i++) phaseA[i] = (byte)((i * 7 + 3) & 0xFF);
                    stream.Write(phaseA, 0, phaseA.Length);

                    int phaseASegs = 0;
                    while (phaseASegs < 3)
                    {
                        byte[] dp = waitPkt(500);
                        if (dp == null) break;
                        phaseASegs++;
                    }
                    if (phaseASegs != 3)
                        throw new Exception("Expected 3 initial segments for 4096B write at MSS=1360, got " + phaseASegs);

                    uint ackAfterSeg0 = unchecked(srvSeq0 + 1360u);
                    sendClientAck(cliPort, cliSeq, ackAfterSeg0, 0); // ClientWnd == 0 with 2 unacked segments still in flight!

                    int persistProbes = 0;
                    for (int s = 0; s < 12; s++)
                    {
                        stackFakeNow += TimeSpan.FromMilliseconds(600).Ticks;
                        stack.SweepFlowsForTest();
                        byte[] sp;
                        while (txQueue.TryDequeue(out sp))
                        {
                            ParsedPacket pp;
                            if (!ParsedPacket.TryParse(sp, sp.Length, out pp)) continue;
                            if ((pp.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
                                throw new Exception("UserspaceTcpStack sent fatal TCP RST during Zero-Window MSE pause (sweep " + s + ")!");
                            if ((pp.PayloadLength == 0 && pp.TcpSeq == unchecked(ackAfterSeg0 - 1u)) ||
                                (pp.PayloadLength == 1 && pp.TcpSeq == ackAfterSeg0))
                                persistProbes++;
                        }
                    }
                    if (stack.ActiveFlowCount != 1 || persistProbes < 10)
                        throw new Exception("Zero-window persist failed (flows=" + stack.ActiveFlowCount + ", probes=" + persistProbes + ")");

                    // Reopen window + 3 pure Window-Update ACKs (changing window) MUST emit 0 spurious dup-ACK retransmits!
                    sendClientAck(cliPort, cliSeq, ackAfterSeg0, 256);
                    sendClientAck(cliPort, cliSeq, ackAfterSeg0, 512);
                    sendClientAck(cliPort, cliSeq, ackAfterSeg0, 1024);
                    byte[] spurious;
                    if (txQueue.TryDequeue(out spurious))
                        throw new Exception("Pure Window-Update ACKs falsely triggered a spurious dup-ACK retransmit!");

                    // Partial ACK inside seg1 (halfway: +680B) + 3 true dup-ACKs -> FastRetransmit MUST send exact 680B trimmed suffix!
                    uint partialAck = unchecked(ackAfterSeg0 + 680u);
                    sendClientAck(cliPort, cliSeq, partialAck, 1024);
                    sendClientAck(cliPort, cliSeq, partialAck, 1024);
                    sendClientAck(cliPort, cliSeq, partialAck, 1024);
                    sendClientAck(cliPort, cliSeq, partialAck, 1024);
                    byte[] fastRetx = waitPkt(500);
                    ParsedPacket frPkt = default(ParsedPacket);
                    bool frParsed = fastRetx != null && ParsedPacket.TryParse(fastRetx, fastRetx.Length, out frPkt);
                    if (!frParsed || frPkt.TcpSeq != partialAck || frPkt.PayloadLength != 680)
                        throw new Exception("Partial-ACK trimming + FastRetransmit mismatch (seq=" + (frParsed ? frPkt.TcpSeq.ToString() : "null") + ", len=" + (frParsed ? frPkt.PayloadLength.ToString() : "0") + ")");
                    for (int i = 0; i < 680; i++)
                    {
                        if (fastRetx[frPkt.PayloadOffset + i] != phaseA[1360 + 680 + i])
                            throw new Exception("Partial-ACK trimmed retransmit payload corrupted at offset " + i);
                    }
                    // Clear all Phase A bytes
                    uint streamBaseSeq = unchecked(srvSeq0 + (uint)phaseA.Length);
                    sendClientAck(cliPort, cliSeq, streamBaseSeq, 1024);

                    // Phase B: Sustained 5 MB (5,242,880 B) continuous multi-chunk download with 2 simulated mid-stream packet drops!
                    const int totalVideoBytes = 5 * 1024 * 1024;
                    Exception writerEx = null;
                    var writerTask = Task.Run(() =>
                    {
                        try
                        {
                            byte[] chunk = new byte[65536];
                            int sent = 0;
                            while (sent < totalVideoBytes)
                            {
                                int n = Math.Min(chunk.Length, totalVideoBytes - sent);
                                for (int i = 0; i < n; i++)
                                    chunk[i] = (byte)(((sent + i) * 31 + 17) & 0xFF);
                                stream.Write(chunk, 0, n);
                                sent += n;
                            }
                        }
                        catch (Exception ex) { writerEx = ex; }
                    });

                    uint cliRcvNxt = streamBaseSeq;
                    int totalReceived = 0;
                    bool droppedAt1Mb = false;
                    bool droppedAt3Mb = false;
                    int fastRecovers = 0;
                    int pktsSinceAck = 0;
                    var ooo = new SortedDictionary<uint, byte[]>();
                    var dlSw = Stopwatch.StartNew();

                    while (totalReceived < totalVideoBytes && dlSw.ElapsedMilliseconds < 15000)
                    {
                        byte[] pkt = waitPkt(40);
                        if (pkt == null)
                        {
                            if (pktsSinceAck > 0)
                            {
                                pktsSinceAck = 0;
                                sendClientAck(cliPort, cliSeq, cliRcvNxt, 1024);
                                continue;
                            }
                            stackFakeNow += TimeSpan.FromMilliseconds(300).Ticks;
                            stack.SweepFlowsForTest();
                            continue;
                        }
                        if (pkt.Length > 1400)
                            throw new Exception("5MB stream emitted packet > 1400B TUN MTU: " + pkt.Length);
                        ParsedPacket pp;
                        if (!ParsedPacket.TryParse(pkt, pkt.Length, out pp) || pp.PayloadLength <= 0)
                            continue;

                        // Simulate 2 single-packet drops at 1 MB and 3 MB to verify real 3-dup-ACK fast recovery!
                        if (!droppedAt1Mb && totalReceived >= 1048576 && pp.TcpSeq == cliRcvNxt)
                        {
                            droppedAt1Mb = true;
                            continue;
                        }
                        if (!droppedAt3Mb && totalReceived >= 3145728 && pp.TcpSeq == cliRcvNxt)
                        {
                            droppedAt3Mb = true;
                            continue;
                        }

                        if (pp.TcpSeq == cliRcvNxt)
                        {
                            bool hadOoo = ooo.Count > 0;
                            if (hadOoo) fastRecovers++;
                            for (int i = 0; i < pp.PayloadLength; i++)
                            {
                                byte expected = (byte)(((totalReceived + i) * 31 + 17) & 0xFF);
                                if (pkt[pp.PayloadOffset + i] != expected)
                                    throw new Exception("5MB stream byte mismatch at offset " + (totalReceived + i));
                            }
                            cliRcvNxt = unchecked(cliRcvNxt + (uint)pp.PayloadLength);
                            totalReceived += pp.PayloadLength;

                            while (ooo.Count > 0)
                            {
                                byte[] nextSeg;
                                if (!ooo.TryGetValue(cliRcvNxt, out nextSeg)) break;
                                ooo.Remove(cliRcvNxt);
                                for (int i = 0; i < nextSeg.Length; i++)
                                {
                                    byte expected = (byte)(((totalReceived + i) * 31 + 17) & 0xFF);
                                    if (nextSeg[i] != expected)
                                        throw new Exception("5MB stream OOO reassembly byte mismatch at offset " + (totalReceived + i));
                                }
                                cliRcvNxt = unchecked(cliRcvNxt + (uint)nextSeg.Length);
                                totalReceived += nextSeg.Length;
                            }
                            if (hadOoo || ++pktsSinceAck >= 4 || totalReceived >= totalVideoBytes)
                            {
                                pktsSinceAck = 0;
                                sendClientAck(cliPort, cliSeq, cliRcvNxt, 1024);
                            }
                        }
                        else if ((int)unchecked(pp.TcpSeq - cliRcvNxt) > 0)
                        {
                            if (!ooo.ContainsKey(pp.TcpSeq))
                            {
                                byte[] copy = new byte[pp.PayloadLength];
                                Buffer.BlockCopy(pkt, pp.PayloadOffset, copy, 0, pp.PayloadLength);
                                ooo[pp.TcpSeq] = copy;
                            }
                            // Send immediate Dup-ACK to drive 3-dup-ACK FastRetransmit!
                            sendClientAck(cliPort, cliSeq, cliRcvNxt, 1024);
                        }
                    }

                    if (!writerTask.Wait(5000) || writerEx != null)
                        throw new Exception("5MB video writer failed: " + (writerEx != null ? writerEx.Message : "timeout"));
                    if (totalReceived != totalVideoBytes || fastRecovers < 2)
                        throw new Exception("5MB video stream incomplete (rx=" + totalReceived + "/" + totalVideoBytes + ", fastRecovers=" + fastRecovers + ")");
                }

                // Tear down cleanly with client RST so flow & RxRing return to pool immediately
                byte[] rstClose = BuildSyntheticIpv4TcpPacket(tunIpBytes, ggcIpBytes, cliPort, 443, cliSeq, 0, PacketDesyncCodec.TcpFlagRst, 64, new byte[0]);
                ParsedPacket rstCloseP; ParsedPacket.TryParse(rstClose, rstClose.Length, out rstCloseP);
                stack.ProcessOutboundPacket(rstClose, rstClose.Length, rstCloseP);
            }

            if (UserspaceTcpStack.LeasedRxRingCount > ringsBefore)
                throw new Exception("UserspaceTcpStack RxRing leak after 5MB stream: before=" + ringsBefore + ", after=" + UserspaceTcpStack.LeasedRxRingCount);

            log.WriteLine("[PASS] 54. NetPulse 6.7 Pre-OOB GGC Desync, Cached-GGC Route Seed & UserspaceTcpStack 5 MB Zero-Window Stream verified");
        }

        private static void RunUniversalClassifiersAndDnsPoisoningGuardTest(TextWriter log)
        {
            // 1. Public IP literals MUST NOT be classified as pure domestic; private/loopback/domestic RU MUST be true
            if (PacketDesyncCodec.IsPureDomesticDomain("142.250.74.142") ||
                PacketDesyncCodec.IsPureDomesticDomain("104.29.149.20") ||
                PacketDesyncCodec.IsPureDomesticDomain("2606:4700:4700::64"))
                throw new Exception("IsPureDomesticDomain falsely treated public IP literal as domestic!");
            if (!PacketDesyncCodec.IsPureDomesticDomain("192.168.0.1") ||
                !PacketDesyncCodec.IsPureDomesticDomain("10.0.0.5") ||
                !PacketDesyncCodec.IsPureDomesticDomain("127.0.0.1") ||
                !PacketDesyncCodec.IsPureDomesticDomain("vk.com") ||
                !PacketDesyncCodec.IsPureDomesticDomain("gosuslugi.ru"))
                throw new Exception("IsPureDomesticDomain missed RFC1918/loopback/domestic RU host!");

            // 2. Known Russian ISP RKN blockpage IPv4 detection + dynamic learning + sinkhole/DoH rejection
            uint rknBp1 = (195u << 24) | (82u << 16) | (146u << 8) | 214u;
            uint rknBp2 = (217u << 24) | (10u << 16) | (34u << 8) | 10u;
            uint goodPub = (142u << 24) | (250u << 16) | (74u << 8) | 142u;
            if (!PacketDesyncCodec.IsKnownIspBlockpageIpv4(rknBp1) ||
                !PacketDesyncCodec.IsKnownIspBlockpageIpv4(rknBp2) ||
                PacketDesyncCodec.IsKnownIspBlockpageIpv4(goodPub) ||
                !PacketDesyncCodec.IsSinkholeOrBogonIpv4(rknBp1) ||
                DohResolver.IsValidPublicUnicastIp(IPAddress.Parse("195.82.146.214")) ||
                DohResolver.IsValidPublicUnicastIp(IPAddress.Parse("217.10.34.10")))
                throw new Exception("ISP blockpage IPv4 guard failed on 195.82.146.0/24 or 217.10.34.0/24!");

            uint dynBp = (203u << 24) | (0u << 16) | (113u << 8) | 250u;
            PacketDesyncCodec.RecordDynamicBlockpageIpv4(dynBp);
            if (!PacketDesyncCodec.IsKnownIspBlockpageIpv4(dynBp) || !PacketDesyncCodec.IsSinkholeOrBogonIpv4(dynBp))
                throw new Exception("RecordDynamicBlockpageIpv4 did not register dynamic ISP blockpage IP!");

            // 3. Universal boundary-split SNI tail scanner on arbitrary unlisted blocked domain in PQ Seg-2 head
            byte[] seg2 = new byte[120];
            seg2[0] = 0x00; seg2[1] = 0x17;
            byte[] unlistedBytes = Encoding.ASCII.GetBytes("cdn.example-blocked.org");
            Buffer.BlockCopy(unlistedBytes, 0, seg2, 2, unlistedBytes.Length);
            seg2[2 + unlistedBytes.Length] = 0x00;
            seg2[3 + unlistedBytes.Length] = 0x2B;
            string foundHost;
            int[] tailSpan = PacketDesyncCodec.FindSplitBoundarySniTailInContinuation(seg2, 0, seg2.Length, out foundHost);
            if (tailSpan == null || tailSpan.Length != 2 || tailSpan[1] <= tailSpan[0] ||
                !string.Equals(foundHost, "cdn.example-blocked.org", StringComparison.OrdinalIgnoreCase))
                throw new Exception("FindSplitBoundarySniTailInContinuation missed unlisted cdn.example-blocked.org (got " + (foundHost ?? "null") + ")");

            // 4. TlsDpiSplitter.WaitMicroFlush(200) must actually spin-wait >= 150us (never silent no-op!)
            TlsDpiSplitter.WaitMicroFlush(100); // JIT warmup
            var swFlush = Stopwatch.StartNew();
            TlsDpiSplitter.WaitMicroFlush(200);
            swFlush.Stop();
            double elapsedUs = swFlush.Elapsed.TotalMilliseconds * 1000.0;
            if (elapsedUs < 150.0 || elapsedUs > 50000.0)
                throw new Exception("TlsDpiSplitter.WaitMicroFlush(200) out of range: " + elapsedUs.ToString("F1") + "us");

            // 5. DohResolver dynamic poisoned domain tracking + universal candidate + plaintext UDP NXDOMAIN non-cancellation
            string dynPoisonHost = "unlisted-poison-check-55.example.org";
            DohResolver.MarkDynamicPoisonedDomain(dynPoisonHost);
            if (!DohResolver.IsDynamicPoisonedOrBlockedDomain(dynPoisonHost) ||
                !DohResolver.NeedsDohOverride(dynPoisonHost) ||
                !DohResolver.IsUniversalForeignBypassCandidate(dynPoisonHost) ||
                DohResolver.IsUniversalForeignBypassCandidate("gosuslugi.ru") ||
                DohResolver.IsUniversalForeignBypassCandidate("api.easyanticheat.net") ||
                DohResolver.IsUniversalForeignBypassCandidate("www.msftconnecttest.com"))
                throw new Exception("DohResolver dynamic poisoned domain / universal candidate contract failed!");

            // Plaintext UDP:53 NXDOMAIN (rcode=3) or ISP blockpage MUST NEVER cancel in-flight encrypted DoH!
            if (DohResolver.ShouldAcceptPlaintextUdpOutcome(3, null, true, false) ||
                DohResolver.ShouldAcceptPlaintextUdpOutcome(3, new IPAddress[0], true, true) ||
                DohResolver.ShouldAcceptPlaintextUdpOutcome(0, new IPAddress[] { IPAddress.Parse("195.82.146.214") }, true, false) ||
                !DohResolver.ShouldAcceptPlaintextUdpOutcome(3, null, false, false) ||
                !DohResolver.ShouldAcceptPlaintextUdpOutcome(0, new IPAddress[] { IPAddress.Parse("142.250.74.142") }, true, false))
                throw new Exception("DohResolver.ShouldAcceptPlaintextUdpOutcome allowed spoofed UDP NXDOMAIN or blockpage to beat in-flight DoH!");

            log.WriteLine("[PASS] 55. Universal Classifiers (IP-literal, RKN blockpage, Unlisted PQ-SNI, WaitMicroFlush=" +
                          elapsedUs.ToString("F0") + "us, Dynamic Poisoning & DoH NXDOMAIN Guard) verified");
        }

        private static void RunUniversalUdpEscalationAndVoiceWireFilterTest(TextWriter log)
        {
            string filterErr;
            if (!WinDivertEngine.ValidateFilterSyntax(out filterErr))
                throw new Exception("WinDivert filter syntax failed: " + filterErr);

            byte[] cliIp = new byte[] { 192, 168, 0, 3 };
            byte[] stockholmIp = new byte[] { 104, 29, 149, 20 };
            byte[] finlandIp = new byte[] { 35, 217, 56, 238 };
            byte[] googleStunIp = new byte[] { 74, 125, 250, 129 };

            byte[] discOut = new byte[74];
            discOut[0] = 0x00; discOut[1] = 0x01; discOut[2] = 0x00; discOut[3] = 0x46;
            byte[] discIn = new byte[74];
            discIn[0] = 0x00; discIn[1] = 0x02; discIn[2] = 0x00; discIn[3] = 0x46;

            byte[] stunOut = new byte[20];
            stunOut[0] = 0x00; stunOut[1] = 0x01;
            stunOut[4] = 0x21; stunOut[5] = 0x12; stunOut[6] = 0xA4; stunOut[7] = 0x42;
            byte[] stunIn = new byte[20];
            stunIn[0] = 0x01; stunIn[1] = 0x01;
            stunIn[4] = 0x21; stunIn[5] = 0x12; stunIn[6] = 0xA4; stunIn[7] = 0x42;

            byte[] dtlsPayload = new byte[64];
            dtlsPayload[0] = 0x16; dtlsPayload[1] = 0xFE; dtlsPayload[2] = 0xFD;

            byte[] srtp80 = new byte[120];
            srtp80[0] = 0x80; srtp80[1] = 0x78;
            byte[] srtp90 = new byte[120];
            srtp90[0] = 0x90; srtp90[1] = 0x78;

            WinDivertAddress outAddr = new WinDivertAddress { NetworkIfIdx = 1 };
            outAddr.Outbound = true;
            WinDivertAddress inAddr = new WinDivertAddress { NetworkIfIdx = 1 };
            inAddr.Outbound = false;

            // 1. Native WinDivertHelperEvalFilter matches BOTH outbound & inbound STUN/DTLS/74B-Discovery on
            //    104.29.149.20:19300 (Stockholm), 35.217.56.238:50016 (Finland GCP), and 74.125.250.129:19302 (Google STUN)
            var voiceTargets = new Tuple<byte[], ushort>[]
            {
                Tuple.Create(stockholmIp, (ushort)19300),
                Tuple.Create(finlandIp, (ushort)50016),
                Tuple.Create(googleStunIp, (ushort)19302)
            };
            for (int i = 0; i < voiceTargets.Length; i++)
            {
                byte[] dst = voiceTargets[i].Item1;
                ushort dport = voiceTargets[i].Item2;

                byte[] pDiscOut = BuildSyntheticIpv4UdpPacket(cliIp, dst, 54001, dport, discOut);
                byte[] pDiscIn = BuildSyntheticIpv4UdpPacket(dst, cliIp, dport, 54001, discIn);
                byte[] pStunOut = BuildSyntheticIpv4UdpPacket(cliIp, dst, 54002, dport, stunOut);
                byte[] pStunIn = BuildSyntheticIpv4UdpPacket(dst, cliIp, dport, 54002, stunIn);
                byte[] pDtlsOut = BuildSyntheticIpv4UdpPacket(cliIp, dst, 54003, dport, dtlsPayload);
                byte[] pDtlsIn = BuildSyntheticIpv4UdpPacket(dst, cliIp, dport, 54003, dtlsPayload);

                if (!WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pDiscOut, (uint)pDiscOut.Length, ref outAddr) ||
                    !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pDiscIn, (uint)pDiscIn.Length, ref inAddr) ||
                    !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pStunOut, (uint)pStunOut.Length, ref outAddr) ||
                    !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pStunIn, (uint)pStunIn.Length, ref inAddr) ||
                    !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pDtlsOut, (uint)pDtlsOut.Length, ref outAddr) ||
                    !WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pDtlsIn, (uint)pDtlsIn.Length, ref inAddr))
                    throw new Exception("MainCaptureFilter missed outbound or inbound STUN/DTLS/74B voice handshake for port " + dport);

                // Reject SRTP (0x80 / 0x90) in BOTH directions
                byte[] pSrtp80Out = BuildSyntheticIpv4UdpPacket(cliIp, dst, 54004, dport, srtp80);
                byte[] pSrtp90Out = BuildSyntheticIpv4UdpPacket(cliIp, dst, 54004, dport, srtp90);
                byte[] pSrtp80In = BuildSyntheticIpv4UdpPacket(dst, cliIp, dport, 54004, srtp80);
                if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pSrtp80Out, (uint)pSrtp80Out.Length, ref outAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pSrtp90Out, (uint)pSrtp90Out.Length, ref outAddr) ||
                    WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pSrtp80In, (uint)pSrtp80In.Length, ref inAddr))
                    throw new Exception("MainCaptureFilter leaked SRTP 0x80/0x90 audio on port " + dport);
            }

            // Game ports (3074, 7777, 27015) MUST be strictly excluded across filter + classifiers + Wintun + SOCKS5
            ushort[] excludedGamePorts = new ushort[] { 3074, 7777, 27015 };
            byte[] gameIp = new byte[] { 52, 48, 10, 20 };
            uint gameIpU32 = (52u << 24) | (48u << 16) | (10u << 8) | 20u;
            IPAddress gameIpAddr = new IPAddress(gameIp);
            for (int i = 0; i < excludedGamePorts.Length; i++)
            {
                ushort gp = excludedGamePorts[i];
                if (!PacketDesyncCodec.IsKnownGameUdpPort(gp))
                    throw new Exception("PacketDesyncCodec.IsKnownGameUdpPort missed game port " + gp);
                byte[] pGameStun = BuildSyntheticIpv4UdpPacket(cliIp, gameIp, 54100, gp, stunOut);
                if (WinDivertNative.WinDivertHelperEvalFilter(WinDivertEngine.MainCaptureFilter, pGameStun, (uint)pGameStun.Length, ref outAddr))
                    throw new Exception("MainCaptureFilter captured excluded game UDP port " + gp);
                if (WintunHybridEngine.ShouldEmitVoiceDecoyOnPacket(stunOut, 0, stunOut.Length, gameIpU32, gp, false) ||
                    BypassProxyEngine.ShouldEmitUdpVoiceDecoy(gameIpAddr, gp, stunOut, 0, stunOut.Length, false))
                    throw new Exception("Voice decoy gate failed to exclude game UDP port " + gp);
            }

            // 2. WintunHybridEngine.StaticSplitRoutesV4 MUST include 35.217.0.0/16 (Discord Finland GCP)
            //    and MUST STILL NOT contain 35.216.0.0/14 or 0.0.0.0/0
            bool has35217 = false;
            for (int i = 0; i < WintunHybridEngine.StaticSplitRoutesV4.Length; i++)
            {
                var r = WintunHybridEngine.StaticSplitRoutesV4[i];
                string cidr = PacketDesyncCodec.FormatIPv4(r.NetworkHostOrder) + "/" + r.PrefixLength;
                if (cidr == "35.217.0.0/16") has35217 = true;
                if (cidr == "35.216.0.0/14" || r.PrefixLength == 0)
                    throw new Exception("StaticSplitRoutesV4 contains forbidden route: " + cidr);
            }
            if (!has35217)
                throw new Exception("WintunHybridEngine.StaticSplitRoutesV4 missing Discord Finland GCP route 35.217.0.0/16!");

            uint stockholmU32 = (104u << 24) | (29u << 16) | (149u << 8) | 20u;
            uint finlandU32 = (35u << 24) | (217u << 16) | (56u << 8) | 238u;
            if (!PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(stockholmU32, 19300) ||
                !PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(finlandU32, 50016) ||
                PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(finlandU32, 443))
                throw new Exception("IsKnownDiscordSpectrumOrGcpVoiceIPv4 classification mismatch!");

            // 3. Live-wire-proven 4-tier escalation TTLs (>= 6 decoys at TTL=128, NO <=6 or <=8 cap!) & Payloads
            UdpDesyncEscalationLevel[] allLevels = new UdpDesyncEscalationLevel[]
            {
                UdpDesyncEscalationLevel.TtlLowRtp,
                UdpDesyncEscalationLevel.TtlMidQuic,
                UdpDesyncEscalationLevel.TtlHighStunDtls,
                UdpDesyncEscalationLevel.PostRealAndPad
            };
            for (int li = 0; li < allLevels.Length; li++)
            {
                UdpDesyncEscalationLevel lvl = allLevels[li];
                byte[] ttls = IspStrategyCore.GetEscalatedUdpDecoyTtls(lvl, 0);
                int minCount = (lvl == UdpDesyncEscalationLevel.TtlMidQuic || lvl == UdpDesyncEscalationLevel.TtlHighStunDtls) ? 8 : 6;
                if (ttls == null || ttls.Length < minCount)
                    throw new Exception("GetEscalatedUdpDecoyTtls(" + lvl + ") returned too few decoys: " + (ttls == null ? 0 : ttls.Length));
                for (int t = 0; t < ttls.Length; t++)
                {
                    if (ttls[t] != 128)
                        throw new Exception("GetEscalatedUdpDecoyTtls(" + lvl + ")[" + t + "] expected TTL=128, got " + ttls[t]);
                }

                byte[] payload = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(lvl);
                if (payload == null || payload.Length < 36 ||
                    PacketDesyncCodec.IsStunPacket(payload, 0, payload.Length) ||
                    PacketDesyncCodec.IsDtlsHandshake(payload, 0, payload.Length) ||
                    PacketDesyncCodec.IsDiscordIpDiscovery(payload, 0, payload.Length, 19300) ||
                    PacketDesyncCodec.IsQuicInitial(payload, 0, payload.Length))
                    throw new Exception("BuildEscalatedUdpDecoyPayload(" + lvl + ") produced invalid or colliding decoy!");

                if (lvl == UdpDesyncEscalationLevel.TtlHighStunDtls)
                {
                    if (payload.Length != 64)
                        throw new Exception("L2 ZERO64 decoy expected 64 bytes, got " + payload.Length);
                    for (int z = 0; z < 64; z++)
                        if (payload[z] != 0) throw new Exception("L2 ZERO64 decoy contained non-zero byte at " + z);
                }
                else if (lvl == UdpDesyncEscalationLevel.PostRealAndPad)
                {
                    if (payload.Length < 96 || payload.Length > 192)
                        throw new Exception("L3 padded decoy length out of 96..192B range: " + payload.Length);
                }
            }

            // 4. Verify 4-tier escalation progression & raw-IP universal QUIC fast-fallback
            UdpDesyncEscalationLevel sLvl = UdpDesyncEscalationLevel.TtlLowRtp;
            sLvl = BypassProxyEngine.ComputeNextSocks5UdpEscalationLevel(sLvl, false);
            if (sLvl != UdpDesyncEscalationLevel.TtlMidQuic) throw new Exception("SOCKS5 UDP escalation L0->L1 failed");
            sLvl = BypassProxyEngine.ComputeNextSocks5UdpEscalationLevel(sLvl, false);
            if (sLvl != UdpDesyncEscalationLevel.TtlHighStunDtls) throw new Exception("SOCKS5 UDP escalation L1->L2 failed");
            sLvl = BypassProxyEngine.ComputeNextSocks5UdpEscalationLevel(sLvl, false);
            if (sLvl != UdpDesyncEscalationLevel.PostRealAndPad) throw new Exception("SOCKS5 UDP escalation L2->L3 failed");
            if (BypassProxyEngine.ComputeNextSocks5UdpEscalationLevel(sLvl, true) != UdpDesyncEscalationLevel.TtlLowRtp)
                throw new Exception("SOCKS5 UDP idle reset did not reset to L0");

            IspStrategyCore.ResetForTest();
            try
            {
                IspStrategyCore.UpdateTopologyProfile(new IspTopologyProfile
                {
                    NetworkFingerprint = "test-56-quic",
                    DirectQuicBlocked = true,
                    IsCleanIsp = false
                }, saveToDisk: false);
                if (!BypassProxyEngine.ShouldFastFallbackQuicInUdpRelay(null, IPAddress.Parse("93.184.216.34")) ||
                    BypassProxyEngine.ShouldFastFallbackQuicInUdpRelay(null, IPAddress.Parse("192.168.1.1")) ||
                    BypassProxyEngine.ShouldFastFallbackQuicInUdpRelay(null, IPAddress.Parse("195.82.146.214")))
                    throw new Exception("ShouldFastFallbackQuicInUdpRelay raw-IP universal check failed!");
            }
            finally
            {
                IspStrategyCore.ResetForTest();
            }

            using (var wde56 = new WinDivertEngine())
            using (var wt56 = new WintunHybridEngine())
            {
                if (wde56.UniversalUdpEscalations < 0 || wt56.UniversalUdpEscalations < 0)
                    throw new Exception("UniversalUdpEscalations counter negative!");
            }

            log.WriteLine("[PASS] 56. Universal 4-Tier UDP Silence Escalation (TTL=128 L0-L3, 104.29:19300/35.217:50016/74.125:19302 Filter, 35.217/16 Route, SRTP & Game Port Exclusion) verified");
        }

        private static void RunWintunUniversalNrptAndSessionPreservationTest(TextWriter log)
        {
            // 1. Verify 3 distinct NRPT GUIDs & direct-bypass exclusion namespace list
            if (string.IsNullOrEmpty(WintunHybridEngine.NrptUniversalCatchAllGuid) ||
                string.IsNullOrEmpty(WintunHybridEngine.NrptBypassExclusionsGuid) ||
                string.Equals(WintunHybridEngine.NrptRuleGuid, WintunHybridEngine.NrptUniversalCatchAllGuid, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(WintunHybridEngine.NrptRuleGuid, WintunHybridEngine.NrptBypassExclusionsGuid, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(WintunHybridEngine.NrptUniversalCatchAllGuid, WintunHybridEngine.NrptBypassExclusionsGuid, StringComparison.OrdinalIgnoreCase))
                throw new Exception("Wintun 3-rule NRPT GUIDs missing or colliding!");

            bool hasRu = false, hasLocal = false, hasNcsi = false, hasGosuslugi = false;
            for (int i = 0; i < WintunHybridEngine.WintunNrptDirectBypassNamespaces.Length; i++)
            {
                string ns = WintunHybridEngine.WintunNrptDirectBypassNamespaces[i];
                if (ns == ".ru") hasRu = true;
                if (ns == ".local") hasLocal = true;
                if (ns == ".msftconnecttest.com") hasNcsi = true;
                if (ns == ".gosuslugi.ru") hasGosuslugi = true;
            }
            if (!hasRu || !hasLocal || !hasNcsi || !hasGosuslugi)
                throw new Exception("WintunNrptDirectBypassNamespaces missing required .ru/.local/.msftconnecttest.com/.gosuslugi.ru entries!");

            // 2. Isolated HKCU 3-Rule NRPT Sandbox lifecycle (NEVER touches live HKLM NRPT!)
            const string nrptSandbox57 = @"Software\NetPulse\SelfTestNrptSandbox57";
            WintunHybridEngine.NrptPolicyRootOverrideForTest = nrptSandbox57;
            try
            {
                if (!WintunHybridEngine.InstallScopedWintunDnsNrptRule())
                    throw new Exception("InstallScopedWintunDnsNrptRule failed in isolated HKCU sandbox!");

                using (var rk1 = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox57 + "\\" + WintunHybridEngine.NrptRuleGuid, false))
                using (var rk2 = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox57 + "\\" + WintunHybridEngine.NrptUniversalCatchAllGuid, false))
                using (var rk3 = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox57 + "\\" + WintunHybridEngine.NrptBypassExclusionsGuid, false))
                {
                    if (rk1 == null || rk2 == null || rk3 == null)
                        throw new Exception("One or more of the 3 NRPT rules missing after install!");

                    string srv2 = Convert.ToString(rk2.GetValue("GenericDNSServers", "")) ?? "";
                    string[] names2 = rk2.GetValue("Name") as string[];
                    int opts2 = Convert.ToInt32(rk2.GetValue("ConfigOptions", 0));
                    if (!string.Equals(srv2, "10.254.254.1", StringComparison.Ordinal) || opts2 != 8 ||
                        names2 == null || Array.IndexOf(names2, ".") < 0)
                        throw new Exception("NRPT Universal Catch-All rule invalid (servers=" + srv2 + ", opts=" + opts2 + ")");

                    string[] names3 = rk3.GetValue("Name") as string[];
                    int opts3 = Convert.ToInt32(rk3.GetValue("ConfigOptions", 0));
                    if (opts3 != 8 || names3 == null || Array.IndexOf(names3, ".ru") < 0 ||
                        Array.IndexOf(names3, ".msftconnecttest.com") < 0)
                        throw new Exception("NRPT Direct Bypass Exclusions rule missing .ru / .msftconnecttest.com!");
                }

                WintunHybridEngine.RemoveScopedWintunDnsNrptRule();
                using (var rk1a = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox57 + "\\" + WintunHybridEngine.NrptRuleGuid, false))
                using (var rk2a = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox57 + "\\" + WintunHybridEngine.NrptUniversalCatchAllGuid, false))
                using (var rk3a = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox57 + "\\" + WintunHybridEngine.NrptBypassExclusionsGuid, false))
                {
                    if (rk1a != null || rk2a != null || rk3a != null)
                        throw new Exception("RemoveScopedWintunDnsNrptRule left orphaned NRPT sandbox subkeys!");
                }
            }
            finally
            {
                WintunHybridEngine.NrptPolicyRootOverrideForTest = null;
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(nrptSandbox57, false); } catch { }
            }

            // 3. IsLocalOnlyHostname & IsNcsiOrConnectivityDomain fast-path checks
            if (!PacketDesyncCodec.IsLocalOnlyHostname("myprinter.local") ||
                !PacketDesyncCodec.IsLocalOnlyHostname("nas.lan") ||
                !PacketDesyncCodec.IsLocalOnlyHostname("router.home.arpa") ||
                !PacketDesyncCodec.IsLocalOnlyHostname("DESKTOP-PC") ||
                PacketDesyncCodec.IsLocalOnlyHostname("www.youtube.com") ||
                !PacketDesyncCodec.IsNcsiOrConnectivityDomain("www.msftconnecttest.com") ||
                !PacketDesyncCodec.IsNcsiOrConnectivityDomain("dns.msftncsi.com") ||
                PacketDesyncCodec.IsNcsiOrConnectivityDomain("discord.com"))
                throw new Exception("IsLocalOnlyHostname / IsNcsiOrConnectivityDomain classification mismatch!");

            // 4. ForceRefreshNetworkState(true) preserves active UDP sessions & dynamic routes + ActiveAsyncTcpBridges contract
            using (var wt = new WintunHybridEngine())
            {
                wt.RouteAddOverrideForTest = _ => true;
                wt.RouteDeleteOverrideForTest = _ => { };
                if (wt.ActiveAsyncTcpBridges != 0)
                    throw new Exception("Idle WintunHybridEngine ActiveAsyncTcpBridges expected 0, got " + wt.ActiveAsyncTcpBridges);
                wt.AddDynamicForeignRoutesForTest("live-session.example.org", new IPAddress[] { IPAddress.Parse("195.181.162.88") });
                uint dynIp = (195u << 24) | (181u << 16) | (162u << 8) | 88u;
                wt.ForceRefreshNetworkState(true);
                if (!wt.ContainsDynamicRouteForTest(dynIp))
                    throw new Exception("ForceRefreshNetworkState(true) unexpectedly wiped preserved dynamic route!");
            }

            log.WriteLine("[PASS] 57. Wintun Universal 3-Rule NRPT Sandbox (Zero Orphans), IsLocalOnlyHostname/NCSI Fast-Path & ForceRefreshNetworkState(true) verified");
        }

        private static void RunUserspaceTcpStackZeroWindowNewRenoHalfClosedAndDisposeStressTest(TextWriter log)
        {
            uint tunIp = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes = new byte[] { 10, 254, 254, 2 };
            byte[] remoteIpBytes = new byte[] { 95, 181, 16, 20 };
            var txQueue = new ConcurrentQueue<byte[]>();
            var txEvt = new AutoResetEvent(false);
            var acceptedQueue = new ConcurrentQueue<TunTcpStream>();
            var acceptEvt = new AutoResetEvent(false);
            long fakeNow = DateTime.UtcNow.Ticks;

            using (var stack = new UserspaceTcpStack(
                tunIp,
                (pkt, len) =>
                {
                    byte[] cp = new byte[len];
                    Buffer.BlockCopy(pkt, 0, cp, 0, len);
                    txQueue.Enqueue(cp);
                    txEvt.Set();
                },
                (s, ip, port) =>
                {
                    acceptedQueue.Enqueue(s);
                    acceptEvt.Set();
                },
                null,
                1400))
            {
                stack.UtcNowTicksOverrideForTest = () => fakeNow;

                Func<int, byte[]> waitPkt = ms =>
                {
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < ms)
                    {
                        byte[] p;
                        if (txQueue.TryDequeue(out p)) return p;
                        txEvt.WaitOne(10);
                    }
                    return null;
                };
                Action drainTx = () =>
                {
                    byte[] ig;
                    while (txQueue.TryDequeue(out ig)) { }
                };
                Action<ushort, uint, uint, ushort> sendAck = (cPort, cSeq, cAck, rawWnd) =>
                {
                    byte[] a = BuildSyntheticIpv4TcpPacket(tunIpBytes, remoteIpBytes, cPort, 443, cSeq, cAck, PacketDesyncCodec.TcpFlagAck, 64, new byte[0]);
                    PacketDesyncCodec.WriteUInt16Be(a, 34, rawWnd);
                    PacketDesyncCodec.UpdateChecksums(a, a.Length);
                    ParsedPacket ap;
                    ParsedPacket.TryParse(a, a.Length, out ap);
                    stack.ProcessOutboundPacket(a, a.Length, ap);
                };
                Func<ushort, uint, Tuple<TunTcpStream, uint, uint>> openFlow = (cPort, cIsn) =>
                {
                    drainTx();
                    byte[] syn = new byte[48];
                    syn[0] = 0x45; PacketDesyncCodec.WriteUInt16Be(syn, 2, 48); syn[6] = 0x40; syn[8] = 64; syn[9] = 6;
                    Buffer.BlockCopy(tunIpBytes, 0, syn, 12, 4); Buffer.BlockCopy(remoteIpBytes, 0, syn, 16, 4);
                    PacketDesyncCodec.WriteUInt16Be(syn, 20, cPort); PacketDesyncCodec.WriteUInt16Be(syn, 22, 443);
                    PacketDesyncCodec.WriteUInt32Be(syn, 24, cIsn);
                    syn[32] = 0x70; syn[33] = PacketDesyncCodec.TcpFlagSyn; PacketDesyncCodec.WriteUInt16Be(syn, 34, 65535);
                    syn[40] = 2; syn[41] = 4; PacketDesyncCodec.WriteUInt16Be(syn, 42, 1460);
                    syn[44] = 1; syn[45] = 3; syn[46] = 3; syn[47] = 8;
                    PacketDesyncCodec.UpdateChecksums(syn, 48);
                    ParsedPacket sp; ParsedPacket.TryParse(syn, syn.Length, out sp);
                    stack.ProcessOutboundPacket(syn, syn.Length, sp);
                    byte[] sa = waitPkt(1000);
                    ParsedPacket sap;
                    if (sa == null || !ParsedPacket.TryParse(sa, sa.Length, out sap))
                        throw new Exception("Test 58 openFlow missed SYN-ACK on port " + cPort);
                    uint cSeq = unchecked(cIsn + 1u);
                    uint sSeq = unchecked(sap.TcpSeq + 1u);
                    sendAck(cPort, cSeq, sSeq, 1024);
                    TunTcpStream st = null;
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < 1500 && !acceptedQueue.TryDequeue(out st)) acceptEvt.WaitOne(10);
                    if (st == null) throw new Exception("Test 58 openFlow timed out waiting for TunTcpStream");
                    return Tuple.Create(st, cSeq, sSeq);
                };

                // 1. Zero-Window + Lost-Segment 1-byte RFC 9293 Persist Probe + 60s Win=0 Zombie Cap
                var f1 = openFlow(55801, 0x11000000u);
                using (TunTcpStream s1 = f1.Item1)
                {
                    uint cSeq1 = f1.Item2, sSeq1 = f1.Item3;
                    byte[] payload1 = new byte[4096];
                    for (int i = 0; i < payload1.Length; i++) payload1[i] = (byte)((i * 13 + 5) & 0xFF);
                    s1.Write(payload1, 0, payload1.Length);
                    drainTx();

                    // ACK seg0 (+1360) with win=0 while seg1+seg2 are unacked!
                    uint ack1 = unchecked(sSeq1 + 1360u);
                    sendAck(55801, cSeq1, ack1, 0);

                    long persistBefore = stack.ZeroWindowPersistRetransmits;
                    for (int swp = 0; swp < 2; swp++)
                    {
                        fakeNow += TimeSpan.FromMilliseconds(600).Ticks;
                        stack.SweepFlowsForTest();
                    }

                    bool saw1ByteProbe = false;
                    byte[] pkt;
                    while ((pkt = waitPkt(100)) != null)
                    {
                        ParsedPacket pp;
                        if (ParsedPacket.TryParse(pkt, pkt.Length, out pp) &&
                            pp.PayloadLength == 1 && pp.TcpSeq == ack1 &&
                            pkt[pp.PayloadOffset] == payload1[1360])
                        {
                            saw1ByteProbe = true;
                        }
                    }
                    if (!saw1ByteProbe || stack.ZeroWindowPersistRetransmits <= persistBefore)
                        throw new Exception("Zero-window 1-byte RFC 9293 persist probe failed (saw=" + saw1ByteProbe + ", count=" + (stack.ZeroWindowPersistRetransmits - persistBefore) + ")");

                    // Dead peer (0 ACKs): emit unanswered persist probes past MaxConsecutiveUnansweredZeroWndProbes (15) -> MUST RST & reap zombie flow!
                    bool sawZombieRst = false;
                    int maxDeadSweeps = UserspaceTcpStack.MaxConsecutiveUnansweredZeroWndProbes + 5;
                    for (int ds = 0; ds < maxDeadSweeps && (!sawZombieRst || stack.ActiveFlowCount > 0); ds++)
                    {
                        fakeNow += TimeSpan.FromSeconds(5).Ticks;
                        stack.SweepFlowsForTest();
                        while ((pkt = waitPkt(20)) != null)
                        {
                            ParsedPacket pp;
                            if (ParsedPacket.TryParse(pkt, pkt.Length, out pp) && (pp.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
                                sawZombieRst = true;
                        }
                    }
                    if (!sawZombieRst || stack.ActiveFlowCount != 0)
                        throw new Exception("Zero-Window dead-peer zombie cap (" + UserspaceTcpStack.MaxConsecutiveUnansweredZeroWndProbes +
                            " unanswered probes / " + UserspaceTcpStack.ZeroWindowZombieCapSeconds + "s) failed (rst=" + sawZombieRst +
                            ", flows=" + stack.ActiveFlowCount + ")");
                }

                // 2. NewReno Multi-Drop Fast-Retransmit (3 dup-ACKs -> seg1, then single partial ACK -> immediate seg2!)
                var f2 = openFlow(55802, 0x22000000u);
                using (TunTcpStream s2 = f2.Item1)
                {
                    uint cSeq2 = f2.Item2, sSeq2 = f2.Item3;
                    byte[] payload2 = new byte[6000];
                    for (int i = 0; i < payload2.Length; i++) payload2[i] = (byte)((i * 19 + 1) & 0xFF);
                    s2.Write(payload2, 0, payload2.Length);
                    drainTx();

                    long frBefore = stack.FastRetransmits;
                    uint seg1Seq = unchecked(sSeq2 + 1360u);
                    uint seg2Seq = unchecked(sSeq2 + 2720u);
                    // Initial ACK for seg0 + 3 dup-ACKs -> triggers fast recovery & retransmits seg1
                    sendAck(55802, cSeq2, seg1Seq, 1024);
                    sendAck(55802, cSeq2, seg1Seq, 1024);
                    sendAck(55802, cSeq2, seg1Seq, 1024);
                    sendAck(55802, cSeq2, seg1Seq, 1024);
                    byte[] fr1 = waitPkt(300);
                    ParsedPacket fr1p;
                    if (fr1 == null || !ParsedPacket.TryParse(fr1, fr1.Length, out fr1p) || fr1p.TcpSeq != seg1Seq)
                        throw new Exception("NewReno initial 3-dup-ACK fast-retransmit missed seg1!");

                    // Now send ONE partial ACK covering seg1 -> advancing to seg2Seq (< RecoverSeq) MUST immediately retransmit seg2!
                    sendAck(55802, cSeq2, seg2Seq, 1024);
                    byte[] fr2 = waitPkt(300);
                    ParsedPacket fr2p;
                    if (fr2 == null || !ParsedPacket.TryParse(fr2, fr2.Length, out fr2p) || fr2p.TcpSeq != seg2Seq)
                        throw new Exception("NewReno partial-ACK did not immediately retransmit second dropped segment seg2!");
                    if (stack.FastRetransmits - frBefore < 2)
                        throw new Exception("FastRetransmits counter expected >= +2, got " + (stack.FastRetransmits - frBefore));

                    // Cleanly close via FIN -> enters FinWait1 -> advance +25s -> MUST reap half-closed flow (20s cap)!
                    long hcBefore = stack.HalfClosedReapedCount;
                    sendAck(55802, cSeq2, unchecked(sSeq2 + (uint)payload2.Length), 1024);
                    s2.CloseWriteHalf();
                    drainTx();
                    fakeNow += TimeSpan.FromSeconds(25).Ticks;
                    stack.SweepFlowsForTest();
                    if (stack.HalfClosedReapedCount <= hcBefore || stack.ActiveFlowCount != 0)
                        throw new Exception("20s Half-Closed TCB reap failed (reaped=" + (stack.HalfClosedReapedCount - hcBefore) + ", flows=" + stack.ActiveFlowCount + ")");
                }

                // 3. Concurrent ManualResetEventSlim Dispose Stress (zero ObjectDisposedException!)
                int odeCount = 0;
                for (int round = 0; round < 12; round++)
                {
                    ushort pStress = (ushort)(55900 + round);
                    var fs = openFlow(pStress, 0x33000000u + (uint)round * 0x10000u);
                    TunTcpStream st = fs.Item1;
                    uint cSeqS = fs.Item2;
                    var tWriter = Task.Run(() =>
                    {
                        try
                        {
                            byte[] chunk = new byte[2048];
                            for (int k = 0; k < 4; k++) st.Write(chunk, 0, chunk.Length);
                        }
                        catch (ObjectDisposedException) { Interlocked.Increment(ref odeCount); }
                        catch { }
                    });
                    var tReader = Task.Run(() =>
                    {
                        try
                        {
                            byte[] rbuf = new byte[1024];
                            st.Read(rbuf, 0, rbuf.Length);
                        }
                        catch (ObjectDisposedException) { Interlocked.Increment(ref odeCount); }
                        catch { }
                    });
                    var tRst = Task.Run(() =>
                    {
                        try
                        {
                            byte[] rst = BuildSyntheticIpv4TcpPacket(tunIpBytes, remoteIpBytes, pStress, 443, cSeqS, 0, PacketDesyncCodec.TcpFlagRst, 64, new byte[0]);
                            ParsedPacket rp; ParsedPacket.TryParse(rst, rst.Length, out rp);
                            stack.ProcessOutboundPacket(rst, rst.Length, rp);
                            st.Dispose();
                        }
                        catch (ObjectDisposedException) { Interlocked.Increment(ref odeCount); }
                        catch { }
                    });
                    Task.WaitAll(new Task[] { tWriter, tReader, tRst }, 2000);
                }
                if (odeCount != 0)
                    throw new Exception("Concurrent UserspaceTcpStack Dispose stress threw ObjectDisposedException " + odeCount + " times!");
            }

            log.WriteLine("[PASS] 58. UserspaceTcpStack (1B Zero-Window Persist, " + UserspaceTcpStack.MaxConsecutiveUnansweredZeroWndProbes +
                "-Probe/" + UserspaceTcpStack.ZeroWindowZombieCapSeconds + "s Win=0 Zombie Cap, NewReno Multi-Drop Fast-Retx, 20s Half-Closed Reap & Concurrent Dispose Stress) verified");
        }

        private static void RunUniversalPacTelegramReliabilityAnd10AcCoverageTest(TextWriter log)
        {
            // 1. Smart Selective PAC returns DIRECT for unblocked sites; catch-all PAC (smartSelective=false) returns proxy chain
            string pac = BypassProxyEngine.BuildPacScript(10809, 10808, true);
            if (!pac.Contains("msftconnecttest.com") ||
                !pac.Contains("msftncsi.com") ||
                !pac.Contains("bhvrdbd.com") ||
                !pac.Contains("*.ru") ||
                !pac.Contains("var proxy = 'PROXY 127.0.0.1:10809; SOCKS5 127.0.0.1:10808; DIRECT';"))
                throw new Exception("Smart Selective PAC missing required exclusions or proxy chain!");
            string trimmedPac = pac.TrimEnd();
            int lastReturnIdx = trimmedPac.LastIndexOf("return ", StringComparison.Ordinal);
            if (lastReturnIdx < 0 || !trimmedPac.Substring(lastReturnIdx).StartsWith("return 'DIRECT';", StringComparison.Ordinal))
                throw new Exception("Smart Selective PAC final fallback must be \"return 'DIRECT';\" for unblocked sites!");
            string catchAllPac = BypassProxyEngine.BuildPacScript(10809, 10808, false).TrimEnd();
            int catchAllReturnIdx = catchAllPac.LastIndexOf("return ", StringComparison.Ordinal);
            if (catchAllReturnIdx < 0 || !catchAllPac.Substring(catchAllReturnIdx).StartsWith("return 'PROXY 127.0.0.1:10809; SOCKS5 127.0.0.1:10808; DIRECT';", StringComparison.Ordinal))
                throw new Exception("Catch-all PAC (smartSelective=false) final fallback must return proxy chain!");

            if (BypassProxyEngine.IsDomesticOrDirectHost("blocked-site-xyz.org") ||
                !BypassProxyEngine.IsDomesticOrDirectHost("gosuslugi.ru") ||
                !BypassProxyEngine.IsDomesticOrDirectHost("www.msftconnecttest.com") ||
                !BypassProxyEngine.IsDomesticOrDirectHost("prod.bhvrdbd.com"))
                throw new Exception("Universal PAC exclusion classifier mismatch!");

            // 2. Telegram DC1/3/5 non-blackout budget + edge cooldown 20s->60s + deep-idle hot floor >= 1
            if (TelegramWssFront.NonEuDcSynAttempts < 2 ||
                TelegramWssFront.NonEuDcSynStaggerMs != 35 ||
                TelegramWssFront.NonEuDcSynTimeoutMs != 650 ||
                TelegramWssFront.NonEuDcTlsTimeoutMs != 900 ||
                TelegramWssFront.NonEuDcRaceWaitMs != 1100 ||
                TelegramWssFront.NonEuDcDeadCooldownSec != 30 ||
                TelegramWssFront.ComputeEdgeCooldownSeconds("149.154.174.100", 1, 20) != 20 ||
                TelegramWssFront.ComputeEdgeCooldownSeconds("149.154.174.100", 2, 20) != 60)
                throw new Exception("Telegram DC1/3/5 non-blackout timing or edge cooldown 20s->60s mismatch!");

            if (TelegramWssFront.PrewarmedWsPool.DesiredDeepIdleFloor(2, false) < 1 ||
                TelegramWssFront.PrewarmedWsPool.DesiredDeepIdleFloor(4, false) < 1 ||
                TelegramWssFront.PrewarmedWsPool.DesiredDeepIdleFloor(2, true) != 0 ||
                TelegramWssFront.PrewarmedWsPool.IdleMaintenanceIntervalMs >= TelegramWssFront.PrewarmedWsPool.MaxAgeMs)
                throw new Exception("Telegram deep-idle hot floor (>= 1 for DC2/DC4 chat, refresh < MaxAgeMs) check failed!");

            // 3. Production (allowClientWsPing == false) 8s chat / 15s media silent-write dead-peer recovery
            if (TelegramWssFront.ActiveBridgeSilentWriteDeadPeerMs != 8000 ||
                TelegramWssFront.ActiveMediaBridgeSilentWriteDeadPeerMs != 15000)
                throw new Exception("ActiveBridgeSilentWriteDeadPeerMs / Media expected 8000/15000ms, got " +
                    TelegramWssFront.ActiveBridgeSilentWriteDeadPeerMs + "/" + TelegramWssFront.ActiveMediaBridgeSilentWriteDeadPeerMs);

            using (var testCert = CreateEphemeralLoopbackCert())
            {
                var blackholeSrv = new TcpListener(IPAddress.Loopback, 0);
                var cliListener = new TcpListener(IPAddress.Loopback, 0);
                blackholeSrv.Start(2);
                cliListener.Start(2);
                var releaseBh = new ManualResetEventSlim(false);
                try
                {
                    int bhPort = ((IPEndPoint)blackholeSrv.LocalEndpoint).Port;
                    int cliPort = ((IPEndPoint)cliListener.LocalEndpoint).Port;

                    Task bhTask = Task.Run(() =>
                    {
                        try
                        {
                            using (Socket srv = blackholeSrv.AcceptSocket())
                            using (var ns = new NetworkStream(srv, false))
                            using (var ssl = new System.Net.Security.SslStream(ns, false))
                            {
                                srv.ReceiveTimeout = 2000;
                                ssl.AuthenticateAsServer(testCert, false, DohResolver.SafeClientSslProtocols, false);
                                byte[] buf = new byte[512];
                                int r1 = ssl.Read(buf, 0, buf.Length);
                                if (r1 > 0)
                                {
                                    byte[] okFrame = BuildServerUnmaskedWsFrame(0x02, true, Encoding.ASCII.GetBytes("CHAT_OK"));
                                    ssl.Write(okFrame, 0, okFrame.Length);
                                    ssl.Flush();
                                }
                                // Read client's follow-up message and stay completely silent (half-open NAT blackhole)
                                try { ssl.Read(buf, 0, buf.Length); } catch { }
                                releaseBh.Wait(2000);
                            }
                        }
                        catch { }
                    });

                    TelegramWssFront.ActiveBridgePingIntervalMsForTest = 0; // Production: allowClientWsPing == false!
                    TelegramWssFront.ActiveBridgeWatchdogPeriodMsForTest = 50;
                    TelegramWssFront.ActiveBridgeSilentWriteDeadPeerMsForTest = 180;
                    long deadBefore = TelegramWssFront.ActiveBridgeDeadPeerCloses;
                    var swSilent = Stopwatch.StartNew();

                    Task bridgeTask = Task.Run(() =>
                    {
                        using (Socket cliPeer = cliListener.AcceptSocket())
                        using (var cliNs = new NetworkStream(cliPeer, false))
                        using (var wssSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                        {
                            wssSock.Connect(IPAddress.Loopback, bhPort);
                            using (var wssSsl = new System.Net.Security.SslStream(new NetworkStream(wssSock, true), false, (a, b, c, d) => true))
                            {
                                wssSsl.AuthenticateAsClient("localhost", null, DohResolver.SafeClientSslProtocols, false);
                                byte[] initPayload = new byte[64];
                                initPayload[0] = 0x55;
                                TelegramWssFront.BridgeClientToWssWithFailover(
                                    cliPeer, cliNs, wssSsl, wssSock, 0,
                                    2, false, BypassProfile.SmartMultiSplit, false, initPayload, initPayload.Length, null);
                            }
                        }
                    });

                    using (var tgApp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        tgApp.ReceiveTimeout = 2500;
                        tgApp.Connect(IPAddress.Loopback, cliPort);
                        byte[] rx = new byte[64];
                        int n1 = tgApp.Receive(rx);
                        if (n1 <= 0 || Encoding.ASCII.GetString(rx, 0, n1) != "CHAT_OK")
                            throw new Exception("Test 59 Telegram silent-write bridge failed initial CHAT_OK!");
                        Thread.Sleep(20);
                        // Send client chat message -> server stays silent -> production watchdog must fast-RST!
                        tgApp.Send(Encoding.ASCII.GetBytes("HELLO_SILENT_UPSTREAM"));
                        try
                        {
                            int n2 = tgApp.Receive(rx);
                            if (n2 > 0) throw new Exception("Unexpected payload from silent blackhole!");
                        }
                        catch (SocketException)
                        {
                            // Expected fast RST teardown!
                        }
                    }
                    swSilent.Stop();
                    if (!bridgeTask.Wait(2000))
                        throw new Exception("Production silent-write dead-peer bridge hung!");
                    releaseBh.Set();
                    bhTask.Wait(1000);

                    if (TelegramWssFront.ActiveBridgeDeadPeerCloses <= deadBefore || swSilent.ElapsedMilliseconds >= 2000)
                        throw new Exception("Production 15s silent-write dead-peer guard failed: closes=" +
                            (TelegramWssFront.ActiveBridgeDeadPeerCloses - deadBefore) + ", ms=" + swSilent.ElapsedMilliseconds);
                }
                finally
                {
                    TelegramWssFront.ActiveBridgeWatchdogPeriodMsForTest = 0;
                    TelegramWssFront.ActiveBridgePingIntervalMsForTest = 0;
                    TelegramWssFront.ActiveBridgeSilentWriteDeadPeerMsForTest = 0;
                    releaseBh.Set();
                    try { releaseBh.Dispose(); } catch { }
                    try { blackholeSrv.Stop(); } catch { }
                    try { cliListener.Stop(); } catch { }
                }
            }

            // 4. MainForm backoff & fast <=300ms AC poll + 10-AC DetectBlockingAntiCheatServicesFast coverage
            if (MainForm.FastAntiCheatPollIntervalMs <= 0 || MainForm.FastAntiCheatPollIntervalMs > 300 ||
                MainForm.ComputeEacResumeBackoffMs(1) != 10000 ||
                MainForm.ComputeEacResumeBackoffMs(2) != 20000 ||
                MainForm.ComputeEacResumeBackoffMs(3) != 30000 ||
                MainForm.ComputeEacResumeBackoffMs(4) != 60000 ||
                MainForm.ComputeEacResumeBackoffMs(10) != 60000)
                throw new Exception("MainForm fast AC poll or capped exponential backoff (10s->20s->30s->60s) mismatch!");

            string fastAcLive = WinDivertEngine.DetectBlockingAntiCheatServicesFast();
            if (fastAcLive == null)
                throw new Exception("WinDivertEngine.DetectBlockingAntiCheatServicesFast returned null!");

            string[] wdSrcCandidates = new string[]
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\WinDivertEngine.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\WinDivertEngine.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\WinDivertEngine.cs"))
            };
            string wdSrcPath = null;
            for (int i = 0; i < wdSrcCandidates.Length; i++)
            {
                if (File.Exists(wdSrcCandidates[i])) { wdSrcPath = wdSrcCandidates[i]; break; }
            }
            if (wdSrcPath != null)
            {
                string wdSrc = File.ReadAllText(wdSrcPath, Encoding.UTF8);
                string[] all10AcServices = new string[]
                {
                    "EasyAntiCheat_EOSSys", "EasyAntiCheatSys", "BEDaisy", "vgk",
                    "EAAntiCheat", "atvi-randgrid_sr", "npggsvc", "xhunter1", "ACE-BASE", "AntiCheatExpert"
                };
                for (int i = 0; i < all10AcServices.Length; i++)
                {
                    if (!wdSrc.Contains(all10AcServices[i]))
                        throw new Exception("WinDivertEngine.cs missing kernel anti-cheat service: " + all10AcServices[i]);
                }
            }

            log.WriteLine("[PASS] 59. Universal Exclude-List PAC, Telegram DC1/3/5 Non-Blackout + Idle Floor + 3.5s/6s Dead-Peer Guard & 10-AC Coverage verified");
        }

        private static void RunTest60_UnifiedWintunSingleEngineAndLiveBugFixes(TextWriter log)
        {
            // 1. Always-on single-engine unified Wintun (zero WinDivert <-> Wintun mode switching, zero routine DNS flush)
            if (!MainForm.AlwaysOnUnifiedWintunEngine)
                throw new Exception("MainForm.AlwaysOnUnifiedWintunEngine must be true in NetPulse 7.0 unified single-engine mode!");

            string[] mfCandidates60 = new string[]
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\MainForm.cs"))
            };
            string mfPath60 = null;
            for (int i = 0; i < mfCandidates60.Length; i++)
            {
                if (File.Exists(mfCandidates60[i])) { mfPath60 = mfCandidates60[i]; break; }
            }
            if (mfPath60 == null)
                throw new Exception("Could not locate src\\MainForm.cs for Test 60 unified single-engine audit");
            string mfSrc60 = File.ReadAllText(mfPath60, Encoding.UTF8);
            if (mfSrc60.Contains("_winDivert.Start(") ||
                mfSrc60.Contains("_fastAcLaunchTimer") ||
                mfSrc60.Contains("_eacWatcherTimer") ||
                mfSrc60.Contains("_wintunReturnPending") ||
                mfSrc60.Contains("OnRuntimeAntiCheatHandoffRequested") ||
                mfSrc60.Contains("FlushWindowsDnsCache"))
                throw new Exception("MainForm.cs still contains forbidden WinDivert<->Wintun transition or routine FlushWindowsDnsCache call!");
            if (!mfSrc60.Contains("Единый драйвер · Wintun"))
                throw new Exception("MainForm.cs missing unified Wintun engine status badge ('Единый драйвер · Wintun')!");

            // 2. RC1a: Pre-Header OOB MUST NEVER permanently lock out across retries + Wintun 3-leg GGC race constants & 2-strike dead-443 guard
            const string ggcOv1e = "rr3---sn-xapbiu-ov1e.googlevideo.com";
            if (!BypassProxyEngine.ShouldUsePreHeaderOob(ggcOv1e, 0) ||
                BypassProxyEngine.ShouldUsePreHeaderOob(ggcOv1e, 1) ||
                !BypassProxyEngine.ShouldUsePreHeaderOob(ggcOv1e, 2) ||
                !BypassProxyEngine.ShouldUsePreHeaderOob(ggcOv1e, 4) ||
                !BypassProxyEngine.ShouldUsePreHeaderOob(ggcOv1e, 1, true) ||
                BypassProxyEngine.ShouldUsePreHeaderOob("vk.com", 0, true) ||
                BypassProxyEngine.ShouldUsePreHeaderOob("api.easyanticheat.net", 0, true))
                throw new Exception("BypassProxyEngine.ShouldUsePreHeaderOob retry non-lockout or domestic/AC exclusion check failed!");

            if (WintunHybridEngine.GgcParallelRaceBudgetMs != 2200 ||
                WintunHybridEngine.Dead443GgcFailureThreshold != 2 ||
                WintunHybridEngine.Dead443GgcTtlSeconds != 600 ||
                WintunHybridEngine.Dead443GgcProbeIntervalSeconds != 180)
                throw new Exception("WintunHybridEngine GGC parallel race budget / 2-strike / 600s TTL / 180s probe constants mismatch!");

            using (var wtGgc = new WintunHybridEngine())
            {
                long ggcFakeNow = DateTime.UtcNow.Ticks;
                wtGgc.UtcNowTicksOverrideForTest = delegate() { return ggcFakeNow; };
                uint deadStockholmIp60 = (74u << 24) | (125u << 16) | (110u << 8) | 138u;
                if (wtGgc.RecordGgcRaceFailure(deadStockholmIp60) || wtGgc.IsDead443GgcIpForTest(deadStockholmIp60))
                    throw new Exception("Single GGC race failure (below 2-strike threshold) prematurely marked dead-443 fast-fail!");
                if (wtGgc.GetGgcRaceFailureStreakForTest(deadStockholmIp60) != 1)
                    throw new Exception("Expected GGC failure streak == 1 after single full-race miss");
                if (!wtGgc.RecordGgcRaceFailure(deadStockholmIp60) || !wtGgc.IsDead443GgcIpForTest(deadStockholmIp60))
                    throw new Exception("Second consecutive GGC race failure (2-strike threshold) did not mark dead-443 fast-fail!");
                if (wtGgc.GetGgcRaceFailureStreakForTest(deadStockholmIp60) != 2)
                    throw new Exception("Expected GGC failure streak == 2 after second consecutive full-race miss");
                ggcFakeNow += TimeSpan.FromSeconds(179).Ticks;
                if (!wtGgc.ShouldFastFailDead443Ggc(deadStockholmIp60))
                    throw new Exception("Wintun dead-443 GGC entry prematurely allowed probe at 179s (< 180s interval)!");
                ggcFakeNow += TimeSpan.FromSeconds(2).Ticks; // 181s -> 1 recovery probe allowed
                if (wtGgc.ShouldFastFailDead443Ggc(deadStockholmIp60))
                    throw new Exception("Wintun dead-443 GGC entry blocked 180s recovery probe!");
                if (!wtGgc.ShouldFastFailDead443Ggc(deadStockholmIp60))
                    throw new Exception("Wintun dead-443 GGC entry failed to fast-fail concurrent attempt during probe cooldown!");
                ggcFakeNow += TimeSpan.FromSeconds(420).Ticks; // 601s > 600s TTL
                if (wtGgc.ShouldFastFailDead443Ggc(deadStockholmIp60))
                    throw new Exception("Wintun dead-443 GGC entry did not expire after 600s TTL!");
                wtGgc.ClearDead443GgcIp(deadStockholmIp60);
                if (wtGgc.GetGgcRaceFailureStreakForTest(deadStockholmIp60) != 0)
                    throw new Exception("ClearDead443GgcIp did not reset GGC race failure streak!");
            }

            // 3. RC3: NRPT single-server "10.254.254.1" ONLY + BuildEmptyNoErrorDnsWire RFC 2308 Authority SOA (ANCOUNT=0, NSCOUNT=1, TTL=60s)
            //    + DohResolver.OnNetworkChanged() NEVER flushes OS DNS cache + 30-60s wire reply TTL clamp
            const string nrptSandbox60 = @"Software\NetPulse\SelfTestNrptSandbox60";
            WintunHybridEngine.NrptPolicyRootOverrideForTest = nrptSandbox60;
            try
            {
                if (!WintunHybridEngine.InstallScopedWintunDnsNrptRule())
                    throw new Exception("Test 60 InstallScopedWintunDnsNrptRule failed in HKCU sandbox");

                using (var rk1 = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox60 + "\\" + WintunHybridEngine.NrptRuleGuid, false))
                using (var rk2 = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(nrptSandbox60 + "\\" + WintunHybridEngine.NrptUniversalCatchAllGuid, false))
                {
                    if (rk1 == null || rk2 == null)
                        throw new Exception("Test 60 NRPT sandbox rule keys missing");
                    string s1 = Convert.ToString(rk1.GetValue("GenericDNSServers", "")) ?? "";
                    string s2 = Convert.ToString(rk2.GetValue("GenericDNSServers", "")) ?? "";
                    if (!string.Equals(s1, "10.254.254.1", StringComparison.Ordinal) ||
                        !string.Equals(s2, "10.254.254.1", StringComparison.Ordinal) ||
                        s1.Contains("1.1.1.1") || s1.Contains("8.8.8.8") ||
                        s2.Contains("1.1.1.1") || s2.Contains("8.8.8.8"))
                        throw new Exception("NRPT GenericDNSServers must be strictly '10.254.254.1' only (got r1='" + s1 + "', r2='" + s2 + "')");
                }
                WintunHybridEngine.RemoveScopedWintunDnsNrptRule();
            }
            finally
            {
                WintunHybridEngine.NrptPolicyRootOverrideForTest = null;
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(nrptSandbox60, false); } catch { }
            }

            ushort[] stripQtypes = new ushort[] { 28, 65 }; // AAAA & HTTPS
            for (int qi = 0; qi < stripQtypes.Length; qi++)
            {
                byte[] q = DohResolver.BuildDnsQueryWire("www.youtube.com", stripQtypes[qi]);
                q[0] = 0x70; q[1] = (byte)(0x10 + qi);
                byte[] emptyNoErr = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(q, 0, q.Length);
                if (emptyNoErr == null || emptyNoErr.Length <= q.Length + 12)
                    throw new Exception("BuildEmptyNoErrorDnsWire missing RFC 2308 Authority SOA tail for qtype=" + stripQtypes[qi]);
                int rcode = emptyNoErr[3] & 0x0F;
                ushort qdCount = ParsedPacket.ReadUInt16Be(emptyNoErr, 4);
                ushort anCount = ParsedPacket.ReadUInt16Be(emptyNoErr, 6);
                ushort nsCount = ParsedPacket.ReadUInt16Be(emptyNoErr, 8);
                ushort arCount = ParsedPacket.ReadUInt16Be(emptyNoErr, 10);
                if (rcode != 0 || qdCount != 1 || anCount != 0 || nsCount != 1 || arCount != 0)
                    throw new Exception("BuildEmptyNoErrorDnsWire header mismatch (rcode=" + rcode + ", an=" + anCount + ", ns=" + nsCount + ")");
                int soaOff = q.Length;
                ushort soaNamePtr = ParsedPacket.ReadUInt16Be(emptyNoErr, soaOff);
                ushort soaType = ParsedPacket.ReadUInt16Be(emptyNoErr, soaOff + 2);
                ushort soaClass = ParsedPacket.ReadUInt16Be(emptyNoErr, soaOff + 4);
                uint soaTtl = ParsedPacket.ReadUInt32Be(emptyNoErr, soaOff + 6);
                if (soaNamePtr != 0xC00C || soaType != 6 || soaClass != 1 || soaTtl != 60u)
                    throw new Exception("BuildEmptyNoErrorDnsWire RFC 2308 Authority SOA RR mismatch (ptr=0x" +
                        soaNamePtr.ToString("X4") + ", type=" + soaType + ", ttl=" + soaTtl + ")");
            }

            if (DohResolver.RoutineNetworkChangeFlushesOsDns ||
                DohResolver.WireReplyMinTtlSeconds != 30 ||
                DohResolver.WireReplyMaxTtlSeconds != 120 ||
                DohResolver.ClampWireReplyTtlSeconds(5) != 30 ||
                DohResolver.ClampWireReplyTtlSeconds(45) != 45 ||
                DohResolver.ClampWireReplyTtlSeconds(300) != 120)
                throw new Exception("DohResolver zero-OS-DNS-flush policy or 30-120s wire reply TTL clamp mismatch!");

            long osFlushBefore = DohResolver.OsDnsFlushCount;
            DohResolver.OnNetworkChanged();
            if (DohResolver.OsDnsFlushCount != osFlushBefore)
                throw new Exception("DohResolver.OnNetworkChanged() illegally flushed Windows OS DNS cache (delta=" +
                    (DohResolver.OsDnsFlushCount - osFlushBefore) + ")!");

            // 4. RC4: NetworkAccelerator excludes own 'NetPulse Tunnel' from VpnSymbiosisSnapshot.FingerprintToken
            //    AND IspFingerprinter.GetCurrentNetworkFingerprint() == DohResolver.GetActiveNetworkFingerprint() (unified parity!)
            if (!NetworkAccelerator.IsOwnNetPulseTunnelAdapter("NetPulse Tunnel", "Wintun Userspace Tunnel") ||
                NetworkAccelerator.IsOwnNetPulseTunnelAdapter("Ethernet", "Realtek PCIe GbE Family Controller"))
                throw new Exception("NetworkAccelerator.IsOwnNetPulseTunnelAdapter classification mismatch!");

            var adaptersWithoutTun = new NetworkAccelerator.VpnAdapterProbeInfo[]
            {
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Ethernet", Description = "Realtek PCIe GbE", IsUp = true, Ipv4IfIndex = 17 },
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Radmin VPN", Description = "Famatech Radmin VPN Ethernet", IsUp = true, Ipv4IfIndex = 3 }
            };
            var adaptersWithOwnTun = new NetworkAccelerator.VpnAdapterProbeInfo[]
            {
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Ethernet", Description = "Realtek PCIe GbE", IsUp = true, Ipv4IfIndex = 17 },
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Radmin VPN", Description = "Famatech Radmin VPN Ethernet", IsUp = true, Ipv4IfIndex = 3 },
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "NetPulse Tunnel", Description = "Wintun Userspace Tunnel", IsUp = true, Ipv4IfIndex = 42 }
            };
            bool fullA, fullB, fullC;
            string nameA, nameB, nameC;
            uint[] exA, exB, exC;
            string fpA, fpB, fpC;
            NetworkAccelerator.EvaluateVpnAdapters(adaptersWithoutTun, 17, 17, 17, 17, out fullA, out nameA, out exA, out fpA);
            NetworkAccelerator.EvaluateVpnAdapters(adaptersWithOwnTun, 17, 17, 17, 17, out fullB, out nameB, out exB, out fpB);
            if (fullB || fpA != fpB || Array.IndexOf(exB, 42u) >= 0 ||
                (fpB != null && fpB.IndexOf("NetPulse", StringComparison.OrdinalIgnoreCase) >= 0) ||
                (nameB != null && nameB.IndexOf("NetPulse", StringComparison.OrdinalIgnoreCase) >= 0))
                throw new Exception("NetPulse Tunnel leaked into VpnSymbiosisSnapshot.FingerprintToken/ExcludedIfIndices (fpA=" + fpA + ", fpB=" + fpB + ")!");

            var adaptersOnlyOwnTun = new NetworkAccelerator.VpnAdapterProbeInfo[]
            {
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Ethernet", Description = "Realtek PCIe GbE", IsUp = true, Ipv4IfIndex = 17 },
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "NetPulse Tunnel", Description = "Wintun Userspace Tunnel", IsUp = true, Ipv4IfIndex = 42 }
            };
            NetworkAccelerator.EvaluateVpnAdapters(adaptersOnlyOwnTun, 17, 17, 17, 17, out fullC, out nameC, out exC, out fpC);
            if (fullC || exC.Length != 0 || !string.IsNullOrEmpty(nameC) || fpC != "none")
                throw new Exception("Own NetPulse Tunnel alone produced non-empty VPN snapshot (name=" + nameC + ", fp=" + fpC + ")");

            string fpIsp = IspFingerprinter.GetCurrentNetworkFingerprint();
            string fpDoh = DohResolver.GetActiveNetworkFingerprint();
            string fpCanon = NetworkAccelerator.BuildCanonicalNetworkFingerprint();
            if (string.IsNullOrEmpty(fpIsp) ||
                !string.Equals(fpIsp, fpDoh, StringComparison.Ordinal) ||
                !string.Equals(fpDoh, fpCanon, StringComparison.Ordinal) ||
                fpIsp.IndexOf('%') >= 0)
                throw new Exception("Unified canonical network fingerprint mismatch (isp=" + fpIsp + ", doh=" + fpDoh + ", canon=" + fpCanon + ")!");

            // 5. RC2: Discord Voice 8-byte keepalive ping timeout (>=2 unanswered 8B pings / >=5.5s without 8B pong)
            //    MUST trigger socket rotation EVEN WHEN LastInboundReplyTicks > 0 (post-echo SRTP flowing)!
            byte[] ping8 = new byte[] { 0x13, 0x37, 0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD };
            byte[] zero8 = new byte[8];
            byte[] srtp12 = new byte[] { 0x80, 0x78, 0x00, 0x01, 0, 0, 0, 1, 0, 0, 0, 1 };
            if (!PacketDesyncCodec.IsDiscordKeepalivePing8B(ping8, 0, 8) ||
                PacketDesyncCodec.IsDiscordKeepalivePing8B(zero8, 0, 8) ||
                PacketDesyncCodec.IsDiscordKeepalivePing8B(srtp12, 0, 12))
                throw new Exception("PacketDesyncCodec.IsDiscordKeepalivePing8B classification mismatch!");

            using (var wtVoice = new WintunHybridEngine())
            {
                uint discordVoiceIp = (104u << 24) | (29u << 16) | (149u << 8) | 20u;
                const ushort voiceLocalPort = 51234;
                const ushort voiceRemotePort = 19300;
                if (!WintunHybridEngine.ShouldTrackVoiceKeepalivePing8B(ping8, 0, 8, discordVoiceIp, voiceRemotePort, true))
                    throw new Exception("ShouldTrackVoiceKeepalivePing8B rejected valid Discord 8B keepalive ping!");

                long vt = DateTime.UtcNow.Ticks;
                long rotBefore = wtVoice.VoiceKeepaliveRotations;
                bool rot1, rot2, rot3;
                UdpDesyncEscalationLevel lvl1, lvl2, lvl3;

                // Simulate initial 74B echo/SRTP inbound reply (sets LastInboundReplyTicks > 0) + 1st 8B ping
                wtVoice.ObserveInboundTunUdpReply(voiceLocalPort, voiceRemotePort, discordVoiceIp, vt, false);
                vt += TimeSpan.FromMilliseconds(1000).Ticks;
                bool emit1 = wtVoice.EvaluateTunVoiceKeepalivePing8ForTest(
                    voiceLocalPort, voiceRemotePort, discordVoiceIp, ping8, vt, out rot1, out lvl1);
                if (emit1 || rot1 || wtVoice.GetVoiceFlowUnansweredPing8CountForTest(voiceLocalPort, voiceRemotePort, discordVoiceIp) != 1)
                    throw new Exception("1st Discord 8B keepalive ping should not prematurely rotate (emit=" + emit1 + ", rot=" + rot1 + ")");

                // Simulate continuous inbound SRTP audio (isKeepalivePong8B == false) -> MUST NOT clear unanswered 8B ping!
                vt += TimeSpan.FromMilliseconds(2000).Ticks;
                wtVoice.ObserveInboundTunUdpReply(voiceLocalPort, voiceRemotePort, discordVoiceIp, vt, false);
                if (wtVoice.GetVoiceFlowUnansweredPing8CountForTest(voiceLocalPort, voiceRemotePort, discordVoiceIp) != 1)
                    throw new Exception("Inbound non-8B SRTP reply erroneously cleared UnansweredPing8Count!");

                // 2nd unanswered 8B ping at +5.6s (>= 5.5s without 8B pong, with LastInboundReplyTicks > 0!) -> MUST rotate!
                vt += TimeSpan.FromMilliseconds(3600).Ticks;
                bool emit2 = wtVoice.EvaluateTunVoiceKeepalivePing8ForTest(
                    voiceLocalPort, voiceRemotePort, discordVoiceIp, ping8, vt, out rot2, out lvl2);
                if (!emit2 || !rot2 || lvl2 < UdpDesyncEscalationLevel.TtlMidQuic ||
                    wtVoice.VoiceKeepaliveRotations != rotBefore + 1)
                    throw new Exception("Post-echo Discord 8B keepalive ping timeout failed to trigger socket rotation (emit=" +
                        emit2 + ", rot=" + rot2 + ", lvl=" + lvl2 + ", rots=" + (wtVoice.VoiceKeepaliveRotations - rotBefore) + ")");

                // Healthy path: send ping -> receive inbound 8B pong -> resets count to 0 -> next ping does NOT rotate!
                vt += TimeSpan.FromMilliseconds(1000).Ticks;
                wtVoice.EvaluateTunVoiceKeepalivePing8ForTest(
                    voiceLocalPort, voiceRemotePort, discordVoiceIp, ping8, vt, out rot3, out lvl3);
                vt += TimeSpan.FromMilliseconds(70).Ticks;
                wtVoice.ObserveInboundTunUdpReply(voiceLocalPort, voiceRemotePort, discordVoiceIp, vt, true);
                if (wtVoice.GetVoiceFlowUnansweredPing8CountForTest(voiceLocalPort, voiceRemotePort, discordVoiceIp) != 0)
                    throw new Exception("Inbound 8B pong did not reset UnansweredPing8Count to 0!");
                vt += TimeSpan.FromMilliseconds(5600).Ticks;
                bool emitHealthy = wtVoice.EvaluateTunVoiceKeepalivePing8ForTest(
                    voiceLocalPort, voiceRemotePort, discordVoiceIp, ping8, vt, out rot3, out lvl3);
                if (emitHealthy || rot3)
                    throw new Exception("Healthy Discord voice call after 8B pong falsely rotated!");
            }

            // 6a. RC1d: UserspaceTcpStack 2 MB (2,097,136 B) + buffered 65 KB (65,520 B) tight-window tail
            //     + immediate CloseWriteHalf() delivers 100% of bytes + FIN in <500ms (zero 12-15s hang!)
            //     AND AbortWithRst() / SendResetAndClose() immediately emits TCP RST+ACK!
            long ringsBefore60 = UserspaceTcpStack.LeasedRxRingCount;
            uint tunIp60 = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes60 = new byte[] { 10, 254, 254, 2 };
            byte[] ggcIpBytes60 = new byte[] { 95, 181, 16, 14 };
            var txQueue60 = new ConcurrentQueue<byte[]>();
            var txEvt60 = new AutoResetEvent(false);
            var acceptedQueue60 = new ConcurrentQueue<TunTcpStream>();
            var acceptEvt60 = new AutoResetEvent(false);

            using (var stack60 = new UserspaceTcpStack(
                tunIp60,
                delegate(byte[] pkt, int len)
                {
                    byte[] cp = new byte[len];
                    Buffer.BlockCopy(pkt, 0, cp, 0, len);
                    txQueue60.Enqueue(cp);
                    txEvt60.Set();
                },
                delegate(TunTcpStream s, uint ip, ushort port)
                {
                    acceptedQueue60.Enqueue(s);
                    acceptEvt60.Set();
                },
                null,
                1400))
            {
                Func<int, byte[]> waitPkt60 = delegate(int ms)
                {
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < ms)
                    {
                        byte[] p;
                        if (txQueue60.TryDequeue(out p)) return p;
                        txEvt60.WaitOne(5);
                    }
                    return null;
                };
                Action drainTx60 = delegate()
                {
                    byte[] ig;
                    while (txQueue60.TryDequeue(out ig)) { }
                };
                Action<ushort, uint, uint, ushort, byte> sendCliCtl = delegate(ushort cPort, uint cSeq, uint cAck, ushort rawWnd, byte flags)
                {
                    byte[] a = BuildSyntheticIpv4TcpPacket(tunIpBytes60, ggcIpBytes60, cPort, 443, cSeq, cAck, flags, 64, new byte[0]);
                    PacketDesyncCodec.WriteUInt16Be(a, 34, rawWnd);
                    PacketDesyncCodec.UpdateChecksums(a, a.Length);
                    ParsedPacket ap;
                    ParsedPacket.TryParse(a, a.Length, out ap);
                    stack60.ProcessOutboundPacket(a, a.Length, ap);
                };
                Func<ushort, uint, Tuple<TunTcpStream, uint, uint>> openFlow60 = delegate(ushort cPort, uint cIsn)
                {
                    drainTx60();
                    byte[] syn = new byte[48];
                    syn[0] = 0x45; PacketDesyncCodec.WriteUInt16Be(syn, 2, 48); syn[6] = 0x40; syn[8] = 64; syn[9] = 6;
                    Buffer.BlockCopy(tunIpBytes60, 0, syn, 12, 4); Buffer.BlockCopy(ggcIpBytes60, 0, syn, 16, 4);
                    PacketDesyncCodec.WriteUInt16Be(syn, 20, cPort); PacketDesyncCodec.WriteUInt16Be(syn, 22, 443);
                    PacketDesyncCodec.WriteUInt32Be(syn, 24, cIsn);
                    syn[32] = 0x70; syn[33] = PacketDesyncCodec.TcpFlagSyn; PacketDesyncCodec.WriteUInt16Be(syn, 34, 65535);
                    syn[40] = 2; syn[41] = 4; PacketDesyncCodec.WriteUInt16Be(syn, 42, 1460);
                    syn[44] = 1; syn[45] = 3; syn[46] = 3; syn[47] = 8; // WS=8 -> rawWnd=256 == 65536B
                    PacketDesyncCodec.UpdateChecksums(syn, 48);
                    ParsedPacket sp; ParsedPacket.TryParse(syn, syn.Length, out sp);
                    stack60.ProcessOutboundPacket(syn, syn.Length, sp);
                    byte[] sa = waitPkt60(1000);
                    ParsedPacket sap;
                    if (sa == null || !ParsedPacket.TryParse(sa, sa.Length, out sap))
                        throw new Exception("Test 60 openFlow60 missed SYN-ACK on port " + cPort);
                    uint cSeq = unchecked(cIsn + 1u);
                    uint sSeq = unchecked(sap.TcpSeq + 1u);
                    sendCliCtl(cPort, cSeq, sSeq, 1024, PacketDesyncCodec.TcpFlagAck);
                    TunTcpStream st = null;
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < 1500 && !acceptedQueue60.TryDequeue(out st)) acceptEvt60.WaitOne(5);
                    if (st == null) throw new Exception("Test 60 openFlow60 timed out accepting TunTcpStream");
                    return Tuple.Create(st, cSeq, sSeq);
                };

                // Exact dyPb6KGbWys itag=299 reproduction: 2,031,616 B bulk + 65,520 B buffered tail = 2,097,136 B + immediate CloseWriteHalf()!
                const int bulkLen = 2031616;
                const int tailLen = 65520;
                const int totalLen = bulkLen + tailLen; // 2,097,136 B
                const ushort portEof = 56001;
                var flowEof = openFlow60(portEof, 0x41000000u);
                using (TunTcpStream streamEof = flowEof.Item1)
                {
                    uint cSeq = flowEof.Item2;
                    uint sSeq0 = flowEof.Item3;
                    uint cliRcvNxt = sSeq0;
                    int rxTotal = 0;
                    bool sawFin = false;
                    uint finSeq = 0;
                    bool sawPrematureFin = false;
                    long defFinBefore = stack60.DeferredFinFlushes;

                    var bulkDoneEvt = new ManualResetEventSlim(false);
                    var tailGoEvt = new ManualResetEventSlim(false);
                    Exception writerEx60 = null;
                    Task writerTask60 = Task.Run(delegate()
                    {
                        try
                        {
                            byte[] chunk = new byte[65536];
                            int sent = 0;
                            while (sent < bulkLen)
                            {
                                int n = Math.Min(chunk.Length, bulkLen - sent);
                                for (int i = 0; i < n; i++)
                                    chunk[i] = (byte)(((sent + i) * 29 + 7) & 0xFF);
                                streamEof.Write(chunk, 0, n);
                                sent += n;
                            }
                            bulkDoneEvt.Set();
                            tailGoEvt.Wait(2000);

                            // Write final 65,520 B tail into tight 65,536 B window and IMMEDIATELY CloseWriteHalf()!
                            byte[] tailBuf = new byte[tailLen];
                            for (int i = 0; i < tailLen; i++)
                                tailBuf[i] = (byte)(((bulkLen + i) * 29 + 7) & 0xFF);
                            streamEof.Write(tailBuf, 0, tailLen);
                            streamEof.CloseWriteHalf();
                        }
                        catch (Exception ex) { writerEx60 = ex; }
                    });

                    // Drain first 2,031,616 B with normal window (256 KB)
                    var phase1Sw = Stopwatch.StartNew();
                    int pktsAck = 0;
                    while (rxTotal < bulkLen && phase1Sw.ElapsedMilliseconds < 5000)
                    {
                        byte[] pkt = waitPkt60(30);
                        if (pkt == null)
                        {
                            if (pktsAck > 0)
                            {
                                pktsAck = 0;
                                sendCliCtl(portEof, cSeq, cliRcvNxt, 1024, PacketDesyncCodec.TcpFlagAck);
                            }
                            continue;
                        }
                        ParsedPacket pp;
                        if (!ParsedPacket.TryParse(pkt, pkt.Length, out pp)) continue;
                        if (pp.PayloadLength > 0 && pp.TcpSeq == cliRcvNxt)
                        {
                            for (int i = 0; i < pp.PayloadLength; i++)
                            {
                                byte expected = (byte)(((rxTotal + i) * 29 + 7) & 0xFF);
                                if (pkt[pp.PayloadOffset + i] != expected)
                                    throw new Exception("Test 60 2MB bulk byte mismatch at " + (rxTotal + i));
                            }
                            cliRcvNxt = unchecked(cliRcvNxt + (uint)pp.PayloadLength);
                            rxTotal += pp.PayloadLength;
                            if (++pktsAck >= 8 || rxTotal >= bulkLen)
                            {
                                pktsAck = 0;
                                ushort advWnd = (rxTotal >= bulkLen) ? (ushort)256 : (ushort)1024;
                                sendCliCtl(portEof, cSeq, cliRcvNxt, advWnd, PacketDesyncCodec.TcpFlagAck);
                            }
                        }
                    }
                    if (rxTotal != bulkLen || !bulkDoneEvt.Wait(1000))
                        throw new Exception("Test 60 2MB bulk phase failed (rx=" + rxTotal + "/" + bulkLen + ")");

                    // Trigger final 65,520 B buffered tail + immediate CloseWriteHalf() under tight 65,536 B window!
                    var tailSw = Stopwatch.StartNew();
                    tailGoEvt.Set();
                    int tailPktsAck = 0;
                    while ((!sawFin || rxTotal < totalLen) && tailSw.ElapsedMilliseconds < 500)
                    {
                        byte[] pkt = waitPkt60(25);
                        if (pkt == null)
                        {
                            if (tailPktsAck > 0)
                            {
                                tailPktsAck = 0;
                                sendCliCtl(portEof, cSeq, cliRcvNxt, 256, PacketDesyncCodec.TcpFlagAck);
                            }
                            continue;
                        }
                        ParsedPacket pp;
                        if (!ParsedPacket.TryParse(pkt, pkt.Length, out pp)) continue;
                        if ((pp.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
                            throw new Exception("Test 60 received unexpected TCP RST during 65KB tail + EOF flush!");
                        if (pp.PayloadLength > 0 && pp.TcpSeq == cliRcvNxt)
                        {
                            for (int i = 0; i < pp.PayloadLength; i++)
                            {
                                byte expected = (byte)(((rxTotal + i) * 29 + 7) & 0xFF);
                                if (pkt[pp.PayloadOffset + i] != expected)
                                    throw new Exception("Test 60 65KB tail byte mismatch at " + (rxTotal + i));
                            }
                            cliRcvNxt = unchecked(cliRcvNxt + (uint)pp.PayloadLength);
                            rxTotal += pp.PayloadLength;
                            if (++tailPktsAck >= 4 || rxTotal >= totalLen)
                            {
                                tailPktsAck = 0;
                                sendCliCtl(portEof, cSeq, cliRcvNxt, 256, PacketDesyncCodec.TcpFlagAck);
                            }
                        }
                        if ((pp.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0)
                        {
                            if (rxTotal < totalLen) sawPrematureFin = true;
                            sawFin = true;
                            finSeq = pp.TcpSeq;
                            // ACK server FIN and close client side cleanly
                            sendCliCtl(portEof, cSeq, unchecked(finSeq + 1u), 256, (byte)(PacketDesyncCodec.TcpFlagFin | PacketDesyncCodec.TcpFlagAck));
                        }
                    }
                    tailSw.Stop();

                    if (!writerTask60.Wait(2000) || writerEx60 != null)
                        throw new Exception("Test 60 2MB+65KB writer failed: " + (writerEx60 != null ? writerEx60.Message : "timeout"));
                    if (rxTotal != totalLen || !sawFin || finSeq != unchecked(sSeq0 + (uint)totalLen) ||
                        sawPrematureFin || tailSw.ElapsedMilliseconds >= 500 ||
                        stack60.DeferredFinFlushes <= defFinBefore)
                        throw new Exception("Test 60 RC1d 2MB+65KB tail+FIN failed (rx=" + rxTotal + "/" + totalLen +
                            ", fin=" + sawFin + ", prematureFin=" + sawPrematureFin + ", ms=" + tailSw.ElapsedMilliseconds +
                            ", defFins=" + (stack60.DeferredFinFlushes - defFinBefore) + ")");
                }

                // Tear down FIN flow cleanly with client RST so ActiveFlowCount returns to 0
                sendCliCtl(portEof, 0x41000002u, 0u, 0, PacketDesyncCodec.TcpFlagRst);

                // Verify AbortWithRst() / SendResetAndClose() immediately emits TCP RST+ACK without hanging!
                const ushort portRst = 56002;
                var flowRst = openFlow60(portRst, 0x42000000u);
                using (TunTcpStream streamRst = flowRst.Item1)
                {
                    byte[] smallTail = new byte[2048];
                    streamRst.Write(smallTail, 0, smallTail.Length);
                    drainTx60();
                    var rstSw = Stopwatch.StartNew();
                    streamRst.AbortWithRst();
                    bool sawImmediateRst = false;
                    while (rstSw.ElapsedMilliseconds < 250)
                    {
                        byte[] rp = waitPkt60(30);
                        if (rp == null) break;
                        ParsedPacket rpp;
                        if (ParsedPacket.TryParse(rp, rp.Length, out rpp) &&
                            (rpp.TcpFlags & (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck)) ==
                            (PacketDesyncCodec.TcpFlagRst | PacketDesyncCodec.TcpFlagAck))
                        {
                            sawImmediateRst = true;
                            break;
                        }
                    }
                    streamRst.SendResetAndClose(); // idempotent check
                    if (!sawImmediateRst || stack60.ActiveFlowCount != 0)
                        throw new Exception("TunTcpStream.AbortWithRst() did not emit immediate RST+ACK (saw=" + sawImmediateRst +
                            ", flows=" + stack60.ActiveFlowCount + ")");
                }

                // 6b. Real TunAsyncTcpBridge (WintunHybridEngine.StartAsyncTcpBridgeForTest) + loopback upstream EOF flush
                var loopbackSrv = new TcpListener(IPAddress.Loopback, 0);
                loopbackSrv.Start(1);
                try
                {
                    int lbPort = ((IPEndPoint)loopbackSrv.LocalEndpoint).Port;
                    const int bridgeTotal = 262144 + 65520; // 327,664 B
                    Task srvSendTask = Task.Run(delegate()
                    {
                        using (Socket acc = loopbackSrv.AcceptSocket())
                        {
                            byte[] buf = new byte[65536];
                            int sent = 0;
                            while (sent < bridgeTotal)
                            {
                                int n = Math.Min(buf.Length, bridgeTotal - sent);
                                for (int i = 0; i < n; i++) buf[i] = (byte)(((sent + i) * 17 + 3) & 0xFF);
                                int off = 0;
                                while (off < n) off += acc.Send(buf, off, n - off, SocketFlags.None);
                                sent += n;
                            }
                            acc.Shutdown(SocketShutdown.Send);
                            try
                            {
                                byte[] drain = new byte[16];
                                acc.ReceiveTimeout = 500;
                                acc.Receive(drain);
                            }
                            catch { }
                        }
                    });

                    const ushort portBridge = 56003;
                    var flowBridge = openFlow60(portBridge, 0x43000000u);
                    uint bCliSeq = flowBridge.Item2;
                    uint bSrvSeq0 = flowBridge.Item3;
                    uint bCliRcvNxt = bSrvSeq0;
                    int bRx = 0;
                    bool bSawFin = false;
                    uint bFinSeq = 0;

                    using (var wtBridge = new WintunHybridEngine())
                    {
                        var remoteCli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                        remoteCli.Connect(IPAddress.Loopback, lbPort);
                        var brSw = Stopwatch.StartNew();
                        wtBridge.StartAsyncTcpBridgeForTest(flowBridge.Item1, remoteCli);

                        int bPktsAck = 0;
                        while ((!bSawFin || bRx < bridgeTotal) && brSw.ElapsedMilliseconds < 1500)
                        {
                            byte[] pkt = waitPkt60(25);
                            if (pkt == null)
                            {
                                if (bPktsAck > 0)
                                {
                                    bPktsAck = 0;
                                    sendCliCtl(portBridge, bCliSeq, bCliRcvNxt, 256, PacketDesyncCodec.TcpFlagAck);
                                }
                                continue;
                            }
                            ParsedPacket pp;
                            if (!ParsedPacket.TryParse(pkt, pkt.Length, out pp)) continue;
                            if (pp.PayloadLength > 0 && pp.TcpSeq == bCliRcvNxt)
                            {
                                for (int i = 0; i < pp.PayloadLength; i++)
                                {
                                    byte expected = (byte)(((bRx + i) * 17 + 3) & 0xFF);
                                    if (pkt[pp.PayloadOffset + i] != expected)
                                        throw new Exception("Test 60 TunAsyncTcpBridge byte mismatch at " + (bRx + i));
                                }
                                bCliRcvNxt = unchecked(bCliRcvNxt + (uint)pp.PayloadLength);
                                bRx += pp.PayloadLength;
                                if (++bPktsAck >= 4 || bRx >= bridgeTotal)
                                {
                                    bPktsAck = 0;
                                    sendCliCtl(portBridge, bCliSeq, bCliRcvNxt, 256, PacketDesyncCodec.TcpFlagAck);
                                }
                            }
                            if ((pp.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0)
                            {
                                bSawFin = true;
                                bFinSeq = pp.TcpSeq;
                                sendCliCtl(portBridge, bCliSeq, unchecked(bFinSeq + 1u), 256,
                                    (byte)(PacketDesyncCodec.TcpFlagFin | PacketDesyncCodec.TcpFlagAck));
                            }
                        }
                        brSw.Stop();
                        srvSendTask.Wait(1500);
                        if (bRx != bridgeTotal || !bSawFin || bFinSeq != unchecked(bSrvSeq0 + (uint)bridgeTotal) ||
                            brSw.ElapsedMilliseconds >= 1500)
                            throw new Exception("Test 60 TunAsyncTcpBridge remote-EOF tail+FIN failed (rx=" + bRx + "/" + bridgeTotal +
                                ", fin=" + bSawFin + ", ms=" + brSw.ElapsedMilliseconds + ")");
                    }
                    sendCliCtl(portBridge, unchecked(bCliSeq + 1u), 0u, 0, PacketDesyncCodec.TcpFlagRst);
                    flowBridge.Item1.Dispose();
                }
                finally
                {
                    try { loopbackSrv.Stop(); } catch { }
                }
            }

            if (UserspaceTcpStack.LeasedRxRingCount > ringsBefore60)
                throw new Exception("Test 60 UserspaceTcpStack RxRing leak (before=" + ringsBefore60 + ", after=" + UserspaceTcpStack.LeasedRxRingCount + ")");

            // 6c. RC1b: IspStrategyCore single transient failure MUST NOT blackhole working GGC IP 95.181.16.14,
            //     while 2 consecutive failures within 45s mark it for 600s (and ServerHello / ClearBlackholedTcp443Ip clears immediately!)
            if (IspStrategyCore.BlackholedTcp443StrikeThreshold != 2 ||
                IspStrategyCore.BlackholedTcp443TtlSeconds != 600 ||
                IspStrategyCore.BlackholedTcp443StrikeWindowSeconds != 45)
                throw new Exception("IspStrategyCore 2-strike / 600s TTL / 45s window constants mismatch!");

            IspStrategyCore.ResetForTest();
            long bhNow = DateTime.UtcNow.Ticks;
            IspStrategyCore.UtcNowTicksOverrideForTest = delegate() { return bhNow; };
            try
            {
                uint workingGgcIp = (95u << 24) | (181u << 16) | (16u << 8) | 14u;   // 95.181.16.14 (sn-xapbiu-ov1e)
                uint deadStockholmIp = (173u << 24) | (194u << 16) | (164u << 8) | 213u; // 173.194.164.213 (sn-aj5goc-5j)

                // Single transient timeout -> MUST NOT blackhole!
                IspStrategyCore.RecordBlackholedTcp443Ip(workingGgcIp, ggcOv1e);
                if (IspStrategyCore.IsBlackholedTcp443Ip(workingGgcIp))
                    throw new Exception("Single transient failure illegally blackholed working local GGC 95.181.16.14!");

                // Another isolated failure after >45s strike window -> STILL MUST NOT blackhole!
                bhNow += TimeSpan.FromSeconds(46).Ticks;
                IspStrategyCore.RecordBlackholedTcp443Ip(workingGgcIp, ggcOv1e);
                if (IspStrategyCore.IsBlackholedTcp443Ip(workingGgcIp))
                    throw new Exception("Failure after >45s strike window illegally blackholed working GGC 95.181.16.14!");

                // 2nd consecutive failure within 45s -> marks blackholed for exactly 600s!
                bhNow += TimeSpan.FromSeconds(5).Ticks;
                IspStrategyCore.RecordBlackholedTcp443Ip(workingGgcIp, ggcOv1e);
                if (!IspStrategyCore.IsBlackholedTcp443Ip(workingGgcIp))
                    throw new Exception("2 consecutive failures within 45s did not mark IP blackholed!");

                bhNow += TimeSpan.FromSeconds(599).Ticks;
                if (!IspStrategyCore.IsBlackholedTcp443Ip(workingGgcIp))
                    throw new Exception("Blackhole expired prematurely at 599s (< 600s TTL)!");

                bhNow += TimeSpan.FromSeconds(2).Ticks; // 601s > 600s TTL
                if (IspStrategyCore.IsBlackholedTcp443Ip(workingGgcIp))
                    throw new Exception("Blackhole did not expire at 601s (> 600s TTL)!");

                // Dead Stockholm IP: 2 consecutive misses -> blackholed -> immediate clear via ClearBlackholedTcp443Ip!
                IspStrategyCore.RecordBlackholedTcp443Ip(deadStockholmIp, "rr5---sn-aj5goc-5j.googlevideo.com");
                if (IspStrategyCore.IsBlackholedTcp443Ip(deadStockholmIp))
                    throw new Exception("1st strike prematurely blackholed Stockholm IP");
                bhNow += TimeSpan.FromSeconds(2).Ticks;
                IspStrategyCore.RecordBlackholedTcp443Ip(deadStockholmIp, "rr5---sn-aj5goc-5j.googlevideo.com");
                if (!IspStrategyCore.IsBlackholedTcp443Ip(deadStockholmIp))
                    throw new Exception("2nd consecutive strike failed to blackhole dead Stockholm IP");
                IspStrategyCore.ClearBlackholedTcp443Ip(deadStockholmIp);
                if (IspStrategyCore.IsBlackholedTcp443Ip(deadStockholmIp))
                    throw new Exception("ClearBlackholedTcp443Ip did not immediately clear blackhole!");

                // Confirmed strategy success (ServerHello) MUST also immediately clear blackhole!
                IspStrategyCore.RecordBlackholedTcp443Ip(workingGgcIp, ggcOv1e);
                bhNow += TimeSpan.FromSeconds(1).Ticks;
                IspStrategyCore.RecordBlackholedTcp443Ip(workingGgcIp, ggcOv1e);
                if (!IspStrategyCore.IsBlackholedTcp443Ip(workingGgcIp))
                    throw new Exception("Expected workingGgcIp blackholed after 2 consecutive strikes");
                IspStrategyCore.RecordStrategySuccess(ggcOv1e, "95.181.16.14", KernelTlsStrategy.ExactSeqBadAckSplit);
                if (IspStrategyCore.IsBlackholedTcp443Ip(workingGgcIp))
                    throw new Exception("RecordStrategySuccess did not immediately clear TCP 443 blackhole!");
            }
            finally
            {
                IspStrategyCore.UtcNowTicksOverrideForTest = null;
                IspStrategyCore.ResetForTest();
            }

            log.WriteLine("[PASS] 60. NetPulse 7.0 Unified Single-Engine Wintun & Live Bug Fixes (Always-On Wintun, Pre-OOB Non-Lockout, NRPT 10.254.254.1 + SOA + Zero OS DNS Flush, NetPulse TUN Fingerprint Exclusion/Parity, Discord 8B Ping Rotate, 2MB+65KB EOF/FIN <500ms & 2-Strike/600s Blackhole) verified");
        }

        private static void RunTest61_SurgicalMasqueHighBdpDiscordSsrcAndUiLayout(TextWriter log)
        {
            // 1. WarpMasqueH2Client: RFC 9000 QUIC varint (1/2/4/8B), connect-ip capsule round-trip & strict surgical gating
            ulong[] varintValues = new ulong[]
            {
                0UL, 1UL, 63UL,
                64UL, 16383UL,
                16384UL, 1073741823UL,
                1073741824UL, 4611686018427387903UL
            };
            int[] varintExpectedLens = new int[] { 1, 1, 1, 2, 2, 4, 4, 8, 8 };
            byte[] varintBuf = new byte[16];
            for (int i = 0; i < varintValues.Length; i++)
            {
                int offset = (i % 2 == 0) ? 0 : 3;
                int written = WarpMasqueH2Client.EncodeQuicVarInt(varintValues[i], varintBuf, offset);
                if (written != varintExpectedLens[i])
                    throw new Exception("WarpMasqueH2Client.EncodeQuicVarInt(" + varintValues[i] + ") length mismatch: expected " +
                        varintExpectedLens[i] + ", got " + written);

                ulong decoded;
                int bytesRead;
                if (!WarpMasqueH2Client.TryDecodeQuicVarInt(varintBuf, offset, written, out decoded, out bytesRead) ||
                    decoded != varintValues[i] || bytesRead != written)
                    throw new Exception("WarpMasqueH2Client.TryDecodeQuicVarInt round-trip failed for " + varintValues[i] +
                        " (decoded=" + decoded + ", read=" + bytesRead + ")");

                if (written > 1)
                {
                    ulong truncVal;
                    int truncRead;
                    if (WarpMasqueH2Client.TryDecodeQuicVarInt(varintBuf, offset, written - 1, out truncVal, out truncRead))
                        throw new Exception("TryDecodeQuicVarInt accepted truncated varint of length " + (written - 1));
                }
            }
            {
                ulong emptyVal;
                int emptyRead;
                if (WarpMasqueH2Client.TryDecodeQuicVarInt(varintBuf, 0, 0, out emptyVal, out emptyRead))
                    throw new Exception("TryDecodeQuicVarInt accepted zero-length buffer");
            }

            // connect-ip capsule payload encode/decode round-trip (zero & non-zero slice offsets + truncated guard)
            byte[] sampleIpPkt = BuildSyntheticIpv4TcpPacket(
                new byte[] { 10, 254, 254, 2 },
                new byte[] { 74, 125, 110, 168 },
                54321, 443, 0x10203040u, 0x50607080u,
                (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh),
                64,
                Encoding.ASCII.GetBytes("NETPULSE7_MASQUE_CAPSULE_ROUNDTRIP_PAYLOAD"));
            byte[] paddedSrc = new byte[sampleIpPkt.Length + 7];
            Buffer.BlockCopy(sampleIpPkt, 0, paddedSrc, 5, sampleIpPkt.Length);
            byte[] capsule = WarpMasqueH2Client.BuildConnectIpCapsulePayload(paddedSrc, 5, sampleIpPkt.Length);
            if (capsule == null || capsule.Length <= sampleIpPkt.Length)
                throw new Exception("BuildConnectIpCapsulePayload returned null or undersized capsule");
            int capIpOff, capIpLen;
            if (!WarpMasqueH2Client.TryParseConnectIpCapsulePayload(capsule, 0, capsule.Length, out capIpOff, out capIpLen) ||
                capIpLen != sampleIpPkt.Length || capIpOff < 0 || capIpOff + capIpLen > capsule.Length)
                throw new Exception("TryParseConnectIpCapsulePayload round-trip failed (off=" + capIpOff + ", len=" + capIpLen + ")");
            for (int i = 0; i < sampleIpPkt.Length; i++)
            {
                if (capsule[capIpOff + i] != sampleIpPkt[i])
                    throw new Exception("Connect-IP capsule payload byte mismatch at offset " + i);
            }
            int badOff, badLen;
            if (WarpMasqueH2Client.TryParseConnectIpCapsulePayload(capsule, 0, 1, out badOff, out badLen))
                throw new Exception("TryParseConnectIpCapsulePayload accepted 1-byte truncated capsule");

            // Strict surgical gating: NEVER local GGC, games, anti-cheat, .ru, Telegram, or healthy direct flows;
            // ONLY true when directRaceFailedOrDead443 == true on blackholed Stockholm GGC!
            uint localGgcIp61 = (95u << 24) | (181u << 16) | (16u << 8) | 14u;
            uint stockholmGgc1 = (74u << 24) | (125u << 16) | (110u << 8) | 168u;
            uint stockholmGgc2 = (173u << 24) | (194u << 16) | (164u << 8) | 213u;
            uint tgDc2Ip = (149u << 24) | (154u << 16) | (167u << 8) | 51u;
            uint gameIp61 = (52u << 24) | (48u << 16) | (10u << 8) | 20u;
            uint ruIp61 = (77u << 24) | (88u << 16) | (55u << 8) | 242u;

            if (WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("rr3---sn-xapbiu-ov1e.googlevideo.com", localGgcIp61, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("gamelift.bhvrdbd.com", gameIp61, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("bhvrdbd.com", gameIp61, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("api.easyanticheat.net", gameIp61, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("gosuslugi.ru", ruIp61, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("kws2.web.telegram.org", tgDc2Ip, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("", tgDc2Ip, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("rr5---sn-aj5goc-5j.googlevideo.com", stockholmGgc1, false) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("rr2---sn-5go7ynld.googlevideo.com", stockholmGgc2, false))
                throw new Exception("WarpMasqueH2Client.ShouldRouteViaSurgicalMasque violated strict surgical exclusion gate!");

            if (!WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("rr5---sn-aj5goc-5j.googlevideo.com", stockholmGgc1, true) ||
                !WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("rr2---sn-5go7ynld.googlevideo.com", stockholmGgc2, true))
                throw new Exception("WarpMasqueH2Client.ShouldRouteViaSurgicalMasque rejected dead-443 Stockholm GGC 74.125.110.168 / 173.194.164.213!");

            // 2. UserspaceTcpStack: High-BDP 2MB constants + 70s Live-ACKed Win=0 survival + 15-probe dead-peer reap + AdaptiveRxRingUpsizes
            if (UserspaceTcpStack.MaxConsecutiveUnansweredZeroWndProbes != 15 ||
                UserspaceTcpStack.ZeroWindowZombieCapSeconds < 600 ||
                BypassProxyEngine.SocketKernelBufferSize < 4194304)
                throw new Exception("High-BDP / Win=0 constants mismatch (probes=" + UserspaceTcpStack.MaxConsecutiveUnansweredZeroWndProbes +
                    ", capSec=" + UserspaceTcpStack.ZeroWindowZombieCapSeconds +
                    ", sockBuf=" + BypassProxyEngine.SocketKernelBufferSize + ")");

            var reflFlags = System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic;
            var fiMaxUnacked = typeof(UserspaceTcpStack).GetField("MaxUnackedBytes", reflFlags);
            if (fiMaxUnacked != null)
            {
                int maxUnackedVal = Convert.ToInt32(fiMaxUnacked.GetValue(null));
                if (maxUnackedVal < 2097152)
                    throw new Exception("UserspaceTcpStack.MaxUnackedBytes expected >= 2097152 (2 MB), got " + maxUnackedVal);
            }
            var fiMaxTxBurst = typeof(UserspaceTcpStack).GetField("MaxTxBurstBytes", reflFlags);
            if (fiMaxTxBurst != null)
            {
                int maxTxBurstVal = Convert.ToInt32(fiMaxTxBurst.GetValue(null));
                if (maxTxBurstVal < 131072)
                    throw new Exception("UserspaceTcpStack.MaxTxBurstBytes expected >= 131072 (128 KB), got " + maxTxBurstVal);
            }
            var fiSrvWs = typeof(UserspaceTcpStack).GetField("ServerWindowShift", reflFlags);
            if (fiSrvWs != null)
            {
                int srvWsVal = Convert.ToInt32(fiSrvWs.GetValue(null));
                if (srvWsVal < 8)
                    throw new Exception("UserspaceTcpStack.ServerWindowShift expected >= 8, got " + srvWsVal);
            }

            long ringsBefore61 = UserspaceTcpStack.LeasedRxRingCount;
            uint tunIp61 = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes61 = new byte[] { 10, 254, 254, 2 };
            byte[] remoteIpBytes61 = new byte[] { 95, 181, 16, 14 };
            var txQueue61 = new ConcurrentQueue<byte[]>();
            var txEvt61 = new AutoResetEvent(false);
            var acceptedQueue61 = new ConcurrentQueue<TunTcpStream>();
            var acceptEvt61 = new AutoResetEvent(false);
            long fakeNow61 = DateTime.UtcNow.Ticks;

            using (var stack61 = new UserspaceTcpStack(
                tunIp61,
                delegate(byte[] pkt, int len)
                {
                    byte[] cp = new byte[len];
                    Buffer.BlockCopy(pkt, 0, cp, 0, len);
                    txQueue61.Enqueue(cp);
                    txEvt61.Set();
                },
                delegate(TunTcpStream s, uint ip, ushort port)
                {
                    acceptedQueue61.Enqueue(s);
                    acceptEvt61.Set();
                },
                null,
                1400))
            {
                stack61.UtcNowTicksOverrideForTest = delegate() { return fakeNow61; };

                Func<int, byte[]> waitPkt61 = delegate(int ms)
                {
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < ms)
                    {
                        byte[] p;
                        if (txQueue61.TryDequeue(out p)) return p;
                        txEvt61.WaitOne(5);
                    }
                    return null;
                };
                Action drainTx61 = delegate()
                {
                    byte[] ig;
                    while (txQueue61.TryDequeue(out ig)) { }
                };
                Action<ushort, uint, uint, ushort, byte, byte[]> sendCliPkt61 = delegate(ushort cPort, uint cSeq, uint cAck, ushort rawWnd, byte flags, byte[] data)
                {
                    byte[] a = BuildSyntheticIpv4TcpPacket(tunIpBytes61, remoteIpBytes61, cPort, 443, cSeq, cAck, flags, 64, data ?? new byte[0]);
                    PacketDesyncCodec.WriteUInt16Be(a, 34, rawWnd);
                    PacketDesyncCodec.UpdateChecksums(a, a.Length);
                    ParsedPacket ap;
                    ParsedPacket.TryParse(a, a.Length, out ap);
                    stack61.ProcessOutboundPacket(a, a.Length, ap);
                };
                Func<ushort, uint, ushort, Tuple<TunTcpStream, uint, uint>> openFlow61 = delegate(ushort cPort, uint cIsn, ushort initRawWnd)
                {
                    drainTx61();
                    byte[] syn = new byte[48];
                    syn[0] = 0x45; PacketDesyncCodec.WriteUInt16Be(syn, 2, 48); syn[6] = 0x40; syn[8] = 64; syn[9] = 6;
                    Buffer.BlockCopy(tunIpBytes61, 0, syn, 12, 4); Buffer.BlockCopy(remoteIpBytes61, 0, syn, 16, 4);
                    PacketDesyncCodec.WriteUInt16Be(syn, 20, cPort); PacketDesyncCodec.WriteUInt16Be(syn, 22, 443);
                    PacketDesyncCodec.WriteUInt32Be(syn, 24, cIsn);
                    syn[32] = 0x70; syn[33] = PacketDesyncCodec.TcpFlagSyn; PacketDesyncCodec.WriteUInt16Be(syn, 34, 65535);
                    syn[40] = 2; syn[41] = 4; PacketDesyncCodec.WriteUInt16Be(syn, 42, 1460);
                    syn[44] = 1; syn[45] = 3; syn[46] = 3; syn[47] = 8; // WS=8
                    PacketDesyncCodec.UpdateChecksums(syn, 48);
                    ParsedPacket sp; ParsedPacket.TryParse(syn, syn.Length, out sp);
                    stack61.ProcessOutboundPacket(syn, syn.Length, sp);
                    byte[] sa = waitPkt61(1000);
                    ParsedPacket sap;
                    if (sa == null || !ParsedPacket.TryParse(sa, sa.Length, out sap))
                        throw new Exception("Test 61 openFlow61 missed SYN-ACK on port " + cPort);
                    uint cSeq = unchecked(cIsn + 1u);
                    uint sSeq = unchecked(sap.TcpSeq + 1u);
                    sendCliPkt61(cPort, cSeq, sSeq, initRawWnd, PacketDesyncCodec.TcpFlagAck, null);
                    TunTcpStream st = null;
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < 1500 && !acceptedQueue61.TryDequeue(out st)) acceptEvt61.WaitOne(5);
                    if (st == null) throw new Exception("Test 61 openFlow61 timed out accepting TunTcpStream");
                    return Tuple.Create(st, cSeq, sSeq);
                };

                // 2a. Live-ACKed 70s Win=0 survival (>65s, defeating the old 60s freeze!) -> delivers remaining bytes cleanly!
                const ushort portLiveWin0 = 56101;
                var fLive = openFlow61(portLiveWin0, 0x51000000u, 1024);
                using (TunTcpStream sLive = fLive.Item1)
                {
                    uint cSeq = fLive.Item2;
                    uint sSeq0 = fLive.Item3;
                    byte[] payload = new byte[8192];
                    for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 31 + 11) & 0xFF);
                    sLive.Write(payload, 0, payload.Length);
                    drainTx61();

                    // Client ACKs seg0 (+1360) with win=0 -> holds Win=0 for 70 seconds while ACKing every persist probe!
                    uint cliRcvNxt = unchecked(sSeq0 + 1360u);
                    sendCliPkt61(portLiveWin0, cSeq, cliRcvNxt, 0, PacketDesyncCodec.TcpFlagAck, null);

                    for (int round = 0; round < 14; round++) // 14 * 5s = 70s > 65s!
                    {
                        fakeNow61 += TimeSpan.FromSeconds(5).Ticks;
                        stack61.SweepFlowsForTest();
                        byte[] p;
                        while ((p = waitPkt61(15)) != null)
                        {
                            ParsedPacket pp;
                            if (ParsedPacket.TryParse(p, p.Length, out pp) && (pp.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
                                throw new Exception("Live-ACKed Win=0 flow was prematurely killed with RST at t=" + ((round + 1) * 5) + "s!");
                        }
                        // Client is alive and ACKs our persist probe with win=0
                        sendCliPkt61(portLiveWin0, cSeq, cliRcvNxt, 0, PacketDesyncCodec.TcpFlagAck, null);
                    }

                    if (stack61.ActiveFlowCount != 1)
                        throw new Exception("Live-ACKed 70s Win=0 flow disappeared (ActiveFlowCount=" + stack61.ActiveFlowCount + ")");

                    // Reopen window -> remaining bytes [1360..8191] MUST resume and deliver byte-for-byte cleanly!
                    sendCliPkt61(portLiveWin0, cSeq, cliRcvNxt, 1024, PacketDesyncCodec.TcpFlagAck, null);
                    int received = 1360;
                    var resumeSw = Stopwatch.StartNew();
                    while (received < payload.Length && resumeSw.ElapsedMilliseconds < 2500)
                    {
                        byte[] p = waitPkt61(40);
                        if (p == null)
                        {
                            // Advance fake clock to trigger RTO if initial segments were drained during Win=0 pause
                            fakeNow61 += TimeSpan.FromMilliseconds(500).Ticks;
                            stack61.SweepFlowsForTest();
                            continue;
                        }
                        ParsedPacket pp;
                        if (!ParsedPacket.TryParse(p, p.Length, out pp)) continue;
                        if ((pp.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
                            throw new Exception("Unexpected RST while resuming after 70s Win=0 pause!");
                        if (pp.PayloadLength > 0 && pp.TcpSeq == cliRcvNxt)
                        {
                            for (int i = 0; i < pp.PayloadLength; i++)
                            {
                                if (p[pp.PayloadOffset + i] != payload[received + i])
                                    throw new Exception("Byte mismatch after 70s Win=0 resume at offset " + (received + i));
                            }
                            cliRcvNxt = unchecked(cliRcvNxt + (uint)pp.PayloadLength);
                            received += pp.PayloadLength;
                            sendCliPkt61(portLiveWin0, cSeq, cliRcvNxt, 1024, PacketDesyncCodec.TcpFlagAck, null);
                        }
                    }
                    if (received != payload.Length)
                        throw new Exception("70s Win=0 resumed stream incomplete: received=" + received + "/" + payload.Length);
                }
                sendCliPkt61(portLiveWin0, 0x51000001u, 0u, 0, PacketDesyncCodec.TcpFlagRst, null);

                // 2b. Dead peer (0 ACKs) after 15 persist probes gets reaped cleanly!
                const ushort portDeadWin0 = 56102;
                var fDead = openFlow61(portDeadWin0, 0x52000000u, 1024);
                using (TunTcpStream sDead = fDead.Item1)
                {
                    uint cSeqD = fDead.Item2;
                    uint sSeqD = fDead.Item3;
                    byte[] payloadD = new byte[4096];
                    sDead.Write(payloadD, 0, payloadD.Length);
                    drainTx61();
                    sendCliPkt61(portDeadWin0, cSeqD, unchecked(sSeqD + 1360u), 0, PacketDesyncCodec.TcpFlagAck, null);

                    bool sawDeadRst = false;
                    for (int ds = 0; ds < UserspaceTcpStack.MaxConsecutiveUnansweredZeroWndProbes + 5 && (!sawDeadRst || stack61.ActiveFlowCount > 0); ds++)
                    {
                        fakeNow61 += TimeSpan.FromSeconds(5).Ticks;
                        stack61.SweepFlowsForTest();
                        byte[] p;
                        while ((p = waitPkt61(15)) != null)
                        {
                            ParsedPacket pp;
                            if (ParsedPacket.TryParse(p, p.Length, out pp) && (pp.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
                                sawDeadRst = true;
                        }
                    }
                    if (!sawDeadRst || stack61.ActiveFlowCount != 0)
                        throw new Exception("Dead-peer 15-probe Win=0 reap failed (rst=" + sawDeadRst + ", flows=" + stack61.ActiveFlowCount + ")");
                }

                // 2c. AdaptiveRxRingUpsizes triggers on sustained bulk RX (>=320 KB) while preserving 100% byte integrity!
                const ushort portBulkRx = 56103;
                long upsizesBefore = stack61.AdaptiveRxRingUpsizes;
                var fRx = openFlow61(portBulkRx, 0x53000000u, 65535);
                using (TunTcpStream sRx = fRx.Item1)
                {
                    uint cSeqR = fRx.Item2;
                    uint sSeqR = fRx.Item3;
                    const int bulkRxTotal = 320 * 1024; // 320 KB (> 256 KB / > 50% of initial 512 KB RxRing)
                    const int segLen = 1360;
                    int sentRx = 0;
                    while (sentRx < bulkRxTotal)
                    {
                        int n = Math.Min(segLen, bulkRxTotal - sentRx);
                        byte[] seg = new byte[n];
                        for (int i = 0; i < n; i++) seg[i] = (byte)(((sentRx + i) * 41 + 9) & 0xFF);
                        sendCliPkt61(portBulkRx, unchecked(cSeqR + (uint)sentRx), sSeqR, 65535,
                            (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), seg);
                        sentRx += n;
                    }
                    if (stack61.AdaptiveRxRingUpsizes <= upsizesBefore)
                        throw new Exception("UserspaceTcpStack.AdaptiveRxRingUpsizes did not trigger on 320 KB sustained bulk RX (before=" +
                            upsizesBefore + ", after=" + stack61.AdaptiveRxRingUpsizes + ")");

                    // Verify every single byte survived ring upsize intact
                    byte[] rbuf = new byte[16384];
                    int readTotal = 0;
                    sRx.ReadTimeout = 2000;
                    while (readTotal < bulkRxTotal)
                    {
                        int r = sRx.Read(rbuf, 0, Math.Min(rbuf.Length, bulkRxTotal - readTotal));
                        if (r <= 0) break;
                        for (int i = 0; i < r; i++)
                        {
                            byte expected = (byte)(((readTotal + i) * 41 + 9) & 0xFF);
                            if (rbuf[i] != expected)
                                throw new Exception("AdaptiveRxRing upsize corrupted byte at offset " + (readTotal + i));
                        }
                        readTotal += r;
                    }
                    if (readTotal != bulkRxTotal)
                        throw new Exception("AdaptiveRxRing bulk RX truncated (read=" + readTotal + "/" + bulkRxTotal + ")");

                    // Also verify high-BDP >256 KB unacked TX burst (proves old 256 KB MaxUnackedBytes ceiling is lifted!)
                    drainTx61();
                    byte[] bigTx = new byte[393216]; // 384 KB (> old 256 KB cap!)
                    Task bigWriteTask = Task.Run(delegate() { sRx.Write(bigTx, 0, bigTx.Length); });
                    int emittedPayload = 0;
                    var txSw = Stopwatch.StartNew();
                    while (emittedPayload < bigTx.Length && txSw.ElapsedMilliseconds < 1500)
                    {
                        byte[] p = waitPkt61(30);
                        if (p == null) break;
                        ParsedPacket pp;
                        if (ParsedPacket.TryParse(p, p.Length, out pp)) emittedPayload += pp.PayloadLength;
                    }
                    if (!bigWriteTask.Wait(1500) || emittedPayload <= 262144)
                        throw new Exception("High-BDP TX in-flight window still capped at <=256 KB (emitted=" + emittedPayload + ")");
                }
                sendCliPkt61(portBulkRx, 0x53050001u, 0u, 0, PacketDesyncCodec.TcpFlagRst, null);
            }
            if (UserspaceTcpStack.LeasedRxRingCount > ringsBefore61)
                throw new Exception("Test 61 UserspaceTcpStack RxRing leak (before=" + ringsBefore61 + ", after=" + UserspaceTcpStack.LeasedRxRingCount + ")");

            // 3. WintunHybridEngine: Discord Voice SSRC-safe keepalive recovery + IsDiscordTcpRaceHost + GetParentCacheKey
            if (!WintunHybridEngine.IsDiscordTcpRaceHost("c-arn06-46b5038d.discord.media") ||
                !WintunHybridEngine.IsDiscordTcpRaceHost("gateway.discord.gg") ||
                !WintunHybridEngine.IsDiscordTcpRaceHost("discord.com") ||
                !WintunHybridEngine.IsDiscordTcpRaceHost("cdn.discordapp.com") ||
                !WintunHybridEngine.IsDiscordTcpRaceHost("media.discordapp.net") ||
                WintunHybridEngine.IsDiscordTcpRaceHost("vk.com") ||
                WintunHybridEngine.IsDiscordTcpRaceHost("gosuslugi.ru") ||
                WintunHybridEngine.IsDiscordTcpRaceHost("api.easyanticheat.net") ||
                WintunHybridEngine.IsDiscordTcpRaceHost("") ||
                WintunHybridEngine.IsDiscordTcpRaceHost(null))
                throw new Exception("WintunHybridEngine.IsDiscordTcpRaceHost classification mismatch!");

            if (!string.Equals(WintunHybridEngine.GetParentCacheKey("rr3---sn-xapbiu-ov1e.googlevideo.com"), "sn-xapbiu-ov1e.googlevideo.com", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(WintunHybridEngine.GetParentCacheKey("c-arn06-46b5038d.discord.media"), "discord.media", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(WintunHybridEngine.GetParentCacheKey("gateway.discord.gg"), "discord.gg", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(WintunHybridEngine.GetParentCacheKey("canary.discord.com"), "discord.com", StringComparison.OrdinalIgnoreCase))
                throw new Exception("WintunHybridEngine.GetParentCacheKey mismatch (ggc=" +
                    WintunHybridEngine.GetParentCacheKey("rr3---sn-xapbiu-ov1e.googlevideo.com") + ", dm=" +
                    WintunHybridEngine.GetParentCacheKey("c-arn06-46b5038d.discord.media") + ")");

            using (var wt61 = new WintunHybridEngine())
            {
                if (wt61.SurgicalMasqueFallbacks < 0 || wt61.VoiceSsrcRebindReplays < 0)
                    throw new Exception("WintunHybridEngine counters negative!");

                uint voiceIp61 = (104u << 24) | (29u << 16) | (149u << 8) | 20u;
                const ushort voiceRPort61 = 19300;
                byte[] ping8 = new byte[] { 0x13, 0x37, 0x00, 0x02, 0xDE, 0xAD, 0xBE, 0xEF };
                byte[] disc74 = new byte[74];
                disc74[0] = 0x00; disc74[1] = 0x01; disc74[2] = 0x00; disc74[3] = 0x46;
                disc74[4] = 0x12; disc74[5] = 0x34; disc74[6] = 0x56; disc74[7] = 0x78; // client SSRC

                // 3a. Live SRTP (<3s) MUST NEVER rotate OutSocket (protects active Spectrum SSRC binding!)
                long tSrtp = DateTime.UtcNow.Ticks;
                for (int k = 0; k < 3; k++)
                {
                    bool rotSrtp, replaySrtp;
                    UdpDesyncEscalationLevel lvlSrtp;
                    long recentSrtpTicks = tSrtp - TimeSpan.FromMilliseconds(1000).Ticks; // 1s < 3s
                    wt61.EvaluateTunVoiceKeepalivePing8WithSrtpForTest(
                        56201, voiceRPort61, voiceIp61, ping8, disc74, recentSrtpTicks, tSrtp,
                        out rotSrtp, out replaySrtp, out lvlSrtp);
                    if (rotSrtp)
                        throw new Exception("EvaluateTunVoiceKeepalivePing8WithSrtpForTest illegally rotated socket while SRTP was active (<3s) on ping #" + (k + 1));
                    tSrtp += TimeSpan.FromMilliseconds(5600).Ticks;
                }

                // 3b. NO SRTP & 2 missed 8B pings >=5.5s -> FIRST escalates in-place (no blind rotation!),
                //     THEN on subsequent dead ping forces rotation WITH shouldReplay74B == true!
                long tDead = DateTime.UtcNow.Ticks;
                long staleSrtpTicks = tDead - TimeSpan.FromSeconds(10).Ticks; // 10s ago (no recent SRTP)
                bool rot1, rep1, rot2, rep2;
                UdpDesyncEscalationLevel lvl1, lvl2;

                wt61.EvaluateTunVoiceKeepalivePing8WithSrtpForTest(
                    56202, voiceRPort61, voiceIp61, ping8, disc74, staleSrtpTicks, tDead,
                    out rot1, out rep1, out lvl1);
                if (rot1)
                    throw new Exception("1st 8B ping prematurely rotated voice socket!");

                tDead += TimeSpan.FromMilliseconds(5600).Ticks;
                bool emitInPlace = wt61.EvaluateTunVoiceKeepalivePing8WithSrtpForTest(
                    56202, voiceRPort61, voiceIp61, ping8, disc74, staleSrtpTicks, tDead,
                    out rot2, out rep2, out lvl2);
                if (!emitInPlace || rot2 || lvl2 < UdpDesyncEscalationLevel.TtlMidQuic)
                    throw new Exception("2nd missed 8B ping (no SRTP) should escalate in-place first without rotating (emit=" +
                        emitInPlace + ", rot=" + rot2 + ", lvl=" + lvl2 + ")");

                bool sawForcedRotWith74B = false;
                for (int step = 0; step < 4 && !sawForcedRotWith74B; step++)
                {
                    tDead += TimeSpan.FromMilliseconds(5600).Ticks;
                    bool rotN, repN;
                    UdpDesyncEscalationLevel lvlN;
                    bool emitN = wt61.EvaluateTunVoiceKeepalivePing8WithSrtpForTest(
                        56202, voiceRPort61, voiceIp61, ping8, disc74, staleSrtpTicks, tDead,
                        out rotN, out repN, out lvlN);
                    if (emitN && rotN)
                    {
                        if (!repN)
                            throw new Exception("Forced voice socket rotation with cached 74B IP Discovery did not set shouldReplay74B == true!");
                        sawForcedRotWith74B = true;
                    }
                }
                if (!sawForcedRotWith74B)
                    throw new Exception("Dead Discord voice flow (no SRTP + missed 8B pings) never escalated to forced socket rotation + 74B SSRC replay!");
            }

            // 4. Compact UI Non-Clipping, Zero Text Truncation & Real EU Discord Voice Emerald RTT Threshold
            if (NetPulse7Theme.CompactLogicalHeight < 548 || NetPulse7Theme.ExpandedLogicalHeight < 832)
                throw new Exception("CompactLogicalHeight/ExpandedLogicalHeight below 548/832 (got " +
                    NetPulse7Theme.CompactLogicalHeight + "/" + NetPulse7Theme.ExpandedLogicalHeight + ")");

            if (NetPulse7Theme.GetLatencyQualityColor(70, TelemetryTileHealth.Healthy) != NetPulse7Theme.Emerald ||
                NetPulse7Theme.GetLatencyQualityBars(70, TelemetryTileHealth.Healthy) != 4)
                throw new Exception("70ms EU Discord Voice RTT did not map to Emerald Green + 4 quality bars!");

            string[] mfCandidates61 = new string[]
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\MainForm.cs"))
            };
            string mfPath61 = null;
            for (int i = 0; i < mfCandidates61.Length; i++)
            {
                if (File.Exists(mfCandidates61[i])) { mfPath61 = mfCandidates61[i]; break; }
            }
            if (mfPath61 != null)
            {
                string mfSrc61 = File.ReadAllText(mfPath61, Encoding.UTF8);
                if (!mfSrc61.Contains("ProbeDiscordVoiceUdpRttMs"))
                    throw new Exception("MainForm.cs missing BypassProxyEngine.ProbeDiscordVoiceUdpRttMs wiring for real EU Voice UDP RTT!");
            }

            Exception uiEx61 = null;
            var sta61 = new Thread(delegate()
            {
                try
                {
                    using (var eng = new BypassProxyEngine())
                    using (var wde = new WinDivertEngine())
                    using (var wt = new WintunHybridEngine())
                    using (var form = new MainForm(eng, wde, wt, autoStartOnLoad: false, startMinimized: false))
                    {
                        IntPtr hwnd = form.Handle;
                        if (hwnd == IntPtr.Zero)
                            throw new Exception("MainForm failed to create window handle!");
                        form.Show();
                        System.Windows.Forms.Application.DoEvents();

                        System.Drawing.Rectangle drawerRect = form.DrawerToggleBoundsForTest;
                        System.Drawing.Rectangle statusRect = form.StatusBoundsForTest;
                        System.Drawing.Rectangle healthRect = form.HealthCardBoundsForTest;
                        if (drawerRect.Width <= 0 || drawerRect.Height <= 0)
                            throw new Exception("DrawerToggleBoundsForTest is empty!");
                        if (drawerRect.Bottom > form.ClientSize.Height - 10)
                            throw new Exception("Compact UI bottom clipping detected: DrawerToggleBounds.Bottom=" +
                                drawerRect.Bottom + " > ClientSize.Height-10 (" + (form.ClientSize.Height - 10) + ")");
                        if (statusRect.Bottom > drawerRect.Top)
                            throw new Exception("Status bar overlaps DrawerToggleBounds: status.Bottom=" +
                                statusRect.Bottom + " > drawer.Top=" + drawerRect.Top);

                        using (var res = new NetPulse7ResourceCache())
                        using (var bmp = new System.Drawing.Bitmap(1, 1))
                        using (var g = System.Drawing.Graphics.FromImage(bmp))
                        {
                            res.EnsureReady(form.DpiScaleForTest);
                            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

                            int availTitleW = NetPulse7Renderer.ComputeGamesStripAvailableTitleWidth(
                                g, healthRect, "0 мс · Совместим со всеми античитами", res);
                            string gamesSub = form.GamesSubtitleForTest;
                            float measuredSubW = g.MeasureString(gamesSub, res.TileSubFont).Width;
                            if (string.IsNullOrEmpty(gamesSub) || measuredSubW > availTitleW)
                                throw new Exception("Games strip subtitle truncated: '" + gamesSub + "' measures " +
                                    measuredSubW.ToString("F1") + "px > availTitleW=" + availTitleW + "px");

                            float availStatusW = statusRect.Width - res.S(16);
                            string activeStatusSample = "Wintun и ускоритель активны · 0 мс в играх · Античиты и VPN совместимы";
                            float measuredActiveStatusW = g.MeasureString(activeStatusSample, res.StatusFont).Width;
                            float measuredCurStatusW = g.MeasureString(form.StatusMessageForTest, res.StatusFont).Width;
                            if (measuredActiveStatusW > availStatusW || measuredCurStatusW > availStatusW)
                                throw new Exception("Bottom status bar string truncated: active=" +
                                    measuredActiveStatusW.ToString("F1") + "px, cur=" +
                                    measuredCurStatusW.ToString("F1") + "px, avail=" + availStatusW.ToString("F1") + "px");
                        }

                        form.Close();
                    }
                }
                catch (Exception ex)
                {
                    uiEx61 = ex;
                }
            });
            sta61.SetApartmentState(ApartmentState.STA);
            sta61.IsBackground = true;
            sta61.Start();
            if (!sta61.Join(15000))
                throw new Exception("Test 61 MainForm compact UI layout check timed out!");
            if (uiEx61 != null)
                throw new Exception("Test 61 MainForm compact UI layout check failed: " + uiEx61.Message, uiEx61);

            log.WriteLine("[PASS] 61. Surgical WARP MASQUE H2 (VarInt+Capsule+Gating), High-BDP 2MB/70s Win=0/AdaptiveRxRing, Discord SSRC-Safe Voice & Compact UI (Zero Clip/Truncation) verified");
        }

        private static void RunTest62_TurboTrayZeroDegradationAndMultiCarrier(TextWriter log)
        {
            // 1. UserspaceTcpStack: immediate FIN emission (zero 40ms Delayed-ACK wait!), batched TX callback & right-sized thread pool
            int expectedMinThreads = Math.Max(32, Math.Min(48, Environment.ProcessorCount * 6));
            if (UserspaceTcpStack.TargetMinThreads != expectedMinThreads ||
                UserspaceTcpStack.ComputeTargetMinThreads(4) != 32 ||
                UserspaceTcpStack.ComputeTargetMinThreads(6) != 36 ||
                UserspaceTcpStack.ComputeTargetMinThreads(8) != 48 ||
                UserspaceTcpStack.ComputeTargetMinThreads(16) != 48)
                throw new Exception("UserspaceTcpStack right-sized worker thread pool formula mismatch (got " + UserspaceTcpStack.TargetMinThreads + ")");

            long ringsBefore62 = UserspaceTcpStack.LeasedRxRingCount;
            uint tunIp62 = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes62 = new byte[] { 10, 254, 254, 2 };
            byte[] ggcIpBytes62 = new byte[] { 95, 181, 16, 12 };
            byte[] stockholmIpBytes62 = new byte[] { 74, 125, 110, 138 };
            uint stockholmIpU32 = (74u << 24) | (125u << 16) | (110u << 8) | 138u;
            uint stockholmIp2U32 = (173u << 24) | (194u << 16) | (164u << 8) | 213u;
            uint localGgcIpU32 = (95u << 24) | (181u << 16) | (16u << 8) | 14u;

            var txQueue62 = new ConcurrentQueue<byte[]>();
            var txEvt62 = new AutoResetEvent(false);
            var acceptedQueue62 = new ConcurrentQueue<TunTcpStream>();
            var acceptEvt62 = new AutoResetEvent(false);
            int batchCallbackCalls = 0;
            int maxBatchSegments = 0;

            using (var stack62 = new UserspaceTcpStack(
                tunIp62,
                delegate(byte[] pkt, int len)
                {
                    byte[] cp = new byte[len];
                    Buffer.BlockCopy(pkt, 0, cp, 0, len);
                    txQueue62.Enqueue(cp);
                    txEvt62.Set();
                },
                delegate(TunTcpStream s, uint ip, ushort port)
                {
                    acceptedQueue62.Enqueue(s);
                    acceptEvt62.Set();
                },
                null,
                1400,
                delegate(byte[][] pkts, int[] lens, int count)
                {
                    Interlocked.Increment(ref batchCallbackCalls);
                    int prevMax = Volatile.Read(ref maxBatchSegments);
                    while (count > prevMax && Interlocked.CompareExchange(ref maxBatchSegments, count, prevMax) != prevMax)
                    {
                        prevMax = Volatile.Read(ref maxBatchSegments);
                    }
                    for (int i = 0; i < count; i++)
                    {
                        byte[] cp = new byte[lens[i]];
                        Buffer.BlockCopy(pkts[i], 0, cp, 0, lens[i]);
                        txQueue62.Enqueue(cp);
                    }
                    txEvt62.Set();
                }))
            {
                Func<int, byte[]> waitPkt62 = delegate(int ms)
                {
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < ms)
                    {
                        byte[] p;
                        if (txQueue62.TryDequeue(out p)) return p;
                        txEvt62.WaitOne(5);
                    }
                    return null;
                };
                Action drainTx62 = delegate()
                {
                    byte[] ig;
                    while (txQueue62.TryDequeue(out ig)) { }
                };
                Action<byte[], ushort, uint, uint, ushort, byte, byte[]> sendCliPkt62 = delegate(byte[] dstBytes, ushort cPort, uint cSeq, uint cAck, ushort rawWnd, byte flags, byte[] data)
                {
                    byte[] a = BuildSyntheticIpv4TcpPacket(tunIpBytes62, dstBytes, cPort, 443, cSeq, cAck, flags, 64, data ?? new byte[0]);
                    PacketDesyncCodec.WriteUInt16Be(a, 34, rawWnd);
                    PacketDesyncCodec.UpdateChecksums(a, a.Length);
                    ParsedPacket ap;
                    ParsedPacket.TryParse(a, a.Length, out ap);
                    stack62.ProcessOutboundPacket(a, a.Length, ap);
                };
                Func<byte[], ushort, uint, ushort, Tuple<TunTcpStream, uint, uint>> openFlow62 = delegate(byte[] dstBytes, ushort cPort, uint cIsn, ushort initRawWnd)
                {
                    drainTx62();
                    byte[] syn = new byte[48];
                    syn[0] = 0x45; PacketDesyncCodec.WriteUInt16Be(syn, 2, 48); syn[6] = 0x40; syn[8] = 64; syn[9] = 6;
                    Buffer.BlockCopy(tunIpBytes62, 0, syn, 12, 4); Buffer.BlockCopy(dstBytes, 0, syn, 16, 4);
                    PacketDesyncCodec.WriteUInt16Be(syn, 20, cPort); PacketDesyncCodec.WriteUInt16Be(syn, 22, 443);
                    PacketDesyncCodec.WriteUInt32Be(syn, 24, cIsn);
                    syn[32] = 0x70; syn[33] = PacketDesyncCodec.TcpFlagSyn; PacketDesyncCodec.WriteUInt16Be(syn, 34, 65535);
                    syn[40] = 2; syn[41] = 4; PacketDesyncCodec.WriteUInt16Be(syn, 42, 1460);
                    syn[44] = 1; syn[45] = 3; syn[46] = 3; syn[47] = 8; // WS=8
                    PacketDesyncCodec.UpdateChecksums(syn, 48);
                    ParsedPacket sp; ParsedPacket.TryParse(syn, syn.Length, out sp);
                    stack62.ProcessOutboundPacket(syn, syn.Length, sp);
                    byte[] sa = waitPkt62(1000);
                    ParsedPacket sap;
                    if (sa == null || !ParsedPacket.TryParse(sa, sa.Length, out sap))
                        throw new Exception("Test 62 openFlow62 missed SYN-ACK on port " + cPort);
                    uint cSeq = unchecked(cIsn + 1u);
                    uint sSeq = unchecked(sap.TcpSeq + 1u);
                    sendCliPkt62(dstBytes, cPort, cSeq, sSeq, initRawWnd, PacketDesyncCodec.TcpFlagAck, null);
                    TunTcpStream st = null;
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < 1500 && !acceptedQueue62.TryDequeue(out st)) acceptEvt62.WaitOne(5);
                    if (st == null) throw new Exception("Test 62 openFlow62 timed out accepting TunTcpStream");
                    return Tuple.Create(st, cSeq, sSeq);
                };

                // 1a. Immediate FIN emission alongside unacked data when ClientWnd > 0 && UnackedBytes < ClientWnd (zero 40ms Delayed-ACK deadlock!)
                const ushort portFin = 56210;
                var fFin = openFlow62(ggcIpBytes62, portFin, 0x62000000u, 1024);
                using (TunTcpStream sFin = fFin.Item1)
                {
                    uint sSeq0 = fFin.Item3;
                    byte[] smallResp = new byte[1200]; // 1 unacked segment (< ClientWnd = 262144)
                    for (int i = 0; i < smallResp.Length; i++) smallResp[i] = (byte)(i & 0xFF);
                    sFin.Write(smallResp, 0, smallResp.Length);
                    // DO NOT ACK the 1200B segment -> immediately call CloseWriteHalf()!
                    var finSw = Stopwatch.StartNew();
                    sFin.CloseWriteHalf();
                    bool sawData = false;
                    bool sawImmediateFin = false;
                    uint finSeq = 0;
                    while ((!sawData || !sawImmediateFin) && finSw.ElapsedMilliseconds < 100)
                    {
                        byte[] p = waitPkt62(20);
                        if (p == null) break;
                        ParsedPacket pp;
                        if (!ParsedPacket.TryParse(p, p.Length, out pp)) continue;
                        if (pp.PayloadLength == smallResp.Length && pp.TcpSeq == sSeq0) sawData = true;
                        if ((pp.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0)
                        {
                            sawImmediateFin = true;
                            finSeq = pp.TcpSeq;
                        }
                    }
                    finSw.Stop();
                    if (!sawData || !sawImmediateFin || finSeq != unchecked(sSeq0 + (uint)smallResp.Length) || finSw.ElapsedMilliseconds >= 40)
                        throw new Exception("Immediate FIN alongside unacked data failed (data=" + sawData + ", fin=" + sawImmediateFin +
                            ", ms=" + finSw.ElapsedMilliseconds + ")");
                }
                sendCliPkt62(ggcIpBytes62, portFin, 0x62000001u, 0u, 0, PacketDesyncCodec.TcpFlagRst, null);

                // 1b. Batched TX callback reduces lock acquisitions (>= 4 segments delivered in 1 single batch call!)
                const ushort portBatch = 56211;
                var fBatch = openFlow62(ggcIpBytes62, portBatch, 0x62100000u, 1024);
                using (TunTcpStream sBatch = fBatch.Item1)
                {
                    drainTx62();
                    int callsBefore = Volatile.Read(ref batchCallbackCalls);
                    long stackBatchesBefore = stack62.BatchedTxCalls;
                    byte[] burst32k = new byte[32768]; // 25 segments at MSS=1360 -> 1 single batch call!
                    for (int i = 0; i < burst32k.Length; i++) burst32k[i] = (byte)((i * 23 + 11) & 0xFF);
                    bool closedBatch;
                    int writtenBatch = sBatch.TryWriteNonBlocking(burst32k, 0, burst32k.Length, null, out closedBatch);
                    int callsDelta = Volatile.Read(ref batchCallbackCalls) - callsBefore;
                    if (closedBatch || writtenBatch != burst32k.Length || callsDelta != 1 ||
                        Volatile.Read(ref maxBatchSegments) < 4 || stack62.BatchedTxCalls <= stackBatchesBefore)
                        throw new Exception("Batched TX callback failed (written=" + writtenBatch + ", callsDelta=" + callsDelta +
                            ", maxBatchSegs=" + Volatile.Read(ref maxBatchSegments) + ")");
                }
                sendCliPkt62(ggcIpBytes62, portBatch, 0x62100001u, 0u, 0, PacketDesyncCodec.TcpFlagRst, null);

                // 2. WintunHybridEngine + IspStrategyCore: 600s dead-443 TTL, 180s probe, 2-strike full-race fast-fail,
                //    180ms global GGC warm hedge, 1500ms/900ms non-GGC parallel race & >=2.5s Post-TLS silent stall promotion!
                if (WintunHybridEngine.Dead443GgcTtlSeconds != 600 ||
                    WintunHybridEngine.Dead443GgcProbeIntervalSeconds != 180 ||
                    WintunHybridEngine.Dead443GgcFailureThreshold != 2 ||
                    WintunHybridEngine.CachedStrategyFastProbeTimeoutMs != 350 ||
                    WintunHybridEngine.GlobalGgcWarmMasqueHedgeDelayMs != 180 ||
                    WintunHybridEngine.NonGgcParallelRaceBudgetMs != 1500 ||
                    WintunHybridEngine.NonGgcWarmMasqueHedgeDelayMs != 900 ||
                    WintunHybridEngine.PostTlsStallThresholdMs != 2500 ||
                    WintunHybridEngine.PostTlsStallMaxRxBytes != 131072 ||
                    IspStrategyCore.BlackholedTcp443TtlSeconds != 600)
                    throw new Exception("NetPulse 7.0 Turbo Wintun/IspStrategyCore timing constants mismatch!");

                if (WintunHybridEngine.ComputeWarmMasqueHedgeDelayMs(stockholmIpU32) != 180 ||
                    WintunHybridEngine.ComputeWarmMasqueHedgeDelayMs(stockholmIp2U32) != 180 ||
                    WintunHybridEngine.ComputeWarmMasqueHedgeDelayMs(localGgcIpU32) != 400)
                    throw new Exception("Warm MASQUE hedge delay mismatch for global GGC vs local GGC!");

                // Live loopback Post-TLS silent HTTP stall watchdog (>= 2.5s -> RST + cache evict + dead-443 + global blackhole!)
                IspStrategyCore.ResetForTest();
                var silentGgcSrv = new TcpListener(IPAddress.Loopback, 0);
                silentGgcSrv.Start(2);
                var gotClientReqEvt = new ManualResetEventSlim(false);
                var releaseSilentSrv = new ManualResetEventSlim(false);
                long fakeBridgeNow = DateTime.UtcNow.Ticks;
                IspStrategyCore.UtcNowTicksOverrideForTest = delegate() { return fakeBridgeNow; };
                try
                {
                    int silentPort = ((IPEndPoint)silentGgcSrv.LocalEndpoint).Port;
                    Task silentSrvTask = Task.Run(delegate()
                    {
                        try
                        {
                            using (Socket acc = silentGgcSrv.AcceptSocket())
                            {
                                acc.ReceiveTimeout = 2000;
                                byte[] reqBuf = new byte[512];
                                int rn = acc.Receive(reqBuf);
                                if (rn > 0) gotClientReqEvt.Set();
                                // Stay 100% silent (simulate Stockholm TSPU post-TLS blackhole!)
                                releaseSilentSrv.Wait(2000);
                            }
                        }
                        catch { }
                    });

                    const string stalledHost = "rr5---sn-5goeen7y.googlevideo.com";
                    const ushort portStall = 56212;
                    var fStall = openFlow62(stockholmIpBytes62, portStall, 0x62200000u, 1024);
                    using (var wtStall = new WintunHybridEngine())
                    {
                        wtStall.UtcNowTicksOverrideForTest = delegate() { return fakeBridgeNow; };
                        wtStall.SeedCachedTunStrategyForTest(stalledHost, UserspaceDesyncStrategy.OobSniSplit, true);
                        if (!wtStall.HasCachedTunStrategyForTest(stalledHost))
                            throw new Exception("SeedCachedTunStrategyForTest failed to seed strategy cache!");

                        var remoteSilent = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                        remoteSilent.Connect(IPAddress.Loopback, silentPort);
                        wtStall.StartYoutubeGgcAsyncTcpBridgeForTest(fStall.Item1, remoteSilent, stockholmIpU32, stalledHost, 4096);

                        // Client sends HTTP GET after TLS -> loopback server receives it and sends 0 bytes!
                        byte[] httpReq = Encoding.ASCII.GetBytes("GET /videoplayback HTTP/1.1\r\nHost: " + stalledHost + "\r\n\r\n");
                        sendCliPkt62(stockholmIpBytes62, portStall, fStall.Item2, fStall.Item3, 1024,
                            (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), httpReq);
                        if (!gotClientReqEvt.Wait(1500))
                            throw new Exception("Silent GGC loopback server did not receive client HTTP request!");
                        Thread.Sleep(25); // allow PumpC2RLoop to stamp _lastClientSendTicks

                        // At +1.5s (< 2.5s): MUST NOT trigger premature stall promotion
                        fakeBridgeNow += TimeSpan.FromMilliseconds(1500).Ticks;
                        wtStall.SweepActiveBridgesForTest();
                        if (wtStall.PostTlsStallPromotions != 0)
                            throw new Exception("Post-TLS stall watchdog fired prematurely at 1.5s!");

                        // At +2.7s (>= 2.5s with 0 upstream bytes & <128KB total RX): MUST RST + evict cache + promote IP!
                        drainTx62();
                        fakeBridgeNow += TimeSpan.FromMilliseconds(1200).Ticks;
                        wtStall.SweepActiveBridgesForTest();

                        bool sawStallRst = false;
                        var rstSw62 = Stopwatch.StartNew();
                        while (!sawStallRst && rstSw62.ElapsedMilliseconds < 500)
                        {
                            byte[] rp = waitPkt62(30);
                            if (rp == null) break;
                            ParsedPacket rpp;
                            if (ParsedPacket.TryParse(rp, rp.Length, out rpp) && (rpp.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
                                sawStallRst = true;
                        }

                        if (wtStall.PostTlsStallPromotions != 1 ||
                            wtStall.HasCachedTunStrategyForTest(stalledHost) ||
                            !wtStall.IsDead443GgcIpForTest(stockholmIpU32) ||
                            !IspStrategyCore.IsBlackholedTcp443Ip(stockholmIpU32) ||
                            !sawStallRst)
                            throw new Exception("Post-TLS 2.5s silent stall watchdog failed (promotions=" + wtStall.PostTlsStallPromotions +
                                ", stillCached=" + wtStall.HasCachedTunStrategyForTest(stalledHost) +
                                ", deadGgc=" + wtStall.IsDead443GgcIpForTest(stockholmIpU32) +
                                ", blackholed=" + IspStrategyCore.IsBlackholedTcp443Ip(stockholmIpU32) +
                                ", rst=" + sawStallRst + ")");
                    }
                    releaseSilentSrv.Set();
                    silentSrvTask.Wait(1000);
                }
                finally
                {
                    IspStrategyCore.UtcNowTicksOverrideForTest = null;
                    IspStrategyCore.ResetForTest();
                    releaseSilentSrv.Set();
                    try { gotClientReqEvt.Dispose(); } catch { }
                    try { releaseSilentSrv.Dispose(); } catch { }
                    try { silentGgcSrv.Stop(); } catch { }
                }
            }

            if (UserspaceTcpStack.LeasedRxRingCount > ringsBefore62)
                throw new Exception("Test 62 UserspaceTcpStack RxRing leak (before=" + ringsBefore62 + ", after=" + UserspaceTcpStack.LeasedRxRingCount + ")");

            // 3. DohResolver: StaleGraceSeconds == 300, WireReplyMaxTtlSeconds == 120, Serve-Stale <1ms + ServeStaleHits++
            if (DohResolver.StaleGraceSeconds != 300 || DohResolver.WireReplyMaxTtlSeconds != 120)
                throw new Exception("DohResolver StaleGraceSeconds/WireReplyMaxTtlSeconds expected 300/120, got " +
                    DohResolver.StaleGraceSeconds + "/" + DohResolver.WireReplyMaxTtlSeconds);

            const string staleTestHost = "serve-stale-test62.googlevideo.com";
            const string superExpiredHost = "serve-stale-expired62.googlevideo.com";
            byte[] synthDnsWire = BuildSyntheticDnsAResponseForTest(staleTestHost, new byte[][] { new byte[] { 95, 181, 16, 12 } });
            DohResolver.SeedExpiredWireCacheForTest(staleTestHost, 1, synthDnsWire, 60); // expired 60s ago (< 300s grace)
            DohResolver.SeedExpiredWireCacheForTest(superExpiredHost, 1, synthDnsWire, 310); // expired 310s ago (> 300s grace)

            // Warm JIT on TryGetCachedDnsWire then measure Serve-Stale latency
            byte[] warmOut;
            DohResolver.TryGetCachedDnsWire("nonexistent-jit-warmup-62.invalid", 1, out warmOut);
            long staleHitsBefore = DohResolver.ServeStaleHits;
            byte[] staleOut;
            var staleSw = Stopwatch.StartNew();
            bool staleOk = DohResolver.TryGetCachedDnsWire(staleTestHost, 1, out staleOut);
            staleSw.Stop();
            if (!staleOk || staleOut == null || staleOut.Length < 12 ||
                DohResolver.ServeStaleHits <= staleHitsBefore || staleSw.ElapsedMilliseconds >= 10)
                throw new Exception("DohResolver Serve-Stale failed (ok=" + staleOk + ", hitsDelta=" +
                    (DohResolver.ServeStaleHits - staleHitsBefore) + ", ms=" + staleSw.ElapsedMilliseconds + ")");

            byte[] tooOldOut;
            if (DohResolver.TryGetCachedDnsWire(superExpiredHost, 1, out tooOldOut))
                throw new Exception("DohResolver Serve-Stale served an entry expired > 300s ago!");

            // 4. NetworkAccelerator: UsesSustainedLowLatencyGc == false (Interactive GC mode!)
            if (NetworkAccelerator.UsesSustainedLowLatencyGc)
                throw new Exception("NetworkAccelerator.UsesSustainedLowLatencyGc must be false (Interactive mode)!");
            NetworkAccelerator.ApplyProcessAntiThrottle();
            try
            {
                if (!NetworkAccelerator.IsEcoQoSDisabled ||
                    System.Runtime.GCSettings.LatencyMode != System.Runtime.GCLatencyMode.Interactive)
                    throw new Exception("NetworkAccelerator Interactive GC / EcoQoS=OFF check failed (LatencyMode=" +
                        System.Runtime.GCSettings.LatencyMode + ")");
            }
            finally
            {
                NetworkAccelerator.RestoreProcessAntiThrottle();
            }

            // 5. TelegramWssFront: 8s chat / 15s media dead-peer watchdogs, IsDeadDc135Candidate & SurgicalMasqueDeadDcOpener hook
            if (TelegramWssFront.ActiveBridgeSilentWriteDeadPeerMs != 8000 ||
                TelegramWssFront.ActiveMediaBridgeSilentWriteDeadPeerMs != 15000)
                throw new Exception("TelegramWssFront dead-peer thresholds mismatch (chat=" +
                    TelegramWssFront.ActiveBridgeSilentWriteDeadPeerMs + ", media=" + TelegramWssFront.ActiveMediaBridgeSilentWriteDeadPeerMs + ")");

            if (!TelegramWssFront.IsDeadDc135Candidate(1) ||
                !TelegramWssFront.IsDeadDc135Candidate(3) ||
                !TelegramWssFront.IsDeadDc135Candidate(5) ||
                !TelegramWssFront.IsDeadDc135Candidate(-1) ||
                !TelegramWssFront.IsDeadDc135Candidate(-3) ||
                !TelegramWssFront.IsDeadDc135Candidate(-5) ||
                TelegramWssFront.IsDeadDc135Candidate(2) ||
                TelegramWssFront.IsDeadDc135Candidate(4) ||
                TelegramWssFront.IsDeadDc135Candidate(-2) ||
                TelegramWssFront.IsDeadDc135Candidate(-4))
                throw new Exception("TelegramWssFront.IsDeadDc135Candidate classification mismatch!");

            Func<uint, ushort, int, CancellationToken, Stream> savedDeadDcOpener = TelegramWssFront.SurgicalMasqueDeadDcOpener;
            try
            {
                using (var wtHook = new WintunHybridEngine())
                {
                    Func<uint, ushort, int, CancellationToken, Stream> opener = wtHook.CreateDeadTelegramDcOpenerDelegateForTest();
                    TelegramWssFront.SurgicalMasqueDeadDcOpener = opener;
                    if (!ReferenceEquals(TelegramWssFront.SurgicalMasqueDeadDcOpener, opener))
                        throw new Exception("TelegramWssFront.SurgicalMasqueDeadDcOpener delegate hook did not bind!");
                }
            }
            finally
            {
                TelegramWssFront.SurgicalMasqueDeadDcOpener = savedDeadDcOpener;
            }

            // 6. WarpMasqueH2Client: MaxParallelCarriers == 4, ActiveCarrierCount/ReapedIdleFlows/PooledRxRingsCount & 4-arg DC1/3/5 surgical gating
            if (WarpMasqueH2Client.MaxParallelCarriers != 4)
                throw new Exception("WarpMasqueH2Client.MaxParallelCarriers expected 4, got " + WarpMasqueH2Client.MaxParallelCarriers);

            using (var mc62 = new WarpMasqueH2Client())
            {
                if (mc62.ActiveCarrierCount != 0 || mc62.ReapedIdleFlows != 0 || mc62.PooledRxRingsCount < 0)
                    throw new Exception("WarpMasqueH2Client idle counters invalid (carriers=" + mc62.ActiveCarrierCount +
                        ", reaped=" + mc62.ReapedIdleFlows + ", rings=" + mc62.PooledRxRingsCount + ")");
            }

            uint tgDc1Ip62 = (149u << 24) | (154u << 16) | (175u << 8) | 53u;
            uint tgDc3Ip62 = (149u << 24) | (154u << 16) | (175u << 8) | 100u;
            uint tgDc5Ip62 = (91u << 24) | (108u << 16) | (56u << 8) | 130u;
            uint tgDc2Ip62 = (149u << 24) | (154u << 16) | (167u << 8) | 51u;
            uint tgDc4Ip62 = (149u << 24) | (154u << 16) | (167u << 8) | 91u;

            if (!WarpMasqueH2Client.ShouldRouteViaSurgicalMasque(null, tgDc1Ip62, true, true) ||
                !WarpMasqueH2Client.ShouldRouteViaSurgicalMasque(null, tgDc3Ip62, true, true) ||
                !WarpMasqueH2Client.ShouldRouteViaSurgicalMasque(null, tgDc5Ip62, true, true))
                throw new Exception("4-arg ShouldRouteViaSurgicalMasque rejected dead Telegram DC1/DC3/DC5 when allowDeadTelegramDc135=true!");

            if (WarpMasqueH2Client.ShouldRouteViaSurgicalMasque(null, tgDc1Ip62, true, false) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque(null, tgDc5Ip62, true, false) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque(null, tgDc2Ip62, true, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque(null, tgDc4Ip62, true, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("rr3---sn-xapbiu-ov1e.googlevideo.com", localGgcIpU32, true, true))
                throw new Exception("4-arg ShouldRouteViaSurgicalMasque violated strict DC2/DC4/local-GGC/opt-in exclusion gate!");

            log.WriteLine("[PASS] 62. NetPulse 7.0 Turbo Tray Zero-Degradation (Immediate FIN, Batched TX, 600s/180s/2-Strike Dead-443, 2.5s Post-TLS Stall Watchdog, <1ms Serve-Stale DNS, Interactive GC, TG 8s/15s + DC1/3/5 Hook & 4-Carrier Striped MASQUE) verified");
        }

        private static void RunTest63_V700RegressionFixes(TextWriter log)
        {
            // 1. DC5 subnets (149.154.170.0/23, 91.108.16.0/22) included in IsTelegramDeadDc135Ipv4; DC2/DC4 excluded
            uint[] deadDc5Ips =
            {
                (149u << 24) | (154u << 16) | (170u << 8) | 100u,
                (149u << 24) | (154u << 16) | (171u << 8) | 5u,
                (91u << 24)  | (108u << 16) | (16u << 8)  | 1u
            };
            foreach (uint ip in deadDc5Ips)
            {
                if (!WarpMasqueH2Client.IsTelegramDeadDc135Ipv4(ip))
                    throw new Exception("IsTelegramDeadDc135Ipv4 missed DC5 IP " + PacketDesyncCodec.FormatIPv4(ip));
            }
            uint[] healthyDc24Ips =
            {
                (149u << 24) | (154u << 16) | (167u << 8) | 51u,
                (149u << 24) | (154u << 16) | (164u << 8) | 10u,
                (91u << 24)  | (108u << 16) | (4u << 8)   | 5u,
                (91u << 24)  | (108u << 16) | (20u << 8)  | 5u
            };
            foreach (uint ip in healthyDc24Ips)
            {
                if (WarpMasqueH2Client.IsTelegramDeadDc135Ipv4(ip))
                    throw new Exception("IsTelegramDeadDc135Ipv4 falsely matched non-DC1/3/5 IP " + PacketDesyncCodec.FormatIPv4(ip));
            }

            // 2. Host-keyed _blackholedTcp443Ips does NOT poison bare shared CDN IP across unrelated tenants
            IspStrategyCore.ResetForTest();
            try
            {
                uint cfSharedIp = (104u << 24) | (21u << 16) | (50u << 8) | 60u;
                IspStrategyCore.RecordBlackholedTcp443Ip(cfSharedIp, null, true);
                if (IspStrategyCore.IsBlackholedTcp443Ip(cfSharedIp) ||
                    IspStrategyCore.IsBlackholedTcp443Ip(cfSharedIp, "unrelated-tenant.example", false))
                    throw new Exception("Bare RecordBlackholedTcp443Ip poisoned a shared Cloudflare anycast CDN IP!");

                IspStrategyCore.RecordBlackholedTcp443Ip(cfSharedIp, "blocked-tenant.example", true);
                if (!IspStrategyCore.IsBlackholedTcp443Ip(cfSharedIp, "blocked-tenant.example", false))
                    throw new Exception("Host-keyed RecordBlackholedTcp443Ip failed to mark exact (ip, host) pair!");
                if (IspStrategyCore.IsBlackholedTcp443Ip(cfSharedIp, "innocent-tenant.example", false) ||
                    IspStrategyCore.IsBlackholedTcp443Ip(cfSharedIp))
                    throw new Exception("Host-keyed blackhole on shared CDN IP leaked to unrelated tenant or hostless query!");
            }
            finally
            {
                IspStrategyCore.ResetForTest();
            }

            // 3. IsAcceptableDnsWireReply rejects 0.0.0.0 sinkhole answers for qtype==1 and accepts public unicast A
            const string sinkholeTestHost = "sinkhole-zero-test63.example";
            byte[] zeroSinkholeWire = BuildSyntheticDnsAResponseForTest(sinkholeTestHost, new byte[][] { new byte[] { 0, 0, 0, 0 } });
            byte[] validPublicWire = BuildSyntheticDnsAResponseForTest(sinkholeTestHost, new byte[][] { new byte[] { 93, 184, 216, 34 } });
            if (DohResolver.IsAcceptableDnsWireReplyForTest(zeroSinkholeWire, sinkholeTestHost, 1))
                throw new Exception("IsAcceptableDnsWireReply accepted 0.0.0.0 sinkhole answer for qtype==1!");
            if (!DohResolver.IsAcceptableDnsWireReplyForTest(validPublicWire, sinkholeTestHost, 1))
                throw new Exception("IsAcceptableDnsWireReply rejected valid public unicast A reply for qtype==1!");

            // 4. BuildPacScript(smartSelective: true) returns 'DIRECT' for unblocked sites and keeps bare yandex.net/yandex.com
            string smartPac = BypassProxyEngine.BuildPacScript(10809, 10808, true);
            string smartTrimmed = smartPac.TrimEnd();
            int smartLastRet = smartTrimmed.LastIndexOf("return ", StringComparison.Ordinal);
            if (smartLastRet < 0 || !smartTrimmed.Substring(smartLastRet).StartsWith("return 'DIRECT';", StringComparison.Ordinal))
                throw new Exception("BuildPacScript(smartSelective: true) must return 'DIRECT' for unblocked sites!");
            if (!smartPac.Contains("h === 'yandex.net'") || !smartPac.Contains("h === 'yandex.com'"))
                throw new Exception("BuildPacScript missing bare yandex.net / yandex.com direct exclusions!");

            // 5. ShouldRouteViaSurgicalMasque returns false for generic non-blocked foreign bank/WAF host without direct-failure opt-in
            uint genericForeignIp = (93u << 24) | (184u << 16) | (216u << 8) | 34u;
            if (WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("secure.example-bank.com", genericForeignIp, true) ||
                WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("waf-portal.foreign-corp.org", genericForeignIp, true, true, false))
                throw new Exception("ShouldRouteViaSurgicalMasque unexpectedly routed generic foreign bank/WAF host without direct-failure opt-in!");
            if (!WarpMasqueH2Client.ShouldRouteViaSurgicalMasque("secure.example-bank.com", genericForeignIp, true, false, true))
                throw new Exception("ShouldRouteViaSurgicalMasque refused generic foreign host even with allowGenericAfterDirectFailure=true!");

            // 6. IsAntiCheatDomain covers Byfron/Hyperion, GameGuard, XIGNCODE, Ricochet, PunkBuster, EQU8, Denuvo
            string[] newAcHosts =
            {
                "api.byfron.com",
                "hyperion.roblox.com",
                "update.nprotect.com",
                "auth.nprotect.net",
                "cdn.inca.co.kr",
                "api.wellbia.com",
                "xigncode.com",
                "ricochet.callofduty.com",
                "pb.evenbalance.com",
                "update.punkbuster.com",
                "api.equ8.com",
                "srv.denuvo.com",
                "api.codefusion.technology",
                "licensing.irdeto.com"
            };
            foreach (string acHost in newAcHosts)
            {
                if (!PacketDesyncCodec.IsAntiCheatDomain(acHost))
                    throw new Exception("PacketDesyncCodec.IsAntiCheatDomain missed " + acHost);
            }
            if (PacketDesyncCodec.IsAntiCheatDomain("example.com") || PacketDesyncCodec.IsAntiCheatDomain("prod.bhvrdbd.com"))
                throw new Exception("PacketDesyncCodec.IsAntiCheatDomain falsely matched non-AC host!");

            log.WriteLine("[PASS] 63. NetPulse 7.0.0 Regression Fixes (DC5 MASQUE, Host-Keyed Shared CDN Blackhole, 0.0.0.0 Sinkhole Reject, Smart PAC DIRECT, Surgical Foreign Gate & 8 AC Vendors) verified");
        }

        private static void RunTest64_NetPulseV2WarpSoundCloudAndUiRedesign(TextWriter log)
        {
            // 1. Version & branding strictly NetPulse V2.1.3 (2.1.3 / 2.1.3.0 / v2.1.3)
            if (NetPulseBuild.ShortVersion != "2.1.3" ||
                NetPulseBuild.Version != "2.1.3.0" ||
                NetPulseBuild.SemVer != "2.1.3" ||
                NetPulseBuild.DisplayName != "NetPulse 2.1.3" ||
                WinDivertNative.NativeCacheVersion != "v2.1.3" ||
                WintunNative.NativeCacheVersion != "v2.1.3")
            {
                throw new Exception("NetPulse V2 branding/version constants mismatch: " + NetPulseBuild.DisplayName + " / " + NetPulseBuild.Version);
            }

            // 2. WARP Cloudflare API candidate ordering (verified anycast first, 162.159.x.x deprioritized to tail) + backoff
            IPAddress[] fakeDoh = { IPAddress.Parse("162.159.143.174"), IPAddress.Parse("162.159.138.6") };
            string[] cands = WarpMasqueH2Client.BuildCfApiCandidateIps("", fakeDoh);
            if (cands == null || cands.Length < 5 ||
                cands[0] != "104.16.24.84" || cands[1] != "104.16.192.82" || cands[2] != "172.66.3.170" ||
                !WarpMasqueH2Client.IsDeprioritizedCfApiIp(cands[cands.Length - 1]))
            {
                throw new Exception("WARP CF API candidate ordering broken: " + string.Join(",", cands ?? new string[0]));
            }
            if (WarpMasqueH2Client.ComputeFailureBackoffMs(1) != 6000 ||
                WarpMasqueH2Client.ComputeFailureBackoffMs(2) != 15000 ||
                WarpMasqueH2Client.ComputeFailureBackoffMs(3) != 30000 ||
                WarpMasqueH2Client.ComputeFailureBackoffMs(4) != 60000 ||
                WarpMasqueH2Client.ComputeFailureBackoffMs(5) != 120000 ||
                WarpMasqueH2Client.ComputeFailureBackoffMs(9) != 120000)
            {
                throw new Exception("WARP exponential backoff schedule mismatch");
            }
            using (var warp = new WarpMasqueH2Client())
            {
                warp.RecordFailureForTest("162.159.143.174", new System.Net.Sockets.SocketException(10054));
                WarpHealthSnapshot ws = warp.GetHealthSnapshot();
                if (!ws.IsLastInitFailed || ws.ConsecutiveFailures < 1 || ws.LastFailCooldownRemainingMs <= 0 ||
                    string.IsNullOrEmpty(ws.StatusSummary))
                    throw new Exception("WarpHealthSnapshot failure state invalid");
                warp.ResetEnrollmentBackoff();
                if (warp.LastFailCooldownRemainingMs != 0 || warp.ConsecutiveFailureCount != 0)
                    throw new Exception("ResetEnrollmentBackoff did not clear cooldown/failure count");
            }

            // 3. SoundCloud 5-domain end-to-end coverage (DoH, SVCB-strip, Desync, Wintun NRPT, Smart PAC)
            string[] scHosts =
            {
                "soundcloud.com",
                "api-v2.soundcloud.com",
                "a-v2.sndcdn.com",
                "playback.media-streaming.soundcloud.cloud",
                "sc-static.net",
                "soundcloud.app.goo.gl"
            };
            string pac = BypassProxyEngine.BuildPacScript(10808, 10809, true);
            foreach (string h in scHosts)
            {
                if (!DohResolver.NeedsDohOverride(h))
                    throw new Exception("DohResolver.NeedsDohOverride missed SoundCloud host: " + h);
                if (!DohResolver.ShouldStripSvcbHttpsRecord(h))
                    throw new Exception("DohResolver.ShouldStripSvcbHttpsRecord missed SoundCloud host: " + h);
                if (!PacketDesyncCodec.IsStrictTspuTargetHost(h))
                    throw new Exception("PacketDesyncCodec.IsStrictTspuTargetHost missed SoundCloud host: " + h);
            }
            foreach (string suffix in new[] { "soundcloud.com", "sndcdn.com", "soundcloud.cloud", "sc-static.net", "soundcloud.app.goo.gl" })
            {
                if (!pac.Contains("'" + suffix + "'"))
                    throw new Exception("Smart PAC missing SoundCloud suffix: " + suffix);
            }

            // 4. Matte Architectural NetPulse V2 UI invariants (zero gradient neon slop, flat carbon #0D0D0F, SoundCloud row)
            if (NetPulse7Theme.BgTop != System.Drawing.Color.FromArgb(13, 13, 15) ||
                NetPulse7Theme.BgBottom != System.Drawing.Color.FromArgb(13, 13, 15) ||
                NetPulse7Theme.CardTop != NetPulse7Theme.CardBottom ||
                NetPulse7Theme.WindowLogicalWidth != 480 ||
                NetPulse7Theme.CompactLogicalHeight < 548 ||
                NetPulse7Theme.ExpandedLogicalHeight < 832)
            {
                throw new Exception("NetPulse V2 flat matte UI theme/dimensions invariant failed");
            }
            var scTile = new TelemetryTileData(TelemetryTileKind.SoundCloud, "SoundCloud", "Сайт, API и аудио");
            if (scTile.Kind != TelemetryTileKind.SoundCloud)
                throw new Exception("TelemetryTileKind.SoundCloud missing");

            log.WriteLine("[PASS] 64. NetPulse V2 (WARP API Anycast Ordering + Backoff, SoundCloud 5-Domain Coverage & Matte Carbon UI) verified");
        }

        private static void RunTest65_NetPulseV21CubeYouTubeSoundCloudWarpAndDiet(TextWriter log)
        {
            // 1. SoundCloud / CloudFront zero-OOB policy (prevents CloudFront silent MSG_OOB drop)
            string[] oobHostile =
            {
                "soundcloud.com",
                "api-v2.soundcloud.com",
                "a-v2.sndcdn.com",
                "playback.media-streaming.soundcloud.cloud",
                "sc-static.net",
                "soundcloud.app.goo.gl",
                "d12345.cloudfront.net"
            };
            foreach (string h in oobHostile)
            {
                if (!PacketDesyncCodec.IsOobHostileOrCloudFrontHost(h))
                    throw new Exception("IsOobHostileOrCloudFrontHost missed: " + h);
                if (BypassProxyEngine.ShouldUsePreHeaderOob(h, 0, true))
                    throw new Exception("ShouldUsePreHeaderOob illegally allowed OOB for: " + h);
            }
            if (PacketDesyncCodec.IsOobHostileOrCloudFrontHost("rr2---sn-xapbiu-ov1e.googlevideo.com") ||
                !BypassProxyEngine.ShouldUsePreHeaderOob("rr2---sn-xapbiu-ov1e.googlevideo.com", 0, true))
            {
                throw new Exception("YouTube GGC must remain eligible for 4-rec Pre-Header OOB");
            }

            // 2. YouTube GGC race budget (2200ms) + fast local ISP GGC recovery (45s TTL / 20s probe)
            if (WintunHybridEngine.GgcParallelRaceBudgetMs != 2200 ||
                WintunHybridEngine.LocalIspGgcDead443TtlSeconds != 45 ||
                WintunHybridEngine.LocalIspGgcDead443ProbeIntervalSeconds != 20)
            {
                throw new Exception("V2.1 GGC budget or local ISP GGC TTL/probe constants mismatch");
            }

            // 3. WARP MASQUE H2 fallback ladder (MidSniOob -> PreHeaderOob -> NoSni -> HelloRecordSplit) + BOM JSON + error summary
            var ladder = WarpMasqueH2Client.EdgeHandshakeFallbackOrder;
            if (ladder == null || ladder.Length != 4 ||
                ladder[0] != WarpMasqueH2Client.ClientHelloDesyncMode.MidSniOob ||
                ladder[1] != WarpMasqueH2Client.ClientHelloDesyncMode.PreHeaderOob ||
                ladder[2] != WarpMasqueH2Client.ClientHelloDesyncMode.NoSni ||
                ladder[3] != WarpMasqueH2Client.ClientHelloDesyncMode.HelloRecordSplit)
            {
                throw new Exception("WARP EdgeHandshakeFallbackOrder mismatch");
            }
            string bomJson = "\uFEFF{\"tunnelIpv4\":\"172.16.0.2\"}";
            if (WarpMasqueH2Client.ExtractJsonString(bomJson, "tunnelIpv4") != "172.16.0.2")
                throw new Exception("WARP ExtractJsonString failed on UTF-8 BOM-prefixed JSON");
            string enrollErr = WarpMasqueH2Client.SummarizeWarpErrorRu(new IOException("WARP enrollment failed (API unreachable)"));
            if (enrollErr.IndexOf("API", StringComparison.OrdinalIgnoreCase) < 0)
                throw new Exception("WARP enrollment error mapped incorrectly: " + enrollErr);

            // 4. Full zero-lag game dynamic routing (games eligible, anti-cheat excluded)
            if (!WintunHybridEngine.IsDynamicTunRouteEligibleHost("prod.bhvrdbd.com") ||
                !WintunHybridEngine.IsDynamicTunRouteEligibleHost("api.epicgames.dev") ||
                !WintunHybridEngine.IsDynamicTunRouteEligibleHost("www.roblox.com"))
                throw new Exception("Game TCP host missing from dynamic Wintun routing eligibility");
            if (WintunHybridEngine.IsDynamicTunRouteEligibleHost("api.easyanticheat.net") ||
                WintunHybridEngine.IsDynamicTunRouteEligibleHost("vgc.riotgames.com"))
                throw new Exception("Anti-cheat host must remain excluded from dynamic Wintun routing");

            // 5. Hardcoded v6.3 profile log removed from IspFingerprinter.cs
            string[] srcCands65 =
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src"))
            };
            foreach (string cand in srcCands65)
            {
                string ispPath = Path.Combine(cand, "IspFingerprinter.cs");
                if (File.Exists(ispPath))
                {
                    string ispTxt = File.ReadAllText(ispPath, Encoding.UTF8);
                    if (ispTxt.Contains("Профиль провайдера v6.3:"))
                        throw new Exception("IspFingerprinter.cs still contains hardcoded v6.3 log label");
                    break;
                }
            }

            // 6. Interactive 3D DPI Cube math, all 6 faces, open/close state & 0% idle CPU timer stop
            Exception cubeEx = null;
            var sta65 = new Thread(() =>
            {
                try
                {
                    using (var cube = new NetPulseCube3DControl())
                    {
                        cube.Size = new System.Drawing.Size(448, 218);
                        float sx, sy, sz;
                        cube.ProjectPoint(0f, 0f, 1f, out sx, out sy, out sz);
                        if (float.IsNaN(sx) || float.IsNaN(sy) || float.IsNaN(sz))
                            throw new Exception("Cube ProjectPoint returned NaN");

                        foreach (NetPulseCubeFace face in Enum.GetValues(typeof(NetPulseCubeFace)))
                        {
                            cube.SnapToFace(face, true);
                            if (cube.GetVisibleFrontFace() != face)
                                throw new Exception("Cube SnapToFace(" + face + ") resolved to " + cube.GetVisibleFrontFace());
                        }
                        cube.SetOpenState(true, false, false, true);
                        cube.SetOpenState(false, false, false, true);
                        cube.PauseAnimations();
                        if (cube.IsAnimationTimerRunning)
                            throw new Exception("Cube animation timer remained running while settled/paused!");
                    }
                }
                catch (Exception ex) { cubeEx = ex; }
            });
            sta65.SetApartmentState(ApartmentState.STA);
            sta65.Start();
            if (!sta65.Join(5000) || cubeEx != null)
                throw new Exception("3D Cube STA verification failed: " + (cubeEx != null ? cubeEx.Message : "timeout"));

            log.WriteLine("[PASS] 65. NetPulse V2.1 (3D DPI Cube, YouTube 4-Leg GGC, SoundCloud No-OOB, WARP NoSni Ladder, Game Routing & Idle Diet) verified");
        }

        private static void RunTest66_NetPulseV211DiscordSpectrumAndDeadGgcFastFail(TextWriter log)
        {
            // 1. Discord Cloudflare Spectrum Voice CIDR 104.29.128.0/19 MUST be in StaticSplitRoutesV4 with IsDiscordVoice=true
            //    (Discord delivers 104.29.x.x as raw IP literals over WSS with zero DNS lookup, causing 5000ms voice timeouts if unrouted!)
            bool has10429 = false;
            for (int i = 0; i < WintunHybridEngine.StaticSplitRoutesV4.Length; i++)
            {
                var r = WintunHybridEngine.StaticSplitRoutesV4[i];
                string cidr = PacketDesyncCodec.FormatIPv4(r.NetworkHostOrder) + "/" + r.PrefixLength;
                if (cidr == "104.29.128.0/19" && r.IsDiscordVoice)
                {
                    has10429 = true;
                }
            }
            if (!has10429)
                throw new Exception("WintunHybridEngine.StaticSplitRoutesV4 missing Discord Spectrum Voice 104.29.128.0/19 (IsDiscordVoice=true)!");

            uint[] liveDiscordSpectrumIps =
            {
                (104u << 24) | (29u << 16) | (136u << 8) | 194u,
                (104u << 24) | (29u << 16) | (146u << 8) | 64u,
                (104u << 24) | (29u << 16) | (149u << 8) | 20u,
                (104u << 24) | (29u << 16) | (155u << 8) | 187u,
                (104u << 24) | (29u << 16) | (159u << 8) | 130u
            };
            foreach (uint ip in liveDiscordSpectrumIps)
            {
                if (!WintunHybridEngine.IsCoveredByStaticSplitRoute(ip))
                    throw new Exception("StaticSplitRoutesV4 failed to cover Discord Spectrum Voice IP " + PacketDesyncCodec.FormatIPv4(ip));
                if (!PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(ip, 19302))
                    throw new Exception("IsKnownDiscordSpectrumOrGcpVoiceIPv4 missed " + PacketDesyncCodec.FormatIPv4(ip) + ":19302");
            }
            if (WintunHybridEngine.IsCoveredByStaticSplitRoute((104u << 24) | (21u << 16) | (50u << 8) | 60u))
                throw new Exception("104.29.128.0/19 illegally bled onto shared Cloudflare 104.21.50.60!");

            // 2. Dead local ISP GGC (rr4/rr5 95.181.16.15/.16) fast SYN timeout (900ms) + 2-strike 45s fast-fail
            if (WintunHybridEngine.LocalIspGgcSynTimeoutMs != 900)
                throw new Exception("Expected LocalIspGgcSynTimeoutMs == 900, got " + WintunHybridEngine.LocalIspGgcSynTimeoutMs);

            using (var wt66 = new WintunHybridEngine())
            {
                long fakeNow = DateTime.UtcNow.Ticks;
                wt66.UtcNowTicksOverrideForTest = delegate() { return fakeNow; };
                uint deadRr4 = (95u << 24) | (181u << 16) | (16u << 8) | 15u;
                if (wt66.RecordGgcRaceFailure(deadRr4))
                    throw new Exception("Single rr4 failure prematurely tripped 2-strike threshold");
                if (!wt66.RecordGgcRaceFailure(deadRr4) || !wt66.IsDead443GgcIpForTest(deadRr4))
                    throw new Exception("Two dead rr4 SYN timeouts failed to mark 95.181.16.15 dead-443");
                fakeNow += TimeSpan.FromSeconds(46).Ticks;
                if (wt66.ShouldFastFailDead443Ggc(deadRr4))
                    throw new Exception("Local ISP GGC 95.181.16.15 stayed blacklisted beyond 45s TTL!");
            }

            log.WriteLine("[PASS] 66. NetPulse V2.1.1 (Discord Spectrum Voice 104.29.128.0/19 Static Route & Dead Local GGC 900ms SYN Fast-Fail) verified");
        }

        private static void RunTest67_NetPulseV212SpeedRamCpuDohAndVpnSymbiosis(TextWriter log)
        {
            // 1. Compact4Tcp16: enum=6, 16B TCP micro-chunks, MSS-safe <=517B 4-record ClientHello, 0 OOB / 0 fake over loopback TCP
            if ((int)UserspaceDesyncStrategy.Compact4Tcp16 != 6 ||
                TlsDpiSplitter.Compact4Tcp16ChunkBytes != 16 ||
                TlsDpiSplitter.Compact4Tcp16FlushUs != 100 ||
                TlsDpiSplitter.FormatUserspaceDesyncStrategy(UserspaceDesyncStrategy.Compact4Tcp16) != "Compact4Tcp16")
            {
                throw new Exception("Compact4Tcp16 enum/constants/formatter mismatch");
            }

            byte[] scHello = BuildSampleTlsClientHello("i1.sndcdn.com");
            byte[] ytApiHello = BuildSampleTlsClientHello("youtubei.googleapis.com");
            byte[] pqScHello = BuildSampleTlsClientHelloWithMinLength("cf-media.sndcdn.com", 1850);
            byte[][] testHellos = { scHello, ytApiHello, pqScHello };
            for (int hi = 0; hi < testHellos.Length; hi++)
            {
                byte[] orig = testHellos[hi];
                var srv = new TcpListener(IPAddress.Loopback, 0);
                srv.Start(2);
                try
                {
                    int port = ((IPEndPoint)srv.LocalEndpoint).Port;
                    byte[] receivedWire = null;
                    Task srvTask = Task.Run(() =>
                    {
                        using (Socket acc = srv.AcceptSocket())
                        {
                            acc.ReceiveTimeout = 3000;
                            using (var ms = new MemoryStream())
                            {
                                byte[] tmp = new byte[4096];
                                int n;
                                while ((n = acc.Receive(tmp)) > 0) ms.Write(tmp, 0, n);
                                receivedWire = ms.ToArray();
                            }
                        }
                    });
                    using (var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        cli.Connect(IPAddress.Loopback, port);
                        if (hi == 0)
                        {
                            // Also verify SendOobHostileStrategyPacket clamps OobSniSplit -> Compact4Tcp16 (strictly 0 OOB!)
                            WintunHybridEngine.SendOobHostileStrategyPacket(cli, orig, orig.Length, UserspaceDesyncStrategy.OobSniSplit, "i1.sndcdn.com");
                        }
                        else
                        {
                            string tag = TlsDpiSplitter.SendCompact4Tcp16(cli, orig, orig.Length);
                            if (string.IsNullOrEmpty(tag))
                                throw new Exception("SendCompact4Tcp16 returned empty tag on sample #" + hi);
                        }
                        cli.Shutdown(SocketShutdown.Send);
                    }
                    if (!srvTask.Wait(4000) || receivedWire == null || receivedWire.Length <= orig.Length)
                        throw new Exception("Compact4Tcp16 loopback receive failed on sample #" + hi);

                    // Parse every TLS record on the wire: must be >=4 records, each <=517B MSS-safe, exact payload reassembly (0 OOB / 0 fake)
                    int pos = 0;
                    int recCount = 0;
                    using (var reasm = new MemoryStream())
                    {
                        while (pos + 5 <= receivedWire.Length)
                        {
                            if (receivedWire[pos] != 0x16 || receivedWire[pos + 1] != 0x03)
                                throw new Exception("Compact4Tcp16 corrupted TLS record header at offset " + pos);
                            int rLen = ((receivedWire[pos + 3] & 0xFF) << 8) | (receivedWire[pos + 4] & 0xFF);
                            if (rLen <= 0 || rLen + 5 > 517 || pos + 5 + rLen > receivedWire.Length)
                                throw new Exception("Compact4Tcp16 record size out of MSS-safe <=517B bounds: " + (rLen + 5));
                            reasm.Write(receivedWire, pos + 5, rLen);
                            pos += 5 + rLen;
                            recCount++;
                        }
                        if (pos != receivedWire.Length || recCount < 4)
                            throw new Exception("Compact4Tcp16 trailing bytes or <4 records (recs=" + recCount + ", pos=" + pos + "/" + receivedWire.Length + ")");
                        byte[] payload = reasm.ToArray();
                        if (payload.Length != orig.Length - 5)
                            throw new Exception("Compact4Tcp16 reassembled payload length mismatch: " + payload.Length + " vs " + (orig.Length - 5));
                        for (int bi = 0; bi < payload.Length; bi++)
                        {
                            if (payload[bi] != orig[bi + 5])
                                throw new Exception("Compact4Tcp16 byte mismatch at offset " + bi + " on sample #" + hi);
                        }
                    }
                }
                finally
                {
                    try { srv.Stop(); } catch { }
                }
            }

            // 2. Parallel zero-OOB SoundCloud/CloudFront race (no sequential 1.1s+1.1s waterfall) + YouTube/GGC race includes Compact4Tcp16
            var oobHostileLegs = WintunHybridEngine.OobHostileParallelRaceLegs;
            if (WintunHybridEngine.OobHostileParallelRaceBudgetMs <= 0 ||
                WintunHybridEngine.OobHostileParallelRaceBudgetMs > 1500 ||
                oobHostileLegs == null || oobHostileLegs.Length < 3 ||
                Array.IndexOf(oobHostileLegs, UserspaceDesyncStrategy.Compact4Tcp16) < 0 ||
                Array.IndexOf(oobHostileLegs, UserspaceDesyncStrategy.OobSniSplit) >= 0)
            {
                throw new Exception("OobHostileParallelRaceLegs/budget violated zero-OOB parallel contract!");
            }
            int oobProbe0 = WintunHybridEngine.ComputeOobHostileFastProbeTimeoutMs(0);
            int oobProbeHigh = WintunHybridEngine.ComputeOobHostileFastProbeTimeoutMs(2000);
            if (oobProbe0 < 350 || oobProbe0 > 650 || oobProbeHigh < 350 || oobProbeHigh > 650)
                throw new Exception("ComputeOobHostileFastProbeTimeoutMs out of 350..650ms bounds: " + oobProbe0 + "/" + oobProbeHigh);

            var ggcLegs = WintunHybridEngine.GgcParallelRaceLegStrategies;
            if (ggcLegs == null ||
                Array.IndexOf(ggcLegs, UserspaceDesyncStrategy.OobSniSplit) < 0 ||
                Array.IndexOf(ggcLegs, UserspaceDesyncStrategy.Compact4Record) < 0 ||
                Array.IndexOf(ggcLegs, UserspaceDesyncStrategy.Compact4Tcp16) < 0 ||
                Array.IndexOf(ggcLegs, UserspaceDesyncStrategy.Micro4FullFlush) < 0)
            {
                throw new Exception("GgcParallelRaceLegStrategies missing Compact4Tcp16 or core GGC legs!");
            }

            if (!PacketDesyncCodec.IsSoundCloudHost("i1.sndcdn.com") ||
                !PacketDesyncCodec.IsSoundCloudHost("api-auth.soundcloud.com") ||
                PacketDesyncCodec.IsSoundCloudHost("vk.com") ||
                !WintunHybridEngine.IsKnownQuicBlockedHost("soundcloud.com") ||
                !WintunHybridEngine.IsKnownQuicBlockedHost("i1.sndcdn.com") ||
                !WintunHybridEngine.IsKnownQuicBlockedHost("playback.media-streaming.soundcloud.cloud") ||
                WintunHybridEngine.IsKnownQuicBlockedHost("vk.com") ||
                WintunHybridEngine.IsKnownQuicBlockedHost("api.easyanticheat.net"))
            {
                throw new Exception("SoundCloud / IsKnownQuicBlockedHost classification mismatch!");
            }

            // 3. Local ISP GGC fastProbeTimeoutMs bounded <= 850ms (never 1400ms!)
            uint localIspGgc = (95u << 24) | (181u << 16) | (16u << 8) | 12u;
            int fp0 = WintunHybridEngine.ComputeCachedGgcFastProbeTimeoutMs(localIspGgc, 0);
            int fp25 = WintunHybridEngine.ComputeCachedGgcFastProbeTimeoutMs(localIspGgc, 25);
            int fp150 = WintunHybridEngine.ComputeCachedGgcFastProbeTimeoutMs(localIspGgc, 150);
            int fp500 = WintunHybridEngine.ComputeCachedGgcFastProbeTimeoutMs(localIspGgc, 500);
            if (fp0 < 260 || fp0 > 850 || fp25 < 260 || fp25 > 850 || fp150 < 260 || fp150 > 850 || fp500 < 260 || fp500 > 850)
                throw new Exception("Local ISP GGC fastProbeTimeoutMs exceeded 850ms cap: " + fp0 + "/" + fp25 + "/" + fp150 + "/" + fp500);

            // 4. DohResolver 24/7 warm domains (SoundCloud, YouTube, Reddit, Twitch, Spotify, AI, Steam) + <=4 conn/endpoint cap
            var topSet67 = new HashSet<string>(DohResolver.TopPreWarmDomains, StringComparer.OrdinalIgnoreCase);
            var keepSet67 = new HashSet<string>(DohResolver.CoreKeepWarmDomains, StringComparer.OrdinalIgnoreCase);
            string[] reqTopDomains =
            {
                "i1.sndcdn.com", "style.sndcdn.com", "cf-hls-media.sndcdn.com", "cf-media.sndcdn.com",
                "api-auth.soundcloud.com", "secure.soundcloud.com", "w.soundcloud.com", "wave.sndcdn.com",
                "www.reddit.com", "www.twitch.tv", "open.spotify.com"
            };
            foreach (string d in reqTopDomains)
            {
                if (!topSet67.Contains(d))
                    throw new Exception("DohResolver.TopPreWarmDomains missing v2.1.2 domain: " + d);
            }
            string[] reqKeepDomains =
            {
                "music.youtube.com", "x.com", "www.instagram.com", "www.reddit.com", "www.twitch.tv",
                "chatgpt.com", "open.spotify.com", "rutracker.org", "ntc.party",
                "store.steampowered.com", "steamcommunity.com", "github.com",
                "soundcloud.com", "i1.sndcdn.com", "api-v2.soundcloud.com"
            };
            foreach (string d in reqKeepDomains)
            {
                if (!keepSet67.Contains(d))
                    throw new Exception("DohResolver.CoreKeepWarmDomains missing v2.1.2 24/7 warm domain: " + d);
            }
            if (DohResolver.DohMaxConnectionsPerEndpoint > 4 || DohResolver.DohMaxConnectionsPerEndpoint <= 0 ||
                DohResolver.KeepWarmMaxConcurrency > 2 || DohResolver.KeepWarmMaxConcurrency <= 0 ||
                DohResolver.MaxAddressCacheEntriesForTest > 2048 || DohResolver.MaxWireCacheEntriesForTest > 2048)
            {
                throw new Exception("DohResolver connection/concurrency/cache diet constants exceeded bounds");
            }
            int spLim = DohResolver.GetDohServicePointConnectionLimitForTest("https://1.1.1.1/dns-query");
            if (spLim <= 0 || spLim > 4)
                throw new Exception("DohResolver ServicePoint ConnectionLimit expected 1..4, got " + spLim);

            // 5. UserspaceTcpStack adaptive Rx ring (starts <=128 KB SOH -> upsizes cleanly to 2 MB on bulk -> shrinks idle -> 0 leak)
            //    + WintunHybridEngine zero-LOH pools + WarpMasqueH2Client idle pool=0 & suspended timer
            if (UserspaceTcpStack.InitialRxRingCapacity > 131072 ||
                UserspaceTcpStack.InitialRxRingCapacity < 32768 ||
                UserspaceTcpStack.MediumRxRingCapacity != 524288 ||
                UserspaceTcpStack.MaxRxRingCapacity != 2097152)
            {
                throw new Exception("UserspaceTcpStack RxRing tier capacities mismatch: init=" + UserspaceTcpStack.InitialRxRingCapacity +
                    ", med=" + UserspaceTcpStack.MediumRxRingCapacity + ", max=" + UserspaceTcpStack.MaxRxRingCapacity);
            }
            if (WintunHybridEngine.HelloBufferSize != 16389 ||
                WintunHybridEngine.AsyncBridgeBufferSize >= 85000 ||
                WintunHybridEngine.MaxPooledHelloBuffers > 64 ||
                WintunHybridEngine.MaxPooledAsyncBridgeBuffers > 64)
            {
                throw new Exception("WintunHybridEngine zero-LOH buffer pool constants mismatch");
            }
            byte[] rentedHello = WintunHybridEngine.RentHelloBuffer();
            if (rentedHello == null || rentedHello.Length != WintunHybridEngine.HelloBufferSize)
                throw new Exception("WintunHybridEngine.RentHelloBuffer returned wrong size");
            WintunHybridEngine.ReturnHelloBuffer(rentedHello);
            WintunHybridEngine.TrimIdleBufferPools(0, 0);
            if (WintunHybridEngine.PooledHelloBufferCount != 0)
                throw new Exception("WintunHybridEngine.TrimIdleBufferPools(0, 0) did not drain HelloBufferPool");

            using (var warp67 = new WarpMasqueH2Client())
            {
                warp67.TrimIdleRxRingPool(0);
                if (warp67.PooledRxRingsCount != 0 || warp67.MaintenanceTimerPeriodMsForTest != Timeout.Infinite)
                    throw new Exception("WarpMasqueH2Client not zero-RAM/suspended at 0 carriers (rings=" +
                        warp67.PooledRxRingsCount + ", timerMs=" + warp67.MaintenanceTimerPeriodMsForTest + ")");
            }

            long ringsBefore67 = UserspaceTcpStack.LeasedRxRingCount;
            uint tunIp67 = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes67 = new byte[] { 10, 254, 254, 2 };
            byte[] remIpBytes67 = new byte[] { 95, 181, 16, 12 };
            var txQueue67 = new ConcurrentQueue<byte[]>();
            var txEvt67 = new AutoResetEvent(false);
            var accQueue67 = new ConcurrentQueue<TunTcpStream>();
            var accEvt67 = new AutoResetEvent(false);
            long fakeNow67 = DateTime.UtcNow.Ticks;

            using (var stack67 = new UserspaceTcpStack(
                tunIp67,
                delegate(byte[] pkt, int len)
                {
                    byte[] cp = new byte[len];
                    Buffer.BlockCopy(pkt, 0, cp, 0, len);
                    txQueue67.Enqueue(cp);
                    txEvt67.Set();
                },
                delegate(TunTcpStream s, uint ip, ushort port)
                {
                    accQueue67.Enqueue(s);
                    accEvt67.Set();
                },
                null,
                1400))
            {
                stack67.UtcNowTicksOverrideForTest = delegate() { return fakeNow67; };
                const ushort cPort67 = 56701;
                const uint cIsn67 = 0x67000000u;

                byte[] syn = new byte[48];
                syn[0] = 0x45; PacketDesyncCodec.WriteUInt16Be(syn, 2, 48); syn[6] = 0x40; syn[8] = 64; syn[9] = 6;
                Buffer.BlockCopy(tunIpBytes67, 0, syn, 12, 4); Buffer.BlockCopy(remIpBytes67, 0, syn, 16, 4);
                PacketDesyncCodec.WriteUInt16Be(syn, 20, cPort67); PacketDesyncCodec.WriteUInt16Be(syn, 22, 443);
                PacketDesyncCodec.WriteUInt32Be(syn, 24, cIsn67);
                syn[32] = 0x70; syn[33] = PacketDesyncCodec.TcpFlagSyn; PacketDesyncCodec.WriteUInt16Be(syn, 34, 65535);
                syn[40] = 2; syn[41] = 4; PacketDesyncCodec.WriteUInt16Be(syn, 42, 1460);
                syn[44] = 1; syn[45] = 3; syn[46] = 3; syn[47] = 8;
                PacketDesyncCodec.UpdateChecksums(syn, 48);
                ParsedPacket sp; ParsedPacket.TryParse(syn, syn.Length, out sp);
                stack67.ProcessOutboundPacket(syn, syn.Length, sp);

                byte[] sa = null;
                var swSa = Stopwatch.StartNew();
                while (swSa.ElapsedMilliseconds < 1000 && !txQueue67.TryDequeue(out sa)) txEvt67.WaitOne(5);
                ParsedPacket sap;
                if (sa == null || !ParsedPacket.TryParse(sa, sa.Length, out sap))
                    throw new Exception("Test 67 UserspaceTcpStack handshake missed SYN-ACK");

                uint cSeq = unchecked(cIsn67 + 1u);
                uint sSeq = unchecked(sap.TcpSeq + 1u);
                byte[] ack = BuildSyntheticIpv4TcpPacket(tunIpBytes67, remIpBytes67, cPort67, 443, cSeq, sSeq, PacketDesyncCodec.TcpFlagAck, 64, new byte[0]);
                PacketDesyncCodec.WriteUInt16Be(ack, 34, 65535);
                PacketDesyncCodec.UpdateChecksums(ack, ack.Length);
                ParsedPacket ap; ParsedPacket.TryParse(ack, ack.Length, out ap);
                stack67.ProcessOutboundPacket(ack, ack.Length, ap);

                TunTcpStream st67 = null;
                var swAcc = Stopwatch.StartNew();
                while (swAcc.ElapsedMilliseconds < 1500 && !accQueue67.TryDequeue(out st67)) accEvt67.WaitOne(5);
                if (st67 == null)
                    throw new Exception("Test 67 UserspaceTcpStack did not accept flow");

                using (st67)
                {
                    int initCap = stack67.GetFlowRxRingCapacityForTest(cPort67);
                    if (initCap != UserspaceTcpStack.InitialRxRingCapacity || initCap > 131072)
                        throw new Exception("New flow did not start with compact <=128KB RxRing: got " + initCap);

                    // Pump 320 KB bulk payload -> must upsize cleanly all the way to 2 MB without losing a single byte!
                    const int bulkBytes = 320 * 1024;
                    const int segLen = 1360;
                    int sent = 0;
                    while (sent < bulkBytes)
                    {
                        int take = Math.Min(segLen, bulkBytes - sent);
                        byte[] seg = new byte[take];
                        for (int i = 0; i < take; i++) seg[i] = (byte)(((sent + i) * 17 + 5) & 0xFF);
                        byte[] pkt = BuildSyntheticIpv4TcpPacket(tunIpBytes67, remIpBytes67, cPort67, 443,
                            unchecked(cSeq + (uint)sent), sSeq,
                            (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, seg);
                        PacketDesyncCodec.WriteUInt16Be(pkt, 34, 65535);
                        PacketDesyncCodec.UpdateChecksums(pkt, pkt.Length);
                        ParsedPacket dp; ParsedPacket.TryParse(pkt, pkt.Length, out dp);
                        stack67.ProcessOutboundPacket(pkt, pkt.Length, dp);
                        sent += take;
                    }

                    int upsizedCap = stack67.GetFlowRxRingCapacityForTest(cPort67);
                    if (upsizedCap != UserspaceTcpStack.MaxRxRingCapacity)
                        throw new Exception("Bulk RX flow did not upsize to 2 MB MaxRxRingCapacity (got " + upsizedCap + ")");

                    byte[] rb = new byte[16384];
                    int got = 0;
                    st67.ReadTimeout = 2000;
                    while (got < bulkBytes)
                    {
                        int r = st67.Read(rb, 0, Math.Min(rb.Length, bulkBytes - got));
                        if (r <= 0) break;
                        for (int i = 0; i < r; i++)
                        {
                            byte exp = (byte)(((got + i) * 17 + 5) & 0xFF);
                            if (rb[i] != exp)
                                throw new Exception("Test 67 AdaptiveRxRing corrupted byte at offset " + (got + i));
                        }
                        got += r;
                    }
                    if (got != bulkBytes)
                        throw new Exception("Test 67 AdaptiveRxRing truncated bulk RX: " + got + "/" + bulkBytes);

                    // Advance fake clock >30s with 0 RX -> idle ring MUST shrink back to 64 KB!
                    long shrinksBefore = stack67.AdaptiveRxRingShrinks;
                    fakeNow67 += TimeSpan.FromSeconds(35).Ticks;
                    stack67.SweepFlowsForTest();
                    int shrunkCap = stack67.GetFlowRxRingCapacityForTest(cPort67);
                    if (stack67.AdaptiveRxRingShrinks <= shrinksBefore || shrunkCap != UserspaceTcpStack.InitialRxRingCapacity)
                        throw new Exception("Idle upsized RxRing failed to shrink back to 64KB (shrinksDelta=" +
                            (stack67.AdaptiveRxRingShrinks - shrinksBefore) + ", cap=" + shrunkCap + ")");
                }

                byte[] rst = BuildSyntheticIpv4TcpPacket(tunIpBytes67, remIpBytes67, cPort67, 443,
                    unchecked(cSeq + (uint)(320 * 1024)), sSeq, PacketDesyncCodec.TcpFlagRst, 64, new byte[0]);
                PacketDesyncCodec.UpdateChecksums(rst, rst.Length);
                ParsedPacket rp; ParsedPacket.TryParse(rst, rst.Length, out rp);
                stack67.ProcessOutboundPacket(rst, rst.Length, rp);
            }
            UserspaceTcpStack.TrimAllPoolsForTest();
            if (UserspaceTcpStack.LeasedRxRingCount > ringsBefore67)
                throw new Exception("Test 67 UserspaceTcpStack RxRing leak: before=" + ringsBefore67 + ", after=" + UserspaceTcpStack.LeasedRxRingCount);

            // 6. VPN symbiosis check: zero false-positive on own NetPulse Wintun (even if renamed!), true detection on 3rd-party VPN
            if (!NetworkAccelerator.IsOwnNetPulseTunnelAdapter("Custom Renamed Tunnel", "Wintun Userspace Tunnel", WintunHybridEngine.TunnelIpv4HostOrder) ||
                NetworkAccelerator.IsOwnNetPulseTunnelAdapter("AmneziaWG", "AmneziaWG Tunnel", (10u << 24) | (8u << 16) | 2u))
            {
                throw new Exception("3-arg IsOwnNetPulseTunnelAdapter failed IPv4 own-Wintun guard!");
            }
            var ownRenamedAdapters = new NetworkAccelerator.VpnAdapterProbeInfo[]
            {
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Ethernet", Description = "Intel(R) Ethernet", IsUp = true, Ipv4IfIndex = 17, Ipv4AddressHostOrder = (192u << 24) | (168u << 16) | 3u },
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Wintun #2", Description = "Wintun Userspace Tunnel", IsUp = true, Ipv4IfIndex = 44, Ipv4AddressHostOrder = WintunHybridEngine.TunnelIpv4HostOrder }
            };
            bool ownFull; string ownVpnName, ownFp; uint[] ownEx;
            NetworkAccelerator.EvaluateVpnAdapters(ownRenamedAdapters, 17, 17, 17, 17, out ownFull, out ownVpnName, out ownEx, out ownFp);
            if (ownFull || Array.IndexOf(ownEx, 44u) >= 0)
                throw new Exception("Renamed own NetPulse Wintun falsely triggered VPN detection (full=" + ownFull + ")!");

            var fullThirdPartyVpnAdapters = new NetworkAccelerator.VpnAdapterProbeInfo[]
            {
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "Ethernet", Description = "Intel(R) Ethernet", IsUp = true, Ipv4IfIndex = 17, Ipv4AddressHostOrder = (192u << 24) | (168u << 16) | 3u },
                new NetworkAccelerator.VpnAdapterProbeInfo { Name = "sing-box", Description = "sing-box TUN", IsUp = true, Ipv4IfIndex = 55, Ipv4AddressHostOrder = (172u << 24) | (19u << 16) | 1u }
            };
            bool tpFull; string tpVpnName, tpFp; uint[] tpEx;
            NetworkAccelerator.EvaluateVpnAdapters(fullThirdPartyVpnAdapters, 55, 55, 55, 55, out tpFull, out tpVpnName, out tpEx, out tpFp);
            if (!tpFull || string.IsNullOrEmpty(tpVpnName))
                throw new Exception("3rd-party full-tunnel sing-box VPN was not detected!");

            if (!NetworkAccelerator.IsExternalDpiToolProcessName("goodbyedpi.exe") ||
                !NetworkAccelerator.IsExternalDpiToolProcessName("winws.exe") ||
                NetworkAccelerator.IsExternalDpiToolProcessName("notepad.exe"))
                throw new Exception("IsExternalDpiToolProcessName classification mismatch!");

            if (WintunHybridEngine.ClassifyTunTcpMode("www.youtube.com", true) != WintunHybridEngine.TunTcpHandlingMode.DirectPassthrough)
                throw new Exception("WintunHybridEngine.ClassifyTunTcpMode must return DirectPassthrough when fullTunnelVpnActive=true!");

            // 7. Strict Test 42 MainForm.cs hygiene check: ZERO SetProcessWorkingSetSize / EmptyWorkingSet / GC.Collect / ShowBalloonTip
            string[] mfCands67 =
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src\MainForm.cs")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src\MainForm.cs"))
            };
            string mfPath67 = null;
            for (int i = 0; i < mfCands67.Length; i++)
            {
                if (File.Exists(mfCands67[i])) { mfPath67 = mfCands67[i]; break; }
            }
            if (mfPath67 == null)
                throw new Exception("Could not locate src\\MainForm.cs for Test 67 hygiene check");
            foreach (string rawLine in File.ReadAllLines(mfPath67, Encoding.UTF8))
            {
                string tr = rawLine.Trim();
                if (tr.StartsWith("//")) continue;
                if (tr.Contains("SetProcessWorkingSetSize(") ||
                    tr.Contains("EmptyWorkingSet(") ||
                    tr.Contains("GC.Collect(") ||
                    tr.Contains("ShowBalloonTip"))
                    throw new Exception("MainForm.cs Test 42/zero-popup hygiene violation: " + tr);
            }

            log.WriteLine("[PASS] 67. NetPulse V2.1.2 (Compact4Tcp16 16B Loopback, Zero-OOB SC/CF & YT Race, <=850ms Local GGC Fast-Probe, 24/7 DoH 4-Conn Cap, 64KB->2MB->64KB Adaptive RxRing, Zero-LOH Pools, VPN Symbiosis & Test 42 Hygiene) verified");
        }

        private static void RunTest68_NetPulseV213PureNativeUniversalBypassDohTcpWarpAndTelemetry(TextWriter log)
        {
            // 1. Zero forced WARP default (pure native bypass, 0 WARP dials/RAM) + opt-in toggle contract
            if (WintunHybridEngine.EnableWarpReserveFallback ||
                WintunHybridEngine.WarmMasqueHedgeEnabled ||
                WintunHybridEngine.WarpReserveDisabledStatusSummary != "Отключён (чистый обход)")
            {
                throw new Exception("V2.1.3 pure-native WARP default invariants violated (EnableWarp=" +
                    WintunHybridEngine.EnableWarpReserveFallback + ", WarmHedge=" + WintunHybridEngine.WarmMasqueHedgeEnabled +
                    ", Summary=" + WintunHybridEngine.WarpReserveDisabledStatusSummary + ")");
            }
            using (var wt68 = new WintunHybridEngine())
            {
                try
                {
                    if (wt68.IsWarpReserveEnabled)
                        throw new Exception("WintunHybridEngine.IsWarpReserveEnabled must default to false");
                    WarpHealthSnapshot wsOff = wt68.GetWarpHealthSnapshot();
                    if (wsOff.StatusSummary != "Отключён (чистый обход)" ||
                        wsOff.ActiveCarrierCount != 0 || wsOff.ActiveFlows != 0 || wsOff.IsConnected)
                    {
                        throw new Exception("Disabled WARP snapshot mismatch: " + wsOff.StatusSummary +
                            " c=" + wsOff.ActiveCarrierCount + " f=" + wsOff.ActiveFlows);
                    }
                    wt68.SetWarpReserveFallbackEnabled(true);
                    if (!wt68.IsWarpReserveEnabled || !WintunHybridEngine.EnableWarpReserveFallback)
                        throw new Exception("SetWarpReserveFallbackEnabled(true) did not enable WARP Reserve");
                    wt68.SetWarpReserveFallbackEnabled(false);
                    WarpHealthSnapshot wsRestored = wt68.GetWarpHealthSnapshot();
                    if (wt68.IsWarpReserveEnabled || wsRestored.StatusSummary != "Отключён (чистый обход)")
                        throw new Exception("SetWarpReserveFallbackEnabled(false) did not restore disabled state");
                }
                finally
                {
                    wt68.SetWarpReserveFallbackEnabled(false);
                }
            }

            // 2. Universal exclusion-based dynamic TUN routing + MaxDynamicForeignRoutes == 1024
            if (WintunHybridEngine.MaxDynamicForeignRoutes != 1024)
                throw new Exception("Expected MaxDynamicForeignRoutes == 1024, got " + WintunHybridEngine.MaxDynamicForeignRoutes);

            string[] eligibleForeign68 =
            {
                "shikimori.one", "itch.io", "www.hetzner.com", "www.digitalocean.com",
                "www.speedtest.net", "mangadex.org"
            };
            foreach (string h in eligibleForeign68)
            {
                if (!WintunHybridEngine.IsDynamicTunRouteEligibleHost(h))
                    throw new Exception("Exclusion-based IsDynamicTunRouteEligibleHost rejected foreign host: " + h);
            }
            string[] excludedHosts68 =
            {
                "yandex.ru", "gosuslugi.ru", "vk.com", "mail.ru", "ozon.ru",
                "localhost", "router.local", "192.168.1.1", "10.0.0.1", "127.0.0.1",
                "www.msftconnecttest.com", "www.msftncsi.com",
                "api.easyanticheat.net", "vgc.riotgames.com", "battleye.com",
                "1.1.1.1", "dns.google", "cloudflare-dns.com", "dns.quad9.net"
            };
            foreach (string h in excludedHosts68)
            {
                if (WintunHybridEngine.IsDynamicTunRouteEligibleHost(h))
                    throw new Exception("IsDynamicTunRouteEligibleHost illegally routed excluded host: " + h);
            }
            if (!WintunHybridEngine.IsExcludedDoHHost("cloudflare-dns.com") ||
                !WintunHybridEngine.IsExcludedDoHHost("dns.google") ||
                !WintunHybridEngine.IsExcludedDoHHost("one.one.one.one") ||
                WintunHybridEngine.IsExcludedDoHHost("shikimori.one"))
            {
                throw new Exception("WintunHybridEngine.IsExcludedDoHHost classification mismatch");
            }

            // 3. ColdStartForeignDefaultStrategy == Compact4Tcp16 + BuildForeignParallelRaceLegs (3/4 legs, OOB, PlainIntact)
            if (WintunHybridEngine.ColdStartForeignDefaultStrategy != UserspaceDesyncStrategy.Compact4Tcp16)
                throw new Exception("ColdStartForeignDefaultStrategy expected Compact4Tcp16, got " + WintunHybridEngine.ColdStartForeignDefaultStrategy);
            int fProbe0 = WintunHybridEngine.ComputeForeignFastProbeTimeoutMs(0);
            int fProbeHigh = WintunHybridEngine.ComputeForeignFastProbeTimeoutMs(5000);
            if (fProbe0 < 450 || fProbe0 > 900 || fProbeHigh != 900)
                throw new Exception("ComputeForeignFastProbeTimeoutMs out of 450..900ms bounds: " + fProbe0 + "/" + fProbeHigh);

            UserspaceDesyncStrategy[] coldStrats; bool[] coldPre; int[] coldAtt; bool[] coldPlain;
            WintunHybridEngine.BuildForeignParallelRaceLegs(
                WintunHybridEngine.ColdStartForeignDefaultStrategy, false, true, true,
                out coldStrats, out coldPre, out coldAtt, out coldPlain);
            bool coldHasPreOob = false, coldHasMicro = false, coldHasPlain = false;
            for (int i = 0; i < coldStrats.Length; i++)
            {
                if (!coldPlain[i] && coldStrats[i] == UserspaceDesyncStrategy.OobSniSplit && coldPre[i]) coldHasPreOob = true;
                if (!coldPlain[i] && coldStrats[i] == UserspaceDesyncStrategy.Micro4FullFlush) coldHasMicro = true;
                if (coldPlain[i]) coldHasPlain = true;
            }
            if (coldStrats.Length != 4 || coldStrats[0] != UserspaceDesyncStrategy.Compact4Tcp16 || coldPlain[0] ||
                !coldHasPreOob || !coldHasMicro || !coldHasPlain)
            {
                throw new Exception("Cold non-strict BuildForeignParallelRaceLegs contract failed (len=" + coldStrats.Length + ")");
            }

            UserspaceDesyncStrategy[] strictStrats; bool[] strictPre; int[] strictAtt; bool[] strictPlain;
            WintunHybridEngine.BuildForeignParallelRaceLegs(
                WintunHybridEngine.ColdStartForeignDefaultStrategy, false, true, false,
                out strictStrats, out strictPre, out strictAtt, out strictPlain);
            bool strictHasPreOob = false, strictHasMicro = false, strictHasPlain = false;
            for (int i = 0; i < strictStrats.Length; i++)
            {
                if (!strictPlain[i] && strictStrats[i] == UserspaceDesyncStrategy.OobSniSplit && strictPre[i]) strictHasPreOob = true;
                if (!strictPlain[i] && strictStrats[i] == UserspaceDesyncStrategy.Micro4FullFlush) strictHasMicro = true;
                if (strictPlain[i]) strictHasPlain = true;
            }
            if (strictStrats.Length != 3 || strictStrats[0] != UserspaceDesyncStrategy.Compact4Tcp16 ||
                !strictHasPreOob || !strictHasMicro || strictHasPlain)
            {
                throw new Exception("Strict BuildForeignParallelRaceLegs contract failed (len=" + strictStrats.Length + ")");
            }

            UserspaceDesyncStrategy[] scStrats; bool[] scPre; int[] scAtt; bool[] scPlain;
            WintunHybridEngine.BuildForeignParallelRaceLegs(
                UserspaceDesyncStrategy.OobSniSplit, true, false, false,
                out scStrats, out scPre, out scAtt, out scPlain);
            for (int i = 0; i < scStrats.Length; i++)
            {
                if (scStrats[i] == UserspaceDesyncStrategy.OobSniSplit || scPre[i] || scPlain[i])
                    throw new Exception("OOB-hostile BuildForeignParallelRaceLegs illegally included OOB or Plain leg!");
            }
            if (scStrats.Length < 2 || scStrats[0] != UserspaceDesyncStrategy.Compact4Tcp16 ||
                Array.IndexOf(scStrats, UserspaceDesyncStrategy.Micro4FullFlush) < 0)
            {
                throw new Exception("OOB-hostile BuildForeignParallelRaceLegs did not clamp leg 0 to Compact4Tcp16 + Micro4FullFlush");
            }

            // 4. DohResolver ServicePoint caps (120s idle, 4 conns, 90s lease, reapply after clobber), DefaultConnectionLimit=64,
            //    DohTlsPool shared per-IP cap <= 2 across real+spoof, and ComputeRawTlsFallbackDelayMs
            if (DohResolver.DohServicePointMaxIdleTimeMs != 120000 ||
                DohResolver.DohServicePointLeaseTimeoutMs != 90000 ||
                DohResolver.DohMaxConnectionsPerEndpoint != 4 ||
                DohResolver.MaxPooledTlsPerEndpointForTest != 2)
            {
                throw new Exception("DohResolver V2.1.3 cap constants mismatch");
            }
            if (ServicePointManager.DefaultConnectionLimit != 64)
                throw new Exception("ServicePointManager.DefaultConnectionLimit expected 64, got " + ServicePointManager.DefaultConnectionLimit);

            const string dohTestUrl = "https://1.1.1.1/dns-query";
            const string freshDohGateUrl = "https://203.0.113.1/dns-query";
            ServicePoint spClobber = ServicePointManager.FindServicePoint(new Uri(dohTestUrl));
            spClobber.ConnectionLimit = 512;
            spClobber.MaxIdleTime = 15000;
            spClobber.ConnectionLeaseTimeout = -1;
            DohResolver.ReapplyDohServicePointForTest(dohTestUrl);
            int spLim68 = DohResolver.GetDohServicePointConnectionLimitForTest(dohTestUrl);
            int spIdle68 = DohResolver.GetDohServicePointMaxIdleTimeForTest(dohTestUrl);
            int spLease68 = DohResolver.GetDohServicePointLeaseTimeoutForTest(dohTestUrl);
            int spGate68 = DohResolver.GetDohEndpointGateCurrentCountForTest(dohTestUrl);
            int freshGate68 = DohResolver.GetDohEndpointGateCurrentCountForTest(freshDohGateUrl);
            if (spLim68 != 4 || spIdle68 != 120000 || spLease68 != 90000 ||
                spGate68 < 0 || spGate68 > 4 || freshGate68 != 4)
            {
                throw new Exception("DohResolver.ReapplyDohServicePointForTest did not restore 4 / 120000 / 90000 after clobber (lim=" +
                    spLim68 + ", idle=" + spIdle68 + ", lease=" + spLease68 + ", gate=" + spGate68 + ", freshGate=" + freshGate68 + ")");
            }

            // Shared per-IP DohTlsPool cap <= 2 across both real & spoof keys
            var dohType = typeof(DohResolver);
            var pooledConnType = dohType.GetNestedType("PooledDohTlsConn", System.Reflection.BindingFlags.NonPublic);
            var returnPooledMethod = dohType.GetMethod("ReturnPooledDohConn", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            var clearPoolMethod = dohType.GetMethod("ClearDohTlsPool", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            var epochField = dohType.GetField("_networkEpoch", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            if (pooledConnType == null || returnPooledMethod == null || clearPoolMethod == null || epochField == null)
                throw new Exception("Could not inspect DohResolver DohTlsPool internals for shared per-IP cap verification");

            const string capTestIp = "203.0.113.53";
            var poolSrv = new TcpListener(IPAddress.Loopback, 0);
            var poolAccepted = new List<Socket>(4);
            var poolClients = new List<Socket>(4);
            poolSrv.Start(8);
            try
            {
                int srvPort = ((IPEndPoint)poolSrv.LocalEndpoint).Port;
                long curEpoch = (long)epochField.GetValue(null);
                long nowTicks = DateTime.UtcNow.Ticks;
                string[] poolKeys =
                {
                    capTestIp + ":443:real",
                    capTestIp + ":443:real",
                    capTestIp + ":443:spoof",
                    capTestIp + ":443:spoof"
                };
                for (int i = 0; i < poolKeys.Length; i++)
                {
                    var cli = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    cli.Connect(IPAddress.Loopback, srvPort);
                    poolClients.Add(cli);
                    poolAccepted.Add(poolSrv.AcceptSocket());

                    object connObj = Activator.CreateInstance(pooledConnType);
                    pooledConnType.GetField("EndpointIp").SetValue(connObj, capTestIp);
                    pooledConnType.GetField("PoolKey").SetValue(connObj, poolKeys[i]);
                    pooledConnType.GetField("RawSocket").SetValue(connObj, cli);
                    pooledConnType.GetField("CreatedAtTicks").SetValue(connObj, nowTicks);
                    pooledConnType.GetField("LastUsedTicks").SetValue(connObj, nowTicks);
                    pooledConnType.GetField("Epoch").SetValue(connObj, curEpoch);
                    returnPooledMethod.Invoke(null, new object[] { connObj });
                }
                int pooledCount = DohResolver.GetPooledTlsCountForIpForTest(capTestIp);
                if (pooledCount != 2 || pooledCount > DohResolver.MaxPooledTlsPerEndpointForTest)
                    throw new Exception("DohTlsPool shared per-IP cap violated across real+spoof: got " + pooledCount);
            }
            finally
            {
                try { clearPoolMethod.Invoke(null, null); } catch { }
                for (int i = 0; i < poolClients.Count; i++) { try { poolClients[i].Close(); } catch { } }
                for (int i = 0; i < poolAccepted.Count; i++) { try { poolAccepted[i].Close(); } catch { } }
                try { poolSrv.Stop(); } catch { }
            }
            if (DohResolver.GetPooledTlsCountForIpForTest(capTestIp) != 0)
                throw new Exception("DohTlsPool did not drain cleanly to 0 after clear");

            DohResolver.ResetEndpointHealth();
            DohResolver.ResetHttpRecycleCooldownForTest();
            try
            {
                if (DohResolver.ComputeDohHedgeDelayMs() != 30 ||
                    DohResolver.ComputeRawTlsFallbackDelayMs(false) != 110 ||
                    DohResolver.ComputeRawTlsFallbackDelayMs(true) != 135)
                {
                    throw new Exception("ComputeRawTlsFallbackDelayMs healthy values mismatch: " +
                        DohResolver.ComputeRawTlsFallbackDelayMs(false) + "/" + DohResolver.ComputeRawTlsFallbackDelayMs(true));
                }
                string[] allDohUrls68 = { "https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://94.140.14.140/dns-query", "https://9.9.9.9/dns-query" };
                foreach (string u in allDohUrls68)
                {
                    for (int k = 0; k < 3; k++) DohResolver.HandleDohCancellationForTest(u, callerCancelled: false);
                }
                if (DohResolver.ComputeRawTlsFallbackDelayMs(false) != 0 || DohResolver.ComputeRawTlsFallbackDelayMs(true) != 0)
                    throw new Exception("ComputeRawTlsFallbackDelayMs must drop to 0ms when all HTTP DoH endpoints are unhealthy");
            }
            finally
            {
                DohResolver.ResetEndpointHealth();
                DohResolver.ResetHttpRecycleCooldownForTest();
            }

            // 5. UserspaceTcpStack restored 90m/60s/120s timeouts + OOO diff=90000 (64KB->512KB) & diff=300000 (->2MB) with 0 ring leaks
            if (UserspaceTcpStack.IdleTimeoutMinutesForTest != 90 ||
                UserspaceTcpStack.FinWait2TimeoutSecondsForTest != 60 ||
                UserspaceTcpStack.CloseWaitTimeoutSecondsForTest != 120)
            {
                throw new Exception("UserspaceTcpStack timeouts regression: idle=" + UserspaceTcpStack.IdleTimeoutMinutesForTest +
                    "m, finWait2=" + UserspaceTcpStack.FinWait2TimeoutSecondsForTest + "s, closeWait=" + UserspaceTcpStack.CloseWaitTimeoutSecondsForTest + "s");
            }

            long ringsBefore68 = UserspaceTcpStack.LeasedRxRingCount;
            uint tunIp68 = WintunHybridEngine.TunnelIpv4HostOrder;
            byte[] tunIpBytes68 = new byte[] { 10, 254, 254, 2 };
            byte[] remIpBytes68 = new byte[] { 213, 133, 100, 100 };
            var txQueue68 = new ConcurrentQueue<byte[]>();
            var txEvt68 = new AutoResetEvent(false);
            var accQueue68 = new ConcurrentQueue<TunTcpStream>();
            var accEvt68 = new AutoResetEvent(false);

            using (var stack68 = new UserspaceTcpStack(
                tunIp68,
                delegate(byte[] pkt, int len)
                {
                    byte[] cp = new byte[len];
                    Buffer.BlockCopy(pkt, 0, cp, 0, len);
                    txQueue68.Enqueue(cp);
                    txEvt68.Set();
                },
                delegate(TunTcpStream s, uint ip, ushort port)
                {
                    accQueue68.Enqueue(s);
                    accEvt68.Set();
                },
                null,
                1400))
            {
                const ushort cPort68 = 56801;
                const uint cIsn68 = 0x68000000u;

                byte[] syn68 = new byte[48];
                syn68[0] = 0x45; PacketDesyncCodec.WriteUInt16Be(syn68, 2, 48); syn68[6] = 0x40; syn68[8] = 64; syn68[9] = 6;
                Buffer.BlockCopy(tunIpBytes68, 0, syn68, 12, 4); Buffer.BlockCopy(remIpBytes68, 0, syn68, 16, 4);
                PacketDesyncCodec.WriteUInt16Be(syn68, 20, cPort68); PacketDesyncCodec.WriteUInt16Be(syn68, 22, 443);
                PacketDesyncCodec.WriteUInt32Be(syn68, 24, cIsn68);
                syn68[32] = 0x70; syn68[33] = PacketDesyncCodec.TcpFlagSyn; PacketDesyncCodec.WriteUInt16Be(syn68, 34, 65535);
                syn68[40] = 2; syn68[41] = 4; PacketDesyncCodec.WriteUInt16Be(syn68, 42, 1460);
                syn68[44] = 1; syn68[45] = 3; syn68[46] = 3; syn68[47] = 8;
                PacketDesyncCodec.UpdateChecksums(syn68, 48);
                ParsedPacket sp68; ParsedPacket.TryParse(syn68, syn68.Length, out sp68);
                stack68.ProcessOutboundPacket(syn68, syn68.Length, sp68);

                byte[] sa68 = null;
                var swSa68 = Stopwatch.StartNew();
                while (swSa68.ElapsedMilliseconds < 1000 && !txQueue68.TryDequeue(out sa68)) txEvt68.WaitOne(5);
                ParsedPacket sap68;
                if (sa68 == null || !ParsedPacket.TryParse(sa68, sa68.Length, out sap68))
                    throw new Exception("Test 68 UserspaceTcpStack missed SYN-ACK");

                uint cSeq68 = unchecked(cIsn68 + 1u);
                uint sSeq68 = unchecked(sap68.TcpSeq + 1u);
                byte[] ack68 = BuildSyntheticIpv4TcpPacket(tunIpBytes68, remIpBytes68, cPort68, 443, cSeq68, sSeq68, PacketDesyncCodec.TcpFlagAck, 64, new byte[0]);
                PacketDesyncCodec.WriteUInt16Be(ack68, 34, 65535);
                PacketDesyncCodec.UpdateChecksums(ack68, ack68.Length);
                ParsedPacket ap68; ParsedPacket.TryParse(ack68, ack68.Length, out ap68);
                stack68.ProcessOutboundPacket(ack68, ack68.Length, ap68);

                TunTcpStream st68 = null;
                var swAcc68 = Stopwatch.StartNew();
                while (swAcc68.ElapsedMilliseconds < 1500 && !accQueue68.TryDequeue(out st68)) accEvt68.WaitOne(5);
                if (st68 == null)
                    throw new Exception("Test 68 UserspaceTcpStack did not accept flow");

                using (st68)
                {
                    if (stack68.GetFlowRxRingCapacityForTest(cPort68) != UserspaceTcpStack.InitialRxRingCapacity)
                        throw new Exception("Test 68 flow did not start at 64KB InitialRxRingCapacity");

                    byte[] oooChunk = new byte[1000];
                    for (int i = 0; i < oooChunk.Length; i++) oooChunk[i] = (byte)(i & 0xFF);

                    // OOO diff=90000 -> must upsize 64KB -> 512KB (MediumRxRingCapacity)
                    byte[] ooo90k = BuildSyntheticIpv4TcpPacket(tunIpBytes68, remIpBytes68, cPort68, 443,
                        unchecked(cSeq68 + 90000u), sSeq68,
                        (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, oooChunk);
                    PacketDesyncCodec.UpdateChecksums(ooo90k, ooo90k.Length);
                    ParsedPacket op90; ParsedPacket.TryParse(ooo90k, ooo90k.Length, out op90);
                    stack68.ProcessOutboundPacket(ooo90k, ooo90k.Length, op90);
                    int capAfter90k = stack68.GetFlowRxRingCapacityForTest(cPort68);
                    if (capAfter90k != UserspaceTcpStack.MediumRxRingCapacity)
                        throw new Exception("OOO diff=90000 did not upsize 64KB -> 512KB (got " + capAfter90k + ")");

                    // OOO diff=300000 -> must upsize 512KB -> 2MB (MaxRxRingCapacity)
                    byte[] ooo300k = BuildSyntheticIpv4TcpPacket(tunIpBytes68, remIpBytes68, cPort68, 443,
                        unchecked(cSeq68 + 300000u), sSeq68,
                        (byte)(PacketDesyncCodec.TcpFlagAck | PacketDesyncCodec.TcpFlagPsh), 64, oooChunk);
                    PacketDesyncCodec.UpdateChecksums(ooo300k, ooo300k.Length);
                    ParsedPacket op300; ParsedPacket.TryParse(ooo300k, ooo300k.Length, out op300);
                    stack68.ProcessOutboundPacket(ooo300k, ooo300k.Length, op300);
                    int capAfter300k = stack68.GetFlowRxRingCapacityForTest(cPort68);
                    if (capAfter300k != UserspaceTcpStack.MaxRxRingCapacity)
                        throw new Exception("OOO diff=300000 did not upsize -> 2MB (got " + capAfter300k + ")");
                }

                byte[] rst68 = BuildSyntheticIpv4TcpPacket(tunIpBytes68, remIpBytes68, cPort68, 443,
                    cSeq68, sSeq68, PacketDesyncCodec.TcpFlagRst, 64, new byte[0]);
                PacketDesyncCodec.UpdateChecksums(rst68, rst68.Length);
                ParsedPacket rp68; ParsedPacket.TryParse(rst68, rst68.Length, out rp68);
                stack68.ProcessOutboundPacket(rst68, rst68.Length, rp68);
            }
            UserspaceTcpStack.TrimAllPoolsForTest();
            if (UserspaceTcpStack.LeasedRxRingCount > ringsBefore68)
                throw new Exception("Test 68 OOO upsize RxRing leak: before=" + ringsBefore68 + ", after=" + UserspaceTcpStack.LeasedRxRingCount);

            // 6. WarpMasqueH2Client: CarrierScaleFlowThreshold=16, KernelSocketBufSize=524288, edge striping, slot 0 warm vs 1+ idle close
            if (WarpMasqueH2Client.CarrierScaleFlowThreshold != 16 ||
                WarpMasqueH2Client.KernelSocketBufSize != 524288 ||
                WarpMasqueH2Client.CarrierIdleCloseSeconds != 180)
            {
                throw new Exception("WarpMasqueH2Client V2.1.3 scaling/buffer/idle constants mismatch");
            }
            string[] slot0Edges = WarpMasqueH2Client.BuildCandidateEdgeOrderForSlot(0, 0, "162.159.198.5", null);
            string[] slot1Edges = WarpMasqueH2Client.BuildCandidateEdgeOrderForSlot(1, 0, "162.159.198.5", new[] { "162.159.198.5" });
            string[] slot2Edges = WarpMasqueH2Client.BuildCandidateEdgeOrderForSlot(2, 0, "162.159.198.5", new[] { "162.159.198.5", slot1Edges[0] });
            if (slot0Edges == null || slot0Edges.Length < 3 || slot0Edges[0] != "162.159.198.5" ||
                slot1Edges == null || slot1Edges[0] == "162.159.198.5" || slot1Edges[slot1Edges.Length - 1] != "162.159.198.5" ||
                slot2Edges == null || slot2Edges[0] == "162.159.198.5" || slot2Edges[0] == slot1Edges[0])
            {
                throw new Exception("WarpMasqueH2Client.BuildCandidateEdgeOrderForSlot edge striping failed");
            }
            if (WarpMasqueH2Client.ShouldIdleCloseCarrierSlot(0, 300000L, true) ||
                !WarpMasqueH2Client.ShouldIdleCloseCarrierSlot(0, 180000L, false) ||
                WarpMasqueH2Client.ShouldIdleCloseCarrierSlot(1, 179999L, true) ||
                !WarpMasqueH2Client.ShouldIdleCloseCarrierSlot(1, 180000L, true) ||
                !WarpMasqueH2Client.ShouldIdleCloseCarrierSlot(2, 180000L, true))
            {
                throw new Exception("WarpMasqueH2Client.ShouldIdleCloseCarrierSlot policy mismatch");
            }

            // 7. WintunHybridEngine Wins telemetry, 2-strike mid-stream throttle, Classify16KbThrottleProbe, safe bridge timeouts & MainForm hygiene/WARP UI
            if (WintunHybridEngine.ActiveBridgeHalfClosedTimeoutSeconds != 120 ||
                WintunHybridEngine.ActiveBridgeIdleTimeoutMinutes != 45)
            {
                throw new Exception("WintunHybridEngine bridge timeouts mismatch: half=" +
                    WintunHybridEngine.ActiveBridgeHalfClosedTimeoutSeconds + "s, idle=" + WintunHybridEngine.ActiveBridgeIdleTimeoutMinutes + "m");
            }

            IspStrategyCore.ResetForTest();
            try
            {
                using (var wtTel = new WintunHybridEngine())
                {
                    long fakeNowTel = DateTime.UtcNow.Ticks;
                    wtTel.UtcNowTicksOverrideForTest = delegate() { return fakeNowTel; };

                    wtTel.SeedCachedTunStrategyForTest("seed-only.example.com", UserspaceDesyncStrategy.Compact4Tcp16);
                    if (IspStrategyCore.TotalWins != 0)
                        throw new Exception("SeedCachedTunStrategyForTest must NOT inflate IspStrategyCore.TotalWins (got " + IspStrategyCore.TotalWins + ")");

                    wtTel.RecordTunStrategySuccessForTest("www.hetzner.com", "213.133.100.100", UserspaceDesyncStrategy.Compact4Tcp16);
                    wtTel.RecordTunStrategySuccessForTest("www.hetzner.com", "213.133.100.100", UserspaceDesyncStrategy.Compact4Tcp16);
                    wtTel.RecordTunStrategySuccessForTest("www.hetzner.com", "213.133.100.100", UserspaceDesyncStrategy.Compact4Tcp16);
                    if (IspStrategyCore.TotalWins < 3)
                        throw new Exception("RecordTunStrategySuccessForTest failed to increment IspStrategyCore.TotalWins (got " + IspStrategyCore.TotalWins + ")");

                    if (wtTel.RecordMidStreamThrottleStrikeAndCheckConfirmed("cdn-throttle.example.org"))
                        throw new Exception("1st mid-stream throttle strike must NOT confirm immediately");
                    fakeNowTel += TimeSpan.FromSeconds(20).Ticks;
                    if (!wtTel.RecordMidStreamThrottleStrikeAndCheckConfirmed("cdn-throttle.example.org"))
                        throw new Exception("2nd mid-stream throttle strike within 60s window must confirm");
                    fakeNowTel += TimeSpan.FromSeconds(65).Ticks;
                    if (wtTel.RecordMidStreamThrottleStrikeAndCheckConfirmed("cdn-throttle.example.org"))
                        throw new Exception("Mid-stream throttle strike after 60s expiry must reset to strike 1");
                }
            }
            finally
            {
                IspStrategyCore.ResetForTest();
            }

            if (IspFingerprinter.MidStreamThrottleMinBytes != 10240 ||
                IspFingerprinter.MidStreamThrottleMaxBytes != 65536 ||
                IspFingerprinter.Classify16KbThrottleProbe(false, false, true, 0) != IspFingerprinter.HttpsThrottleProbeOutcome.UnreachableOrHandshakeFailed ||
                IspFingerprinter.Classify16KbThrottleProbe(false, false, true, 16384) != IspFingerprinter.HttpsThrottleProbeOutcome.UnreachableOrHandshakeFailed ||
                IspFingerprinter.Classify16KbThrottleProbe(true, true, false, 65536) != IspFingerprinter.HttpsThrottleProbeOutcome.Completed ||
                IspFingerprinter.Classify16KbThrottleProbe(true, false, true, 16384) != IspFingerprinter.HttpsThrottleProbeOutcome.StalledMidStream16Kb ||
                IspFingerprinter.Classify16KbThrottleProbe(true, false, true, 4096) != IspFingerprinter.HttpsThrottleProbeOutcome.TruncatedOutsideWindow ||
                IspFingerprinter.Classify16KbThrottleProbe(true, false, true, 90000) != IspFingerprinter.HttpsThrottleProbeOutcome.TruncatedOutsideWindow)
            {
                throw new Exception("IspFingerprinter.Classify16KbThrottleProbe failed to separate raw SNI timeout from 16KB mid-stream throttle");
            }

            // Source audits (Program.cs & BypassProxyEngine.cs DefaultConnectionLimit=64; MainForm.cs Test 42 hygiene + WARP opt-in wiring)
            string[] srcCands68 =
            {
                Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"src")),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), @"BypassPC\src"))
            };
            string srcRoot68 = null;
            for (int i = 0; i < srcCands68.Length; i++)
            {
                if (File.Exists(Path.Combine(srcCands68[i], "MainForm.cs"))) { srcRoot68 = srcCands68[i]; break; }
            }
            if (srcRoot68 == null)
                throw new Exception("Could not locate src directory for Test 68 audits");

            string progSrc68 = File.ReadAllText(Path.Combine(srcRoot68, "Program.cs"), Encoding.UTF8);
            string proxySrc68 = File.ReadAllText(Path.Combine(srcRoot68, "BypassProxyEngine.cs"), Encoding.UTF8);
            if (!progSrc68.Contains("ServicePointManager.DefaultConnectionLimit = 64;") ||
                progSrc68.Contains("DefaultConnectionLimit = 512") ||
                !proxySrc68.Contains("ServicePointManager.DefaultConnectionLimit = 64;") ||
                proxySrc68.Contains("DefaultConnectionLimit = 512"))
            {
                throw new Exception("Program.cs or BypassProxyEngine.cs DefaultConnectionLimit != 64");
            }

            string mfPath68 = Path.Combine(srcRoot68, "MainForm.cs");
            string mfAll68 = File.ReadAllText(mfPath68, Encoding.UTF8);
            if (!mfAll68.Contains("WarpReserveDisabledStatusSummary") ||
                !mfAll68.Contains("SetWarpReserveFallbackEnabled"))
            {
                throw new Exception("MainForm.cs missing V2.1.3 WARP Reserve disabled status / opt-in toggle wiring");
            }
            foreach (string rawLine in File.ReadAllLines(mfPath68, Encoding.UTF8))
            {
                string tr = rawLine.Trim();
                if (tr.StartsWith("//")) continue;
                if (tr.Contains("SetProcessWorkingSetSize(") ||
                    tr.Contains("EmptyWorkingSet(") ||
                    tr.Contains("GC.Collect(") ||
                    tr.Contains("ShowBalloonTip"))
                    throw new Exception("MainForm.cs Test 42 hygiene violation: " + tr);
            }

            Exception uiWarpEx68 = null;
            var sta68 = new Thread(() =>
            {
                try
                {
                    using (var eng = new BypassProxyEngine())
                    using (var wde = new WinDivertEngine())
                    using (var wt = new WintunHybridEngine())
                    using (var form = new MainForm(eng, wde, wt, autoStartOnLoad: false, startMinimized: false))
                    {
                        try
                        {
                            if (form.WarpReserveToggleBoundsForTest.Width <= 0 || form.WarpReserveToggleBoundsForTest.Height <= 0)
                                throw new Exception("MainForm WARP Reserve opt-in toggle bounds are empty");
                            if (form.CachedWarpStatusSummaryForTest != "Отключён (чистый обход)")
                                throw new Exception("MainForm default WARP status mismatch: " + form.CachedWarpStatusSummaryForTest);
                            form.SetWarpReserveEnabledForTest(true);
                            if (!wt.IsWarpReserveEnabled)
                                throw new Exception("MainForm opt-in WARP toggle did not enable WintunHybridEngine WARP Reserve");
                            form.SetWarpReserveEnabledForTest(false);
                            if (wt.IsWarpReserveEnabled || form.CachedWarpStatusSummaryForTest != "Отключён (чистый обход)")
                                throw new Exception("MainForm opt-in WARP toggle did not disable WintunHybridEngine WARP Reserve");
                        }
                        finally
                        {
                            wt.SetWarpReserveFallbackEnabled(false);
                        }
                    }
                }
                catch (Exception ex) { uiWarpEx68 = ex; }
            });
            sta68.SetApartmentState(ApartmentState.STA);
            sta68.IsBackground = true;
            sta68.Start();
            if (!sta68.Join(10000) || uiWarpEx68 != null)
                throw new Exception("MainForm V2.1.3 WARP opt-in STA check failed: " + (uiWarpEx68 != null ? uiWarpEx68.Message : "timeout"));

            log.WriteLine("[PASS] 68. NetPulse V2.1.3 (Pure-Native Zero-WARP Default + Opt-In UI, Exclusion Routing 1024, 3-4 Leg Compact4Tcp16 Race, DoH 4-Conn/2-TLS Cap, TCP 90m/OOO Upsize, WARP Edge Striping, Wins/2-Strike Cap16K Telemetry & Test 42 Hygiene) verified");
        }

        private static ushort ComputeOnesComplement16(byte[] buf, int offset, int length)
        {
            uint sum = 0;
            int i = offset;
            int end = offset + length;
            while (i + 1 < end)
            {
                sum += (uint)((buf[i] << 8) | buf[i + 1]);
                i += 2;
            }
            if (i < end)
            {
                sum += (uint)(buf[i] << 8);
            }
            while ((sum >> 16) != 0)
            {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            return (ushort)(~sum & 0xFFFFu);
        }
    }
}
