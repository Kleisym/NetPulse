using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Zero-admin network topology and ISP behavioral fingerprinter for NetPulse v6.3.
    /// Measures border hops (&lt;250ms parallel TTL 1..14 probes to 1.1.1.1 &amp; 8.8.8.8),
    /// interface MTU, 3-domain DNS poisoning consensus, QUIC UDP:443 blocking, and &gt;=32KB throttling,
    /// pushing calibrated telemetry into IspStrategyCore without static wire markers (zero TTL=117).
    /// </summary>
    internal static class IspFingerprinter
    {
        public const int MaxDiscoveryTtl = 14;
        public const int SinglePingTimeoutMs = 145;
        public const int DiscoveryWaitBudgetMs = 185;

        private const uint IpStatusSuccess = 0;
        private const uint IpStatusTtlExpiredTransit = 11013;
        private static readonly object FpCacheLock = new object();
        private static string _cachedNetworkFp = "";
        private static long _cachedNetworkFpTicks;

        [StructLayout(LayoutKind.Sequential)]
        private struct IpOptionInformation
        {
            public byte Ttl;
            public byte Tos;
            public byte Flags;
            public byte OptionsSize;
            public IntPtr OptionsData;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern IntPtr IcmpCreateFile();

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern bool IcmpCloseHandle(IntPtr icmpHandle);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint IcmpSendEcho(
            IntPtr icmpHandle,
            uint destinationAddress,
            byte[] requestData,
            short requestSize,
            ref IpOptionInformation requestOptions,
            byte[] replyBuffer,
            int replySize,
            int timeout);

        private static readonly IPAddress CloudflareProbeIp = IPAddress.Parse("1.1.1.1");
        private static readonly IPAddress GoogleProbeIp = IPAddress.Parse("8.8.8.8");

        private static int _probeEpoch;
        private static int _discoveryRunning;
        private static long _lastProbeTicks;
        private static string _lastProbedFingerprint = "";

        /// <summary>
        /// Builds a canonical fingerprint combining active NIC IPv4/gateway topology with active DNS servers.
        /// Single-pass over NetworkInterface (cached briefly across bursts, invalidated immediately on network change).
        /// </summary>
        public static string GetCurrentNetworkFingerprint()
        {
            long nowTicks = Environment.TickCount & 0x7FFFFFFFL;
            lock (FpCacheLock)
            {
                if (!string.IsNullOrEmpty(_cachedNetworkFp) &&
                    _cachedNetworkFpTicks != 0 &&
                    unchecked(nowTicks - _cachedNetworkFpTicks) < 5000)
                {
                    return _cachedNetworkFp;
                }
            }

            try
            {
                var entries = new List<string>(4);
                var dnsServers = new List<string>(8);
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (NetworkAccelerator.IsIgnoredVirtualAdapter(ni.Name, ni.Description)) continue;

                    IPInterfaceProperties props = ni.GetIPProperties();
                    if (props.GatewayAddresses == null || props.GatewayAddresses.Count == 0) continue;

                    var ips = new List<string>(4);
                    foreach (UnicastIPAddressInformation ua in props.UnicastAddresses)
                    {
                        if (ua.Address != null && ua.Address.AddressFamily == AddressFamily.InterNetwork &&
                            !IPAddress.IsLoopback(ua.Address))
                        {
                            ips.Add(ua.Address.ToString());
                        }
                    }

                    var gws = new List<string>(4);
                    foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                    {
                        if (gw.Address != null && !IPAddress.IsLoopback(gw.Address) &&
                            !gw.Address.Equals(IPAddress.Any) && !gw.Address.Equals(IPAddress.IPv6Any))
                        {
                            gws.Add(gw.Address.ToString());
                        }
                    }

                    if (ips.Count == 0 && gws.Count == 0) continue;
                    ips.Sort(StringComparer.Ordinal);
                    gws.Sort(StringComparer.Ordinal);
                    entries.Add(ni.Id + "|" + string.Join(",", ips) + "|" + string.Join(",", gws));

                    if (props.DnsAddresses != null)
                    {
                        foreach (IPAddress dns in props.DnsAddresses)
                        {
                            if (dns == null || IPAddress.IsLoopback(dns)) continue;
                            if (dns.AddressFamily == AddressFamily.InterNetwork ||
                                dns.AddressFamily == AddressFamily.InterNetworkV6)
                            {
                                string s = dns.ToString();
                                if (!dnsServers.Contains(s)) dnsServers.Add(s);
                            }
                        }
                    }
                }

                string result;
                if (entries.Count == 0)
                {
                    result = "none";
                }
                else
                {
                    entries.Sort(StringComparer.Ordinal);
                    string baseFp = string.Join(";", entries);
                    if (dnsServers.Count == 0)
                    {
                        result = baseFp;
                    }
                    else
                    {
                        dnsServers.Sort(StringComparer.Ordinal);
                        byte[] hashInput = Encoding.UTF8.GetBytes(string.Join(",", dnsServers));
                        byte[] hash;
                        using (SHA256 sha = SHA256.Create())
                        {
                            hash = sha.ComputeHash(hashInput);
                        }

                        var hex = new StringBuilder(16);
                        for (int i = 0; i < 8 && i < hash.Length; i++)
                            hex.Append(hash[i].ToString("x2"));

                        result = baseFp + "|dns=" + hex.ToString();
                    }
                }
                result = result + "|vpn=" + NetworkAccelerator.GetVpnFingerprintToken();

                lock (FpCacheLock)
                {
                    _cachedNetworkFp = result;
                    _cachedNetworkFpTicks = Environment.TickCount & 0x7FFFFFFFL;
                }
                return result;
            }
            catch
            {
                return "none";
            }
        }

        public static bool IsPrivateOrCgnatIpv4(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork)
                return false;

            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4) return false;

            // RFC1918 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
            if (b[0] == 10) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            // CGNAT RFC6598 100.64.0.0/10
            if (b[0] == 100 && (b[1] & 0xC0) == 64) return true;

            return false;
        }

        public static bool IsGoogleOrCloudflareTransit(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork)
                return false;

            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4) return false;

            // Cloudflare edge & transit prefixes
            if (b[0] == 1 && (b[1] == 1 || b[1] == 0) && b[2] == 0 && b[3] == 1) return true;
            if (b[0] == 172 && b[1] >= 68 && b[1] <= 71) return true;
            if (b[0] == 162 && (b[1] == 158 || b[1] == 159)) return true;
            if (b[0] == 104 && b[1] >= 16 && b[1] <= 31) return true;

            // Google peering & core transit prefixes
            if (b[0] == 8 && b[1] == 8 && (b[2] == 8 || b[2] == 4)) return true;
            if (b[0] == 72 && b[1] == 14) return true;
            if (b[0] == 74 && b[1] == 125) return true;
            if (b[0] == 142 && (b[1] == 250 || b[1] == 251)) return true;
            if (b[0] == 172 && b[1] == 253) return true;
            if (b[0] == 209 && b[1] == 85) return true;
            if (b[0] == 108 && b[1] == 170) return true;
            if (b[0] == 216 && b[1] == 239) return true;

            return false;
        }

        /// <summary>
        /// Deterministically derives ISP core boundary hop and estimated DPI/TSPU hop from TTL=1..14 trace arrays.
        /// </summary>
        public static void ComputeBorderHopsFromTrace(
            IPAddress[] hopsToCloudflare, int cfSuccessHop,
            IPAddress[] hopsToGoogle, int googleSuccessHop,
            out int ispCoreMaxHop, out int estimatedTspuHop)
        {
            int cfCore, cfTspu, cfConf;
            AnalyzeSingleTrace(hopsToCloudflare, cfSuccessHop, out cfCore, out cfTspu, out cfConf);

            int ggCore, ggTspu, ggConf;
            AnalyzeSingleTrace(hopsToGoogle, googleSuccessHop, out ggCore, out ggTspu, out ggConf);

            if (cfTspu <= 0 && ggTspu <= 0)
            {
                ispCoreMaxHop = 0;
                estimatedTspuHop = 0;
                return;
            }

            if (cfConf > ggConf)
            {
                ispCoreMaxHop = cfCore;
                estimatedTspuHop = cfTspu;
                return;
            }

            if (ggConf > cfConf)
            {
                ispCoreMaxHop = ggCore;
                estimatedTspuHop = ggTspu;
                return;
            }

            if (cfTspu > 0 && ggTspu > 0)
            {
                ispCoreMaxHop = Math.Max(2, (cfCore + ggCore) / 2);
                estimatedTspuHop = Math.Max(3, Math.Min(MaxDiscoveryTtl, ispCoreMaxHop + 1));
                return;
            }

            if (cfTspu > 0)
            {
                ispCoreMaxHop = cfCore;
                estimatedTspuHop = cfTspu;
            }
            else
            {
                ispCoreMaxHop = ggCore;
                estimatedTspuHop = ggTspu;
            }
        }

        private static void AnalyzeSingleTrace(
            IPAddress[] hops, int successHop,
            out int coreMaxHop, out int tspuHop, out int confidence)
        {
            coreMaxHop = 0;
            tspuHop = 0;
            confidence = 0;

            if (hops == null || hops.Length < 2)
                return;

            int upperHop = Math.Min(hops.Length - 1, MaxDiscoveryTtl);
            if (successHop > 0 && successHop <= upperHop)
                upperHop = successHop - 1;

            int firstTransitHop = 0;
            for (int ttl = 2; ttl <= upperHop; ttl++)
            {
                IPAddress ip = hops[ttl];
                if (ip != null && IsGoogleOrCloudflareTransit(ip))
                {
                    firstTransitHop = ttl;
                    break;
                }
            }

            int searchLimit = firstTransitHop > 0 ? (firstTransitHop - 1) : upperHop;
            int maxPrivateHop = 0;
            for (int ttl = 1; ttl <= searchLimit; ttl++)
            {
                IPAddress ip = hops[ttl];
                if (ip != null && IsPrivateOrCgnatIpv4(ip))
                {
                    maxPrivateHop = ttl;
                }
            }

            // High confidence: carrier core has RFC1918/CGNAT hops at hop >= 2 before transit/destination
            if (maxPrivateHop >= 2)
            {
                coreMaxHop = maxPrivateHop;
                tspuHop = ClampInt(maxPrivateHop + 1, 3, MaxDiscoveryTtl);
                confidence = 3;
                return;
            }

            // Medium confidence: public ISP core reaching Cloudflare/Google peering router
            if (firstTransitHop >= 4)
            {
                tspuHop = ClampInt(firstTransitHop - 1, 3, MaxDiscoveryTtl - 2);
                coreMaxHop = ClampInt(tspuHop - 1, 2, MaxDiscoveryTtl - 3);
                confidence = 2;
                return;
            }

            // Fallback: estimate border from total hop distance to anycast destination
            if (successHop >= 4)
            {
                coreMaxHop = ClampInt(successHop - 3, 2, 10);
                tspuHop = ClampInt(coreMaxHop + 1, 3, 11);
                confidence = 1;
            }
        }

        public static IspTopologyProfile DiscoverTopologySync()
        {
            long elapsed;
            return DiscoverTopologySync(out elapsed);
        }

        /// <summary>
        /// Performs parallel zero-admin ICMP TTL=1..14 border-hop discovery to 1.1.1.1 and 8.8.8.8 in <250ms.
        /// Uses native iphlpapi IcmpSendEcho on parallel worker threads so straggler cancel never blocks the caller.
        /// </summary>
        public static IspTopologyProfile DiscoverTopologySync(out long probeElapsedMs)
        {
            string fp = GetCurrentNetworkFingerprint();

            // Ensure worker pool can launch 28 concurrent IcmpSendEcho probes immediately
            try
            {
                int wMin, ioMin;
                ThreadPool.GetMinThreads(out wMin, out ioMin);
                if (wMin < 64) ThreadPool.SetMinThreads(64, Math.Max(ioMin, 64));
            }
            catch { }

            var sw = Stopwatch.StartNew();

            var cfHops = new IPAddress[MaxDiscoveryTtl + 1];
            var ggHops = new IPAddress[MaxDiscoveryTtl + 1];
            int cfSuccessHop = int.MaxValue;
            int ggSuccessHop = int.MaxValue;

            const int probesPerTarget = MaxDiscoveryTtl;
            const int totalProbes = probesPerTarget * 2;
            uint cfAddrU32 = BitConverter.ToUInt32(CloudflareProbeIp.GetAddressBytes(), 0);
            uint ggAddrU32 = BitConverter.ToUInt32(GoogleProbeIp.GetAddressBytes(), 0);

            byte[] payload = new byte[16];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(0x41 + i);

            using (var countdown = new CountdownEvent(totalProbes))
            {
                for (int targetIdx = 0; targetIdx < 2; targetIdx++)
                {
                    uint dstU32 = (targetIdx == 0) ? cfAddrU32 : ggAddrU32;
                    for (int ttl = 1; ttl <= probesPerTarget; ttl++)
                    {
                        int capturedTarget = targetIdx;
                        int capturedTtl = ttl;
                        uint capturedDst = dstU32;

                        ThreadPool.QueueUserWorkItem(_ =>
                        {
                            IntPtr hIcmp = IntPtr.Zero;
                            try
                            {
                                hIcmp = IcmpCreateFile();
                                if (hIcmp != IntPtr.Zero && hIcmp != new IntPtr(-1))
                                {
                                    var opt = new IpOptionInformation
                                    {
                                        Ttl = (byte)capturedTtl,
                                        Tos = 0,
                                        Flags = 0x02, // IP_FLAG_DF
                                        OptionsSize = 0,
                                        OptionsData = IntPtr.Zero
                                    };
                                    byte[] replyBuf = new byte[256];
                                    uint count = IcmpSendEcho(
                                        hIcmp,
                                        capturedDst,
                                        payload,
                                        (short)payload.Length,
                                        ref opt,
                                        replyBuf,
                                        replyBuf.Length,
                                        SinglePingTimeoutMs);

                                    if (count > 0)
                                    {
                                        uint status = BitConverter.ToUInt32(replyBuf, 4);
                                        var replyIp = new IPAddress(new[] { replyBuf[0], replyBuf[1], replyBuf[2], replyBuf[3] });
                                        if (status == IpStatusTtlExpiredTransit && !IPAddress.Any.Equals(replyIp))
                                        {
                                            if (capturedTarget == 0)
                                                Volatile.Write(ref cfHops[capturedTtl], replyIp);
                                            else
                                                Volatile.Write(ref ggHops[capturedTtl], replyIp);
                                        }
                                        else if (status == IpStatusSuccess)
                                        {
                                            if (capturedTarget == 0)
                                            {
                                                while (true)
                                                {
                                                    int cur = Volatile.Read(ref cfSuccessHop);
                                                    if (capturedTtl >= cur) break;
                                                    if (Interlocked.CompareExchange(ref cfSuccessHop, capturedTtl, cur) == cur) break;
                                                }
                                            }
                                            else
                                            {
                                                while (true)
                                                {
                                                    int cur = Volatile.Read(ref ggSuccessHop);
                                                    if (capturedTtl >= cur) break;
                                                    if (Interlocked.CompareExchange(ref ggSuccessHop, capturedTtl, cur) == cur) break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            catch { }
                            finally
                            {
                                if (hIcmp != IntPtr.Zero && hIcmp != new IntPtr(-1))
                                {
                                    try { IcmpCloseHandle(hIcmp); } catch { }
                                }
                                try { countdown.Signal(); } catch { }
                            }
                        });
                    }
                }

                try { countdown.Wait(DiscoveryWaitBudgetMs); } catch { }
            }

            sw.Stop();
            probeElapsedMs = sw.ElapsedMilliseconds;

            int finalCfSuccess = Volatile.Read(ref cfSuccessHop);
            int finalGgSuccess = Volatile.Read(ref ggSuccessHop);
            if (finalCfSuccess == int.MaxValue) finalCfSuccess = 0;
            if (finalGgSuccess == int.MaxValue) finalGgSuccess = 0;

            int ispCoreMaxHop;
            int estimatedTspuHop;
            ComputeBorderHopsFromTrace(cfHops, finalCfSuccess, ggHops, finalGgSuccess, out ispCoreMaxHop, out estimatedTspuHop);

            int mtu = 1500;
            try
            {
                List<string> adapterIds;
                int detected = NetworkAccelerator.DetectActiveInterfaceMtu(out adapterIds);
                if (detected >= 576 && detected <= 9000) mtu = detected;
            }
            catch { }

            IspTopologyProfile current = IspStrategyCore.ActiveProfile;
            bool sameNetwork = current != null &&
                               !string.IsNullOrEmpty(fp) &&
                               string.Equals(current.NetworkFingerprint, fp, StringComparison.Ordinal);

            return new IspTopologyProfile
            {
                NetworkFingerprint = fp,
                IspCoreMaxHop = ispCoreMaxHop,
                EstimatedTspuHop = estimatedTspuHop,
                ActiveMtu = mtu,
                DirectQuicBlocked = sameNetwork ? current.DirectQuicBlocked : true,
                Has16KbThrottle = sameNetwork ? current.Has16KbThrottle : false,
                HasDnsPoisoning = sameNetwork ? current.HasDnsPoisoning : false,
                IsCleanIsp = sameNetwork ? current.IsCleanIsp : false,
                UpdatedAtUtcTicks = DateTime.UtcNow.Ticks
            };
        }

        /// <summary>
        /// Runs rapid border-hop discovery first, updates IspStrategyCore immediately, then probes
        /// real ISP behaviors (QUIC block, DNS hijack, 16KB throttle) asynchronously with TTL=117.
        /// </summary>
        public static void StartBackgroundDiscovery(Action<string> log = null)
        {
            string currentFp = GetCurrentNetworkFingerprint();
            if (string.Equals(currentFp, "none", StringComparison.Ordinal))
                return;

            long nowTicks = Environment.TickCount & 0x7FFFFFFFL;
            long prevTicks = Volatile.Read(ref _lastProbeTicks);
            if (string.Equals(_lastProbedFingerprint, currentFp, StringComparison.Ordinal) &&
                prevTicks != 0 && unchecked(nowTicks - prevTicks) < 30000)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref _discoveryRunning, 1, 0) != 0)
                return;

            int epoch = Volatile.Read(ref _probeEpoch);
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    if (epoch != Volatile.Read(ref _probeEpoch)) return;

                    IspStrategyCore.LoadCacheForNetwork(currentFp);

                    long traceMs;
                    IspTopologyProfile profile = DiscoverTopologySync(out traceMs);
                    if (epoch != Volatile.Read(ref _probeEpoch)) return;

                    IspStrategyCore.UpdateTopologyProfile(profile, saveToDisk: false);

                    byte[] voiceTtls = IspStrategyCore.GetCalibratedVoiceDecoyTtls(0);
                    if (log != null)
                    {
                        log("Топология ISP (" + traceMs + " мс): CoreMaxHop=" + profile.IspCoreMaxHop +
                            ", EstimatedTSPU=" + profile.EstimatedTspuHop +
                            ", MTU=" + profile.ActiveMtu +
                            ", VoiceDecoyTTL={" + string.Join(",", voiceTtls) + "}");
                    }

                    // Run non-invasive behavioral ISP probes using wire-clean tracked ports (zero TTL=117 wire marker)
                    bool quicConfirmed;
                    bool quicBlocked = ProbeDirectQuicBlocked(600, out quicConfirmed);
                    if (epoch != Volatile.Read(ref _probeEpoch)) return;

                    bool dnsConfirmed;
                    bool dnsPoisoned = ProbeDnsPoisoning(out dnsConfirmed, 750);
                    if (epoch != Volatile.Read(ref _probeEpoch)) return;

                    bool capConfirmed;
                    bool throttle16K = Probe16KbThrottle(out capConfirmed, 2200);
                    if (epoch != Volatile.Read(ref _probeEpoch)) return;

                    profile.DirectQuicBlocked = quicConfirmed ? quicBlocked : profile.DirectQuicBlocked;
                    profile.HasDnsPoisoning = dnsConfirmed ? dnsPoisoned : profile.HasDnsPoisoning;
                    profile.Has16KbThrottle = capConfirmed ? throttle16K : profile.Has16KbThrottle;
                    profile.IsCleanIsp = quicConfirmed && dnsConfirmed && capConfirmed &&
                                         !profile.DirectQuicBlocked && !profile.HasDnsPoisoning && !profile.Has16KbThrottle;
                    profile.UpdatedAtUtcTicks = DateTime.UtcNow.Ticks;

                    IspStrategyCore.UpdateTopologyProfile(profile, saveToDisk: true);
                    _lastProbedFingerprint = currentFp;
                    Volatile.Write(ref _lastProbeTicks, Environment.TickCount & 0x7FFFFFFFL);

                    if (log != null)
                    {
                        log("Профиль провайдера v6.3: " +
                            (profile.IsCleanIsp ? "Чистый ISP" : "ТСПУ/DPI активен") +
                            " [QUIC=" + (profile.DirectQuicBlocked ? "Блок" : "OK") +
                            ", DNS=" + (profile.HasDnsPoisoning ? "Подмена" : "Чистый") +
                            ", 16KB=" + (profile.Has16KbThrottle ? "Троттлинг" : "OK") +
                            "] · " + IspStrategyCore.GetActiveStrategySummary());
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _discoveryRunning, 0);
                }
            });
        }

        public static void OnNetworkChanged(string newFingerprint = null, Action<string> log = null)
        {
            Interlocked.Increment(ref _probeEpoch);
            lock (FpCacheLock)
            {
                _cachedNetworkFp = "";
                _cachedNetworkFpTicks = 0;
            }
            _lastProbedFingerprint = "";
            Volatile.Write(ref _lastProbeTicks, 0);

            string fp = string.IsNullOrEmpty(newFingerprint) ? GetCurrentNetworkFingerprint() : newFingerprint;
            IspStrategyCore.HandleNetworkChanged(fp);
            StartBackgroundDiscovery(log);
        }

        private static readonly string[] QuicProbeTargets = new string[]
        {
            "redirector.googlevideo.com",
            "discord.com",
            "www.youtube.com"
        };

        // Minimum QUIC Initial ServerHello/Handshake response size (rejects tiny 72B Retry/stub/noise replies
        // observed on TSPU ISPs where www.youtube.com echoes 72B while googlevideo/discord QUIC is 100% blackholed).
        internal const int MinRealQuicHandshakeReplyBytes = 120;

        /// <summary>
        /// Multi-target QUIC blocking consensus: returns true (QUIC blocked -> keep &lt;0.2ms VN+ICMP fallback armed)
        /// if ANY reachable target timed out or returned &lt;120 bytes; returns false ONLY when &gt;=2 targets
        /// completed a real QUIC Initial handshake reply (&gt;=120B) with zero failures.
        /// </summary>
        internal static bool EvaluateMultiTargetQuicBlocked(int[] responseSizes, bool[] timedOut)
        {
            if (responseSizes == null || timedOut == null || responseSizes.Length == 0 || responseSizes.Length != timedOut.Length)
                return true;

            int validHandshakeCount = 0;
            int confirmedTargets = 0;
            for (int i = 0; i < responseSizes.Length; i++)
            {
                if (timedOut[i])
                {
                    confirmedTargets++;
                    return true;
                }
                if (responseSizes[i] < 0)
                    continue; // Target DNS/route unreachable — inconclusive

                confirmedTargets++;
                if (responseSizes[i] < MinRealQuicHandshakeReplyBytes)
                    return true;
                validHandshakeCount++;
            }

            return confirmedTargets < 2 || validHandshakeCount < 2;
        }

        internal static bool ProbeDirectQuicBlocked(int timeoutMs, out bool networkConfirmed)
        {
            networkConfirmed = false;
            int count = QuicProbeTargets.Length;
            int[] respSizes = new int[count];
            bool[] timedOut = new bool[count];
            for (int i = 0; i < count; i++) respSizes[i] = -1;

            int confirmedCounter = 0;
            using (var countdown = new CountdownEvent(count))
            {
                for (int idx = 0; idx < count; idx++)
                {
                    int targetIdx = idx;
                    string host = QuicProbeTargets[targetIdx];
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        ushort trackedPort = 0;
                        try
                        {
                            IPAddress[] targets = DohResolver.ResolveForProxy(host, 1000);
                            IPAddress targetIp = null;
                            if (targets != null)
                            {
                                foreach (IPAddress ip in targets)
                                {
                                    if (ip != null && ip.AddressFamily == AddressFamily.InterNetwork &&
                                        DohResolver.IsValidPublicUnicastIp(ip))
                                    {
                                        targetIp = ip;
                                        break;
                                    }
                                }
                            }

                            if (targetIp == null)
                                return;

                            byte[] quicInit = PolymorphicStealthCodec.BuildPolymorphicQuicInitial(host);
                            using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                            {
                                sock.ReceiveTimeout = timeoutMs;
                                sock.SendTimeout = timeoutMs;
                                if (WinDivertEngine.IsAnyInstanceRunning)
                                {
                                    PolymorphicStealthCodec.BindAndTrackBypassPort(sock, out trackedPort);
                                }
                                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, targetIp);

                                var ep = new IPEndPoint(targetIp, 443);
                                sock.Connect(ep);
                                sock.Send(quicInit);
                                Interlocked.Increment(ref confirmedCounter);

                                byte[] recv = new byte[1500];
                                int n = sock.Receive(recv);
                                respSizes[targetIdx] = n;
                            }
                        }
                        catch (SocketException se)
                        {
                            if (se.SocketErrorCode == SocketError.TimedOut || se.SocketErrorCode == SocketError.ConnectionReset)
                            {
                                Interlocked.Increment(ref confirmedCounter);
                                timedOut[targetIdx] = true;
                                respSizes[targetIdx] = 0;
                            }
                        }
                        catch { }
                        finally
                        {
                            if (trackedPort != 0)
                            {
                                PolymorphicStealthCodec.ReleaseBypassOwnedPort(trackedPort);
                            }
                            try { countdown.Signal(); } catch { }
                        }
                    });
                }

                try { countdown.Wait(Math.Max(1400, timeoutMs + 1000)); } catch { }
            }

            networkConfirmed = Volatile.Read(ref confirmedCounter) > 0;
            return EvaluateMultiTargetQuicBlocked(respSizes, timedOut);
        }

        private static readonly string[] DnsPoisoningProbeDomains = new string[]
        {
            "www.youtube.com",
            "rutracker.org",
            "instagram.com"
        };

        internal static bool ProbeDnsPoisoning(out bool networkConfirmed, int timeoutMs = 750)
        {
            networkConfirmed = false;
            IPAddress dnsServer = FindActiveSystemDnsV4() ?? GoogleProbeIp;
            int confirmedCount = 0;
            int poisonedCount = 0;

            try
            {
                using (var countdown = new CountdownEvent(DnsPoisoningProbeDomains.Length))
                {
                    for (int idx = 0; idx < DnsPoisoningProbeDomains.Length; idx++)
                    {
                        int domainIdx = idx;
                        string domain = DnsPoisoningProbeDomains[domainIdx];
                        ThreadPool.QueueUserWorkItem(_ =>
                        {
                            ushort trackedPort = 0;
                            try
                            {
                                IPAddress[] dohIps = DohResolver.ResolveForProxy(domain, 1500);
                                if (dohIps == null || dohIps.Length == 0)
                                    return; // Offline or DoH unreachable

                                byte[] query = BuildMinimalDnsAQuery(domain, (ushort)(0x4A51 + domainIdx));
                                byte[] response = null;
                                bool timedOut = false;

                                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                                {
                                    sock.ReceiveTimeout = timeoutMs;
                                    sock.SendTimeout = timeoutMs;
                                    if (WinDivertEngine.IsAnyInstanceRunning)
                                    {
                                        PolymorphicStealthCodec.BindAndTrackBypassPort(sock, out trackedPort);
                                    }
                                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, dnsServer);
                                    sock.Connect(new IPEndPoint(dnsServer, 53));
                                    sock.Send(query);

                                    try
                                    {
                                        byte[] buf = new byte[512];
                                        int n = sock.Receive(buf);
                                        if (n >= 12)
                                        {
                                            response = new byte[n];
                                            Buffer.BlockCopy(buf, 0, response, 0, n);
                                        }
                                    }
                                    catch (SocketException se)
                                    {
                                        if (se.SocketErrorCode == SocketError.TimedOut)
                                            timedOut = true;
                                        else
                                            return;
                                    }
                                }

                                Interlocked.Increment(ref confirmedCount);
                                if (timedOut || IsSingleDnsResponsePoisoned(response))
                                {
                                    Interlocked.Increment(ref poisonedCount);
                                }
                            }
                            catch { }
                            finally
                            {
                                if (trackedPort != 0)
                                {
                                    PolymorphicStealthCodec.ReleaseBypassOwnedPort(trackedPort);
                                }
                                try { countdown.Signal(); } catch { }
                            }
                        });
                    }

                    try { countdown.Wait(Math.Max(1800, timeoutMs + 1600)); } catch { }
                }
            }
            catch { }

            networkConfirmed = Volatile.Read(ref confirmedCount) > 0;
            return Volatile.Read(ref poisonedCount) > 0;
        }

        private static bool IsSingleDnsResponsePoisoned(byte[] response)
        {
            if (response == null || response.Length < 12)
                return true;

            int rcode = response[3] & 0x0F;
            int ancount = (response[6] << 8) | response[7];
            if (rcode != 0 || ancount == 0)
                return true;

            List<IPAddress> udpAnswers = ParseSimpleDnsARecords(response);
            if (udpAnswers.Count == 0)
                return true;

            foreach (IPAddress ans in udpAnswers)
            {
                if (!DohResolver.IsValidPublicUnicastIp(ans))
                    return true;
                if (IsKnownBlockpageIp(ans))
                    return true;
            }
            return false;
        }

        internal static bool Probe16KbThrottle(out bool networkConfirmed, int timeoutMs = 2200)
        {
            networkConfirmed = false;
            try
            {
                // First ensure >= 32 KB HTTPS baseline works using Cloudflare before accusing TSPU
                if (!ProbeRawHttpsQuick("speed.cloudflare.com", "/__down?bytes=49152", Math.Min(timeoutMs, 1800), 32768))
                    return false;

                networkConfirmed = true;

                // Verify >= 32 KB payload transfer from YouTube directly (detects both SNI block and 16KB mid-stream throttle)
                if (!ProbeRawHttpsQuick("www.youtube.com", "/", timeoutMs, 32768))
                    return true;

                return false;
            }
            catch { }

            return false;
        }

        private static bool ProbeRawHttpsQuick(string host, string path, int timeoutMs, int minExpectedBodyBytes)
        {
            IPAddress[] ips = DohResolver.ResolveForProxy(host, 1200);
            IPAddress targetIp = null;
            if (ips != null)
            {
                foreach (IPAddress ip in ips)
                {
                    if (ip != null && ip.AddressFamily == AddressFamily.InterNetwork &&
                        DohResolver.IsValidPublicUnicastIp(ip))
                    {
                        targetIp = ip;
                        break;
                    }
                }
            }

            if (targetIp == null)
                return false;

            ushort trackedPort = 0;
            try
            {
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    sock.NoDelay = true;
                    sock.ReceiveTimeout = timeoutMs;
                    sock.SendTimeout = timeoutMs;
                    if (WinDivertEngine.IsAnyInstanceRunning)
                    {
                        PolymorphicStealthCodec.BindAndTrackBypassPort(sock, out trackedPort);
                    }
                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, targetIp);

                    IAsyncResult ar = sock.BeginConnect(targetIp, 443, null, null);
                    using (WaitHandle wh = ar.AsyncWaitHandle)
                    {
                        if (!wh.WaitOne(timeoutMs))
                        {
                            try { sock.Close(); } catch { }
                            return false;
                        }
                    }
                    sock.EndConnect(ar);

                    using (var ns = new NetworkStream(sock, false))
                    using (var ssl = new SslStream(ns, false, (s, c, ch, err) => true))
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

                        byte[] rx = new byte[16384];
                        int totalBodyBytes = 0;
                        bool headersDone = false;
                        using (var hdrAccum = new MemoryStream(1024))
                        {
                            var sw = Stopwatch.StartNew();
                            while (totalBodyBytes < minExpectedBodyBytes && sw.ElapsedMilliseconds < timeoutMs)
                            {
                                int n = ssl.Read(rx, 0, rx.Length);
                                if (n <= 0) break;
                                if (!headersDone)
                                {
                                    hdrAccum.Write(rx, 0, n);
                                    byte[] cur = hdrAccum.GetBuffer();
                                    int curLen = (int)hdrAccum.Length;
                                    int hdrEnd = -1;
                                    for (int i = 0; i + 3 < curLen; i++)
                                    {
                                        if (cur[i] == '\r' && cur[i + 1] == '\n' && cur[i + 2] == '\r' && cur[i + 3] == '\n')
                                        {
                                            hdrEnd = i + 4;
                                            break;
                                        }
                                    }
                                    if (hdrEnd > 0)
                                    {
                                        headersDone = true;
                                        totalBodyBytes += curLen - hdrEnd;
                                    }
                                    else if (curLen > 16384)
                                    {
                                        return false;
                                    }
                                }
                                else
                                {
                                    totalBodyBytes += n;
                                }
                            }
                        }
                        return headersDone && totalBodyBytes >= minExpectedBodyBytes;
                    }
                }
            }
            finally
            {
                if (trackedPort != 0)
                {
                    PolymorphicStealthCodec.ReleaseBypassOwnedPort(trackedPort);
                }
            }
        }

        private static IPAddress FindActiveSystemDnsV4()
        {
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (NetworkAccelerator.IsIgnoredVirtualAdapter(ni.Name, ni.Description)) continue;

                    IPInterfaceProperties props = ni.GetIPProperties();
                    if (props.GatewayAddresses == null || props.GatewayAddresses.Count == 0) continue;

                    foreach (IPAddress dns in props.DnsAddresses)
                    {
                        if (dns != null && dns.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(dns))
                            return dns;
                    }
                }
            }
            catch { }

            return null;
        }

        private static byte[] BuildMinimalDnsAQuery(string qname, ushort txId)
        {
            var buf = new List<byte>(64);
            buf.Add((byte)(txId >> 8));
            buf.Add((byte)(txId & 0xFF));
            buf.Add(0x01); // RD=1
            buf.Add(0x00);
            buf.Add(0x00); buf.Add(0x01); // QDCOUNT=1
            buf.Add(0x00); buf.Add(0x00);
            buf.Add(0x00); buf.Add(0x00);
            buf.Add(0x00); buf.Add(0x00);

            foreach (string label in qname.Split('.'))
            {
                byte[] lb = Encoding.ASCII.GetBytes(label);
                buf.Add((byte)lb.Length);
                buf.AddRange(lb);
            }
            buf.Add(0x00);
            buf.Add(0x00); buf.Add(0x01); // QTYPE A
            buf.Add(0x00); buf.Add(0x01); // QCLASS IN
            return buf.ToArray();
        }

        private static List<IPAddress> ParseSimpleDnsARecords(byte[] msg)
        {
            var list = new List<IPAddress>(4);
            if (msg == null || msg.Length < 12) return list;

            int qd = (msg[4] << 8) | msg[5];
            int an = (msg[6] << 8) | msg[7];
            int pos = 12;

            for (int q = 0; q < qd && pos < msg.Length; q++)
            {
                if (!SkipDnsName(msg, ref pos)) return list;
                pos += 4;
            }

            for (int a = 0; a < an && pos + 10 <= msg.Length; a++)
            {
                if (!SkipDnsName(msg, ref pos)) break;
                if (pos + 10 > msg.Length) break;
                int type = (msg[pos] << 8) | msg[pos + 1];
                int rdlen = (msg[pos + 8] << 8) | msg[pos + 9];
                pos += 10;
                if (pos + rdlen > msg.Length) break;

                if (type == 1 && rdlen == 4)
                {
                    list.Add(new IPAddress(new[] { msg[pos], msg[pos + 1], msg[pos + 2], msg[pos + 3] }));
                }
                pos += rdlen;
            }
            return list;
        }

        private static bool SkipDnsName(byte[] msg, ref int pos)
        {
            int safety = 0;
            while (pos < msg.Length && safety++ < 64)
            {
                byte len = msg[pos];
                if (len == 0)
                {
                    pos++;
                    return true;
                }
                if ((len & 0xC0) == 0xC0)
                {
                    pos += 2;
                    return pos <= msg.Length;
                }
                pos += 1 + len;
            }
            return false;
        }

        private static bool IsKnownBlockpageIp(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4) return false;
            // Well-known Russian ISP RKN sinkhole prefixes (e.g. MGTS/Rostelecom block pages)
            if (b[0] == 195 && b[1] == 82 && b[2] == 146) return true;
            if (b[0] == 217 && b[1] == 10 && b[2] == 34) return true;
            return false;
        }

        private static int ClampInt(int v, int min, int max)
        {
            if (v < min) return min;
            if (v > max) return max;
            return v;
        }
    }
}
