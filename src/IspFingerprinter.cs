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
    /// Zero-admin network topology and ISP behavioral fingerprinter for NetPulse.
    /// Measures border hops (&lt;250ms parallel TTL 1..14 probes to 1.1.1.1 &amp; 8.8.8.8),
    /// interface MTU, 3-domain DNS poisoning consensus, QUIC UDP:443 blocking, and &gt;=32KB throttling,
    /// pushing calibrated telemetry into IspStrategyCore without static wire markers (zero TTL=117).
    /// </summary>
    internal static class IspFingerprinter
    {
        public const int MaxDiscoveryTtl = 14;
        private const int MaxForwardProbeTtl = 20;
        private const int ForwardProbeWaitBudgetMs = 650;
        public const int SinglePingTimeoutMs = 145;
        public const int DiscoveryWaitBudgetMs = 185;

        private const uint IpStatusSuccess = 0;
        private const uint IpStatusTtlExpiredTransit = 11013;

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
        private static readonly IPAddress GoogleWebProbeIp = IPAddress.Parse("142.250.74.46");

        private static int _probeEpoch;
        private static int _discoveryRunning;
        private static long _lastProbeTicks;
        private static string _lastProbedFingerprint = "";

        /// <summary>
        /// Builds the single unified canonical network fingerprint shared with DohResolver.GetActiveNetworkFingerprint()
        /// (using NetworkAccelerator.GetInternetRouteVpnFingerprintToken(), stripping volatile IPv6 %scopeId,
        /// and excluding virtual/VPN/NetPulse TUN adapters) so IspStrategyCore never flaps or wipes learned strategies.
        /// </summary>
        public static string BuildCanonicalNetworkFingerprint()
        {
            return NetworkAccelerator.BuildCanonicalNetworkFingerprint();
        }

        public static string GetCurrentNetworkFingerprint()
        {
            return BuildCanonicalNetworkFingerprint();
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
            IPAddress[] cfHops;
            IPAddress[] ggHops;
            int cfSuccessHop;
            int ggSuccessHop;
            return DiscoverTopologySyncCore(out probeElapsedMs, out cfHops, out cfSuccessHop, out ggHops, out ggSuccessHop);
        }

        private static IspTopologyProfile DiscoverTopologySyncCore(
            out long probeElapsedMs,
            out IPAddress[] cfHops, out int cfSuccessHopOut,
            out IPAddress[] ggHops, out int ggSuccessHopOut)
        {
            string fp = GetCurrentNetworkFingerprint();

            // Keep ThreadPool MinThreads lean while allowing concurrent IcmpSendEcho discovery probes
            try
            {
                int wMin, ioMin;
                ThreadPool.GetMinThreads(out wMin, out ioMin);
                int targetMin = Math.Max(32, Math.Min(40, Environment.ProcessorCount * 4));
                if (wMin < targetMin || ioMin < targetMin)
                    ThreadPool.SetMinThreads(Math.Max(wMin, targetMin), Math.Max(ioMin, targetMin));
            }
            catch { }

            var sw = Stopwatch.StartNew();

            cfHops = new IPAddress[MaxDiscoveryTtl + 1];
            ggHops = new IPAddress[MaxDiscoveryTtl + 1];
            IPAddress[] cfHopsLocal = cfHops;
            IPAddress[] ggHopsLocal = ggHops;
            int cfSuccessHop = int.MaxValue;
            int ggSuccessHop = int.MaxValue;

            const int probesPerTarget = MaxDiscoveryTtl;
            const int totalProbes = probesPerTarget * 2;
            uint cfAddrU32 = BitConverter.ToUInt32(CloudflareProbeIp.GetAddressBytes(), 0);
            uint ggAddrU32 = BitConverter.ToUInt32(GoogleProbeIp.GetAddressBytes(), 0);

            byte[] payload = new byte[16];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(0x41 + i);

            var countdown = new CountdownEvent(totalProbes);
            int countdownRefs = totalProbes + 1;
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
                                            Volatile.Write(ref cfHopsLocal[capturedTtl], replyIp);
                                        else
                                            Volatile.Write(ref ggHopsLocal[capturedTtl], replyIp);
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
                            if (Interlocked.Decrement(ref countdownRefs) == 0)
                            {
                                try { countdown.Dispose(); } catch { }
                            }
                        }
                    });
                }
            }

            try { countdown.Wait(DiscoveryWaitBudgetMs); } catch { }
            if (Interlocked.Decrement(ref countdownRefs) == 0)
            {
                try { countdown.Dispose(); } catch { }
            }

            sw.Stop();
            probeElapsedMs = sw.ElapsedMilliseconds;

            int finalCfSuccess = Volatile.Read(ref cfSuccessHop);
            int finalGgSuccess = Volatile.Read(ref ggSuccessHop);
            if (finalCfSuccess == int.MaxValue) finalCfSuccess = 0;
            if (finalGgSuccess == int.MaxValue) finalGgSuccess = 0;
            cfSuccessHopOut = finalCfSuccess;
            ggSuccessHopOut = finalGgSuccess;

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
                VerifiedForwardMinHops = sameNetwork ? current.VerifiedForwardMinHops : 0,
                ActiveMtu = mtu,
                DirectQuicBlocked = sameNetwork ? current.DirectQuicBlocked : true,
                Has16KbThrottle = sameNetwork ? current.Has16KbThrottle : false,
                HasDnsPoisoning = sameNetwork ? current.HasDnsPoisoning : false,
                IsCleanIsp = sameNetwork ? current.IsCleanIsp : false,
                UpdatedAtUtcTicks = DateTime.UtcNow.Ticks
            };
        }

        internal static int ComputeVerifiedForwardMinHops(
            int estimatedTspuHop,
            IPAddress[] cfHops, int cfSuccessHop,
            IPAddress[] ggHops, int ggSuccessHop,
            IPAddress[] gwHops, int gwSuccessHop)
        {
            int best = 0;
            int c1 = SingleTargetForwardMinHops(estimatedTspuHop, cfHops, cfSuccessHop);
            if (c1 > 0 && (best == 0 || c1 < best)) best = c1;
            int c2 = SingleTargetForwardMinHops(estimatedTspuHop, ggHops, ggSuccessHop);
            if (c2 > 0 && (best == 0 || c2 < best)) best = c2;
            int c3 = SingleTargetForwardMinHops(estimatedTspuHop, gwHops, gwSuccessHop);
            if (c3 > 0 && (best == 0 || c3 < best)) best = c3;
            return best;
        }

        private static int SingleTargetForwardMinHops(int estimatedTspuHop, IPAddress[] transitHops, int successHop)
        {
            if (successHop > 0)
                return successHop;
            if (estimatedTspuHop > 0 && transitHops != null)
            {
                int maxTransit = 0;
                for (int ttl = transitHops.Length - 1; ttl >= 1; ttl--)
                {
                    if (Volatile.Read(ref transitHops[ttl]) != null)
                    {
                        maxTransit = ttl;
                        break;
                    }
                }
                if (maxTransit > estimatedTspuHop)
                    return maxTransit + 1;
            }
            return 0;
        }

        private sealed class ForwardHopProbeState
        {
            public byte[] Payload;
            public IPAddress[] CfHops;
            public IPAddress[] GgHops;
            public IPAddress[] GwHops;
            public int CfSuccessHop;
            public int GgSuccessHop;
            public int GwSuccessHop;
            public CountdownEvent Countdown;
            public int CountdownRefs;
        }

        private static void UpdateMinHop(ref int target, int hop)
        {
            while (true)
            {
                int cur = Volatile.Read(ref target);
                if (hop >= cur) break;
                if (Interlocked.CompareExchange(ref target, hop, cur) == cur) break;
            }
        }

        private static int ProbeVerifiedForwardMinHops(
            int estimatedTspuHop,
            IPAddress[] baseCfHops, int baseCfSuccessHop,
            IPAddress[] baseGgHops, int baseGgSuccessHop,
            int waitBudgetMs)
        {
            IPAddress[] cfFull = new IPAddress[MaxForwardProbeTtl + 1];
            IPAddress[] ggFull = new IPAddress[MaxForwardProbeTtl + 1];
            IPAddress[] gwFull = new IPAddress[MaxForwardProbeTtl + 1];
            if (baseCfHops != null)
            {
                int n = Math.Min(baseCfHops.Length, cfFull.Length);
                for (int i = 1; i < n; i++) cfFull[i] = baseCfHops[i];
            }
            if (baseGgHops != null)
            {
                int n = Math.Min(baseGgHops.Length, ggFull.Length);
                for (int i = 1; i < n; i++) ggFull[i] = baseGgHops[i];
            }

            var jobs = new List<KeyValuePair<int, int>>(MaxForwardProbeTtl + 12);
            for (int ttl = 1; ttl <= MaxForwardProbeTtl; ttl++)
                jobs.Add(new KeyValuePair<int, int>(2, ttl));
            if (baseCfSuccessHop <= 0)
            {
                for (int ttl = MaxDiscoveryTtl + 1; ttl <= MaxForwardProbeTtl; ttl++)
                    jobs.Add(new KeyValuePair<int, int>(0, ttl));
            }
            if (baseGgSuccessHop <= 0)
            {
                for (int ttl = MaxDiscoveryTtl + 1; ttl <= MaxForwardProbeTtl; ttl++)
                    jobs.Add(new KeyValuePair<int, int>(1, ttl));
            }

            uint cfAddrU32 = BitConverter.ToUInt32(CloudflareProbeIp.GetAddressBytes(), 0);
            uint ggAddrU32 = BitConverter.ToUInt32(GoogleProbeIp.GetAddressBytes(), 0);
            uint gwAddrU32 = BitConverter.ToUInt32(GoogleWebProbeIp.GetAddressBytes(), 0);
            byte[] payload = new byte[16];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(0x51 + i);

            var shared = new ForwardHopProbeState
            {
                Payload = payload,
                CfHops = cfFull,
                GgHops = ggFull,
                GwHops = gwFull,
                CfSuccessHop = baseCfSuccessHop > 0 ? baseCfSuccessHop : int.MaxValue,
                GgSuccessHop = baseGgSuccessHop > 0 ? baseGgSuccessHop : int.MaxValue,
                GwSuccessHop = int.MaxValue,
                Countdown = new CountdownEvent(jobs.Count),
                CountdownRefs = jobs.Count + 1
            };

            for (int i = 0; i < jobs.Count; i++)
            {
                int targetIdx = jobs[i].Key;
                int ttl = jobs[i].Value;
                uint dstU32 = targetIdx == 0 ? cfAddrU32 : (targetIdx == 1 ? ggAddrU32 : gwAddrU32);
                ForwardHopProbeState item = shared;
                bool queued = false;
                try
                {
                    queued = ThreadPool.QueueUserWorkItem(delegate(object unused)
                    {
                        IntPtr hIcmp = IntPtr.Zero;
                        try
                        {
                            hIcmp = IcmpCreateFile();
                            if (hIcmp != IntPtr.Zero && hIcmp != new IntPtr(-1))
                            {
                                var opt = new IpOptionInformation
                                {
                                    Ttl = (byte)ttl,
                                    Tos = 0,
                                    Flags = 0x02, // IP_FLAG_DF
                                    OptionsSize = 0,
                                    OptionsData = IntPtr.Zero
                                };
                                byte[] replyBuf = new byte[256];
                                uint count = IcmpSendEcho(
                                    hIcmp,
                                    dstU32,
                                    item.Payload,
                                    (short)item.Payload.Length,
                                    ref opt,
                                    replyBuf,
                                    replyBuf.Length,
                                    SinglePingTimeoutMs);
                                if (count > 0)
                                {
                                    uint status = BitConverter.ToUInt32(replyBuf, 4);
                                    var replyIp = new IPAddress(new byte[] { replyBuf[0], replyBuf[1], replyBuf[2], replyBuf[3] });
                                    if (status == IpStatusTtlExpiredTransit && !IPAddress.Any.Equals(replyIp))
                                    {
                                        if (targetIdx == 0) Volatile.Write(ref item.CfHops[ttl], replyIp);
                                        else if (targetIdx == 1) Volatile.Write(ref item.GgHops[ttl], replyIp);
                                        else Volatile.Write(ref item.GwHops[ttl], replyIp);
                                    }
                                    else if (status == IpStatusSuccess)
                                    {
                                        if (targetIdx == 0) UpdateMinHop(ref item.CfSuccessHop, ttl);
                                        else if (targetIdx == 1) UpdateMinHop(ref item.GgSuccessHop, ttl);
                                        else UpdateMinHop(ref item.GwSuccessHop, ttl);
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
                            try { item.Countdown.Signal(); } catch { }
                            if (Interlocked.Decrement(ref item.CountdownRefs) == 0)
                            {
                                try { item.Countdown.Dispose(); } catch { }
                            }
                        }
                    });
                }
                catch { }
                if (!queued)
                {
                    try { item.Countdown.Signal(); } catch { }
                    if (Interlocked.Decrement(ref item.CountdownRefs) == 0)
                    {
                        try { item.Countdown.Dispose(); } catch { }
                    }
                }
            }

            try { shared.Countdown.Wait(Math.Max(200, Math.Min(1000, waitBudgetMs))); } catch { }
            if (Interlocked.Decrement(ref shared.CountdownRefs) == 0)
            {
                try { shared.Countdown.Dispose(); } catch { }
            }

            int finalCf = Volatile.Read(ref shared.CfSuccessHop);
            int finalGg = Volatile.Read(ref shared.GgSuccessHop);
            int finalGw = Volatile.Read(ref shared.GwSuccessHop);
            if (finalCf == int.MaxValue) finalCf = 0;
            if (finalGg == int.MaxValue) finalGg = 0;
            if (finalGw == int.MaxValue) finalGw = 0;

            return ComputeVerifiedForwardMinHops(estimatedTspuHop, cfFull, finalCf, ggFull, finalGg, gwFull, finalGw);
        }

        internal static bool IsBackgroundDiscoveryRunning
        {
            get { return Volatile.Read(ref _discoveryRunning) != 0; }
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

            long nowTicks = Stopwatch.GetTimestamp();
            long prevTicks = Volatile.Read(ref _lastProbeTicks);
            if (string.Equals(_lastProbedFingerprint, currentFp, StringComparison.Ordinal) &&
                prevTicks != 0 && (nowTicks - prevTicks) >= 0 && (nowTicks - prevTicks) < (30L * Stopwatch.Frequency))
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
                    IPAddress[] cfHops;
                    IPAddress[] ggHops;
                    int cfSuccessHop;
                    int ggSuccessHop;
                    IspTopologyProfile profile = DiscoverTopologySyncCore(out traceMs, out cfHops, out cfSuccessHop, out ggHops, out ggSuccessHop);
                    if (epoch != Volatile.Read(ref _probeEpoch)) return;

                    IspStrategyCore.UpdateTopologyProfile(profile, saveToDisk: false);

                    int verifiedForwardMinHops = ProbeVerifiedForwardMinHops(
                        profile.EstimatedTspuHop, cfHops, cfSuccessHop, ggHops, ggSuccessHop, ForwardProbeWaitBudgetMs);
                    if (epoch != Volatile.Read(ref _probeEpoch)) return;
                    profile.VerifiedForwardMinHops = verifiedForwardMinHops;
                    IspStrategyCore.SetVerifiedForwardMinHops(verifiedForwardMinHops);

                    byte[] voiceTtls = IspStrategyCore.GetCalibratedVoiceDecoyTtls(0);
                    if (log != null)
                    {
                        log("Топология ISP (" + traceMs + " мс): CoreMaxHop=" + profile.IspCoreMaxHop +
                            ", EstimatedTSPU=" + profile.EstimatedTspuHop +
                            ", FwdMinHops=" + verifiedForwardMinHops +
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
                    bool rawSniBlocked;
                    bool throttle16K = Probe16KbThrottle(out capConfirmed, out rawSniBlocked, 2200);
                    if (epoch != Volatile.Read(ref _probeEpoch)) return;

                    profile.DirectQuicBlocked = quicConfirmed ? quicBlocked : profile.DirectQuicBlocked;
                    profile.HasDnsPoisoning = dnsConfirmed ? dnsPoisoned : profile.HasDnsPoisoning;
                    profile.Has16KbThrottle = capConfirmed ? throttle16K : profile.Has16KbThrottle;
                    profile.IsCleanIsp = quicConfirmed && dnsConfirmed && capConfirmed && !rawSniBlocked &&
                                         !profile.DirectQuicBlocked && !profile.HasDnsPoisoning && !profile.Has16KbThrottle;
                    profile.UpdatedAtUtcTicks = DateTime.UtcNow.Ticks;

                    IspStrategyCore.UpdateTopologyProfile(profile, saveToDisk: true);
                    _lastProbedFingerprint = currentFp;
                    Volatile.Write(ref _lastProbeTicks, Stopwatch.GetTimestamp());

                    if (log != null)
                    {
                        log("Профиль провайдера v" + NetPulseBuild.ShortVersion + ": " +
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
            NetworkAccelerator.InvalidateCanonicalFingerprintCache();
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

        private static IPAddress[] ResolveLocalOrDoh(string host, int timeoutMs)
        {
            if (!WinDivertEngine.UseProactiveDoh && !WinDivertEngine.AllowThirdPartyDnsFallback)
            {
                try { return Dns.GetHostAddresses(host); }
                catch { return Array.Empty<IPAddress>(); }
            }
            return DohResolver.ResolveForProxy(host, timeoutMs);
        }

        internal static bool ProbeDirectQuicBlocked(int timeoutMs, out bool networkConfirmed)
        {
            networkConfirmed = false;
            int count = QuicProbeTargets.Length;
            int[] respSizes = new int[count];
            bool[] timedOut = new bool[count];
            for (int i = 0; i < count; i++) respSizes[i] = -1;

            int confirmedCounter = 0;
            var countdown = new CountdownEvent(count);
            int countdownRefs = count + 1;
            for (int idx = 0; idx < count; idx++)
            {
                int targetIdx = idx;
                string host = QuicProbeTargets[targetIdx];
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    ushort trackedPort = 0;
                    try
                    {
                        IPAddress[] targets = ResolveLocalOrDoh(host, 1000);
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
                            if (WinDivertEngine.IsAnyInstanceRunning || WintunHybridEngine.IsAnyInstanceRunning)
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
                        if (Interlocked.Decrement(ref countdownRefs) == 0)
                        {
                            try { countdown.Dispose(); } catch { }
                        }
                    }
                });
            }

            try { countdown.Wait(Math.Max(1400, timeoutMs + 1000)); } catch { }
            if (Interlocked.Decrement(ref countdownRefs) == 0)
            {
                try { countdown.Dispose(); } catch { }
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
            if (!WinDivertEngine.UseProactiveDoh && !WinDivertEngine.AllowThirdPartyDnsFallback)
                return false;

            int confirmedCount = 0;
            int poisonedCount = 0;

            try
            {
                var countdown = new CountdownEvent(DnsPoisoningProbeDomains.Length);
                int countdownRefs = DnsPoisoningProbeDomains.Length + 1;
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
                                if (WinDivertEngine.IsAnyInstanceRunning || WintunHybridEngine.IsAnyInstanceRunning)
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
                            if (Interlocked.Decrement(ref countdownRefs) == 0)
                            {
                                try { countdown.Dispose(); } catch { }
                            }
                        }
                    });
                }

                try { countdown.Wait(Math.Max(1800, timeoutMs + 1600)); } catch { }
                if (Interlocked.Decrement(ref countdownRefs) == 0)
                {
                    try { countdown.Dispose(); } catch { }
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

        internal enum HttpsThrottleProbeOutcome
        {
            UnreachableOrHandshakeFailed = 0,
            Completed = 1,
            StalledMidStream16Kb = 2,
            TruncatedOutsideWindow = 3
        }

        internal const int MidStreamThrottleMinBytes = 10240; // 10 KB
        internal const int MidStreamThrottleMaxBytes = 65536; // 64 KB

        internal static HttpsThrottleProbeOutcome Classify16KbThrottleProbe(
            bool tlsHandshakeSucceeded,
            bool completedExpectedBytes,
            bool sawStallOrReset,
            int totalReceivedBytes)
        {
            if (!tlsHandshakeSucceeded)
                return HttpsThrottleProbeOutcome.UnreachableOrHandshakeFailed;
            if (completedExpectedBytes)
                return HttpsThrottleProbeOutcome.Completed;
            if (sawStallOrReset &&
                totalReceivedBytes >= MidStreamThrottleMinBytes &&
                totalReceivedBytes <= MidStreamThrottleMaxBytes)
                return HttpsThrottleProbeOutcome.StalledMidStream16Kb;
            return HttpsThrottleProbeOutcome.TruncatedOutsideWindow;
        }

        internal static bool Probe16KbThrottle(out bool networkConfirmed, int timeoutMs = 2200)
        {
            bool ignoredRawSniBlocked;
            return Probe16KbThrottle(out networkConfirmed, out ignoredRawSniBlocked, timeoutMs);
        }

        internal static bool Probe16KbThrottle(out bool networkConfirmed, out bool rawSniBlocked, int timeoutMs = 2200)
        {
            networkConfirmed = false;
            rawSniBlocked = false;
            try
            {
                // Step 1: Ensure HTTPS baseline works (raw first, then Compact4Tcp16 if raw SNI is blocked).
                int baseTimeout = Math.Min(timeoutMs, 2000);
                HttpsThrottleProbeOutcome cfOutcome = ProbeHttpsThrottleQuick(
                    "speed.cloudflare.com", "/__down?bytes=73728", baseTimeout, 49152, useCompact4Tcp16: false);
                if (cfOutcome == HttpsThrottleProbeOutcome.UnreachableOrHandshakeFailed)
                {
                    cfOutcome = ProbeHttpsThrottleQuick(
                        "speed.cloudflare.com", "/__down?bytes=73728", baseTimeout, 49152, useCompact4Tcp16: true);
                }
                if (cfOutcome == HttpsThrottleProbeOutcome.UnreachableOrHandshakeFailed)
                    return false;

                networkConfirmed = true;
                if (cfOutcome == HttpsThrottleProbeOutcome.StalledMidStream16Kb)
                    return true;

                // Step 2: Probe YouTube payload transfer: try raw first; if raw byte-0 SNI handshake fails/times out,
                // retry with pure-native Compact4Tcp16 so SNI blocking NEVER falsely triggers Has16KbThrottle!
                // Has16KbThrottle is true ONLY when TLS handshake SUCCEEDS and download stalls/resets in [10 KB..64 KB].
                HttpsThrottleProbeOutcome ytOutcome = ProbeHttpsThrottleQuick(
                    "www.youtube.com", "/", timeoutMs, 32768, useCompact4Tcp16: false);
                if (ytOutcome == HttpsThrottleProbeOutcome.UnreachableOrHandshakeFailed)
                {
                    rawSniBlocked = true;
                    ytOutcome = ProbeHttpsThrottleQuick(
                        "www.youtube.com", "/", timeoutMs, 32768, useCompact4Tcp16: true);
                }

                return ytOutcome == HttpsThrottleProbeOutcome.StalledMidStream16Kb;
            }
            catch { }

            return false;
        }

        private sealed class Compact4Tcp16ClientHelloStream : Stream
        {
            private readonly Socket _socket;
            private readonly Stream _inner;
            private bool _firstWriteDone;

            public Compact4Tcp16ClientHelloStream(Socket socket, Stream inner)
            {
                _socket = socket;
                _inner = inner;
            }

            public override bool CanRead => _inner.CanRead;
            public override bool CanSeek => false;
            public override bool CanWrite => _inner.CanWrite;
            public override long Length => throw new NotSupportedException();
            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override void Flush() => _inner.Flush();
            public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

            public override void Write(byte[] buffer, int offset, int count)
            {
                if (!_firstWriteDone && count > 5)
                {
                    _firstWriteDone = true;
                    byte[] slice;
                    if (offset == 0 && count == buffer.Length)
                    {
                        slice = buffer;
                    }
                    else
                    {
                        slice = new byte[count];
                        Buffer.BlockCopy(buffer, offset, slice, 0, count);
                    }
                    if (TlsDpiSplitter.LooksLikeClientHello(slice, slice.Length))
                    {
                        TlsDpiSplitter.SendCompact4Tcp16(_socket, slice, slice.Length);
                        return;
                    }
                }
                _inner.Write(buffer, offset, count);
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
        }

        private static HttpsThrottleProbeOutcome ProbeHttpsThrottleQuick(
            string host, string path, int timeoutMs, int minExpectedBodyBytes, bool useCompact4Tcp16)
        {
            IPAddress[] ips = ResolveLocalOrDoh(host, 1200);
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
                return HttpsThrottleProbeOutcome.UnreachableOrHandshakeFailed;

            ushort trackedPort = 0;
            bool tlsHandshakeSucceeded = false;
            bool headersDone = false;
            bool sawStallOrReset = false;
            int totalBodyBytes = 0;
            int totalHttpBytes = 0;
            try
            {
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    sock.NoDelay = true;
                    sock.ReceiveTimeout = timeoutMs;
                    sock.SendTimeout = timeoutMs;
                    if (WinDivertEngine.IsAnyInstanceRunning || WintunHybridEngine.IsAnyInstanceRunning)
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
                            return HttpsThrottleProbeOutcome.UnreachableOrHandshakeFailed;
                        }
                    }
                    sock.EndConnect(ar);

                    using (var ns = new NetworkStream(sock, false))
                    using (var ssl = new SslStream(
                        useCompact4Tcp16 ? (Stream)new Compact4Tcp16ClientHelloStream(sock, ns) : ns,
                        true, (s, c, ch, err) => true))
                    {
                        ssl.AuthenticateAsClient(host, null, DohResolver.SafeClientSslProtocols, false);
                        tlsHandshakeSucceeded = true;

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
                        using (var hdrAccum = new MemoryStream(1024))
                        {
                            var sw = Stopwatch.StartNew();
                            while (totalBodyBytes < minExpectedBodyBytes)
                            {
                                int remainingMs = timeoutMs - (int)sw.ElapsedMilliseconds;
                                if (remainingMs <= 20)
                                {
                                    sawStallOrReset = true;
                                    break;
                                }
                                try { sock.ReceiveTimeout = remainingMs; } catch { }

                                int n;
                                try
                                {
                                    n = ssl.Read(rx, 0, rx.Length);
                                }
                                catch (IOException)
                                {
                                    sawStallOrReset = true;
                                    break;
                                }
                                catch (SocketException)
                                {
                                    sawStallOrReset = true;
                                    break;
                                }

                                if (n <= 0) break;
                                totalHttpBytes += n;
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
                                        break;
                                    }
                                }
                                else
                                {
                                    totalBodyBytes += n;
                                }
                            }
                        }
                    }
                }
            }
            catch
            {
                if (tlsHandshakeSucceeded)
                {
                    sawStallOrReset = true;
                }
            }
            finally
            {
                if (trackedPort != 0)
                {
                    PolymorphicStealthCodec.ReleaseBypassOwnedPort(trackedPort);
                }
            }

            return Classify16KbThrottleProbe(
                tlsHandshakeSucceeded,
                headersDone && totalBodyBytes >= minExpectedBodyBytes,
                sawStallOrReset,
                totalHttpBytes);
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
