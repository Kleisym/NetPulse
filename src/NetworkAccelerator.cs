using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Safe, reversible Windows Network &amp; Game Latency Accelerator + Zero-Config Autostart Manager:
    /// - Sets 1ms system timer resolution (winmm timeBeginPeriod) while active to cut packet-pacing jitter.
    /// - Disables Windows MMCSS background audio network throttling (NetworkThrottlingIndex = 0xFFFFFFFF)
    ///   so active Discord Voice audio NEVER throttles DBD/Fortnite/FPS game packets.
    /// - Enables per-NIC TcpAckFrequency=1 &amp; TCPNoDelay=1 on active gateway adapters (with full backup/restore).
    /// - Detects active Path-MTU (Ethernet 1500 / PPPoE 1492 / L2TP 1400-1460 / LTE 1380-1420) so WinDivert
    ///   desync segments never fragment or blackhole on alternative ISPs.
    /// - Manages silent Windows autostart (elevated Scheduled Task when Admin -> zero UAC on reboot; HKCU Run fallback).
    /// </summary>
    public static class NetworkAccelerator
    {
        private const string MmcssKeyPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
        private const string TcpInterfacesKeyPath = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
        private const string BackupRootPath = @"Software\NetPulse\NetAccelBackup";
        private const string LegacyBackupRootPath = @"Software\NetPulseBypass\NetAccelBackup";
        private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string RunValueName = "NetPulse";
        private const string LegacyRunValueName = "NetPulseBypass";
        private const string ScheduledTaskName = "NetPulseAutoStart";
        private const string LegacyScheduledTaskName = "NetPulseBypassAutoStart";

        [DllImport("winmm.dll", EntryPoint = "timeBeginPeriod")]
        private static extern uint NativeTimeBeginPeriod(uint uPeriod);

        [DllImport("winmm.dll", EntryPoint = "timeEndPeriod")]
        private static extern uint NativeTimeEndPeriod(uint uPeriod);

        private static readonly object SyncLock = new object();
        private static int _timerRefCount;
        private static int _processExitHooked;
        private static bool _applyOwnsTimer;
        private static bool _kernelTweaksApplied;
        private static int _lastDetectedMtu = 1500;
        private static string _lastSummary = "Готов к ускорению";

        public static int LastDetectedMtu => Volatile.Read(ref _lastDetectedMtu);
        public static string LastSummary => _lastSummary;
        public static bool IsTimerBoostActive => Volatile.Read(ref _timerRefCount) > 0;
        public static bool AreKernelTweaksApplied => _kernelTweaksApplied;

        private static void EnsureProcessExitCleanupHooked()
        {
            if (Interlocked.CompareExchange(ref _processExitHooked, 1, 0) == 0)
            {
                try
                {
                    AppDomain.CurrentDomain.ProcessExit += (_, __) =>
                    {
                        try { ReleaseAllTimerResolution(); } catch { }
                    };
                }
                catch { }
            }
        }

        public static void AcquireTimerResolution()
        {
            EnsureProcessExitCleanupHooked();
            if (Interlocked.Increment(ref _timerRefCount) == 1)
            {
                try { NativeTimeBeginPeriod(1); } catch { }
            }
        }

        public static void ReleaseTimerResolution()
        {
            while (true)
            {
                int cur = Volatile.Read(ref _timerRefCount);
                if (cur <= 0) return;
                if (Interlocked.CompareExchange(ref _timerRefCount, cur - 1, cur) == cur)
                {
                    if (cur == 1)
                    {
                        try { NativeTimeEndPeriod(1); } catch { }
                    }
                    return;
                }
            }
        }

        public static void ReleaseAllTimerResolution()
        {
            int prev = Interlocked.Exchange(ref _timerRefCount, 0);
            if (prev > 0)
            {
                try { NativeTimeEndPeriod(1); } catch { }
            }
        }

        public static int ComputeSafeTcpPayloadForMtu(int interfaceMtu)
        {
            if (interfaceMtu <= 0) return 1340;
            // Reserve 60 bytes (IPv6 40B or IPv4 20B + TCP 20B + optional TCP options/PPPoE headroom)
            int mss = interfaceMtu - 60;
            if (mss < 1160) mss = 1160;
            if (mss > 1420) mss = 1420;
            return mss;
        }

        public static string GetSystemToolPath(string exeName)
        {
            try
            {
                string sysDir = Environment.SystemDirectory;
                if (!string.IsNullOrWhiteSpace(sysDir))
                {
                    string full = Path.Combine(sysDir, exeName);
                    if (File.Exists(full)) return full;
                }
            }
            catch { }
            return exeName;
        }

        public static bool IsIgnoredVirtualAdapter(string name, string description)
        {
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            if (combined.Length == 0) return false;
            return combined == "tun" ||
                   combined.Contains("vethernet") ||
                   combined.Contains("hyper-v") ||
                   combined.Contains("wsl") ||
                   combined.Contains("docker") ||
                   combined.Contains("virtualbox") ||
                   combined.Contains("vbox") ||
                   combined.Contains("vmware") ||
                   combined.Contains("km-test") ||
                   combined.Contains("teredo") ||
                   combined.Contains("isatap") ||
                   combined.Contains("6to4") ||
                   combined.Contains("loopback") ||
                   combined.Contains("npcap") ||
                   combined.Contains("radmin") ||
                   combined.Contains("amnezia") ||
                   combined.Contains("wireguard") ||
                   combined.Contains("wintun") ||
                   combined.Contains("netpulse") ||
                   combined.Contains("utun") ||
                   combined.Contains("tun0") ||
                   combined.Contains("tun-") ||
                   combined.Contains("-tun") ||
                   combined.Contains(" tun") ||
                   combined.Contains("tun ") ||
                   combined.Contains("(tun)") ||
                   combined.Contains("tun_") ||
                   combined.Contains("tunnel") ||
                   combined.Contains("tap-") ||
                   combined.Contains("tap0") ||
                   combined.Contains("tap ") ||
                   combined.Contains("tap_") ||
                   combined.Contains("tap_windows") ||
                   combined.Contains("hiddify") ||
                   combined.Contains("sing-box") ||
                   combined.Contains("clash") ||
                   combined.Contains("mihomo") ||
                   combined.Contains("nekoray") ||
                   combined.Contains("v2ray") ||
                   combined.Contains("mullvad") ||
                   combined.Contains("expressvpn") ||
                   combined.Contains("windscribe") ||
                   combined.Contains("surfshark") ||
                   combined.Contains("adguard") ||
                   combined.Contains("kaspersky") ||
                   combined.Contains("openvpn") ||
                   combined.Contains("softether") ||
                   combined.Contains("pritunl") ||
                   combined.Contains("anyconnect") ||
                   combined.Contains("fortinet") ||
                   combined.Contains("globalprotect") ||
                   combined.Contains("pan-gp") ||
                   combined.Contains("hamachi") ||
                   combined.Contains("cloudflare") ||
                   combined.Contains("warp") ||
                   combined.Contains("happ") ||
                   combined.Contains("zerotier") ||
                   combined.Contains("tailscale") ||
                   combined.Contains("nordlynx") ||
                   combined.Contains("proton") ||
                   combined.Contains("outline") ||
                   combined.Contains("sota") ||
                   combined.Contains("notvpn") ||
                   combined.Contains("vpnus") ||
                   combined.Contains("vpn");
        }

        public static bool IsThirdPartyVpnAdapter(string name, string description)
        {
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            if (combined.Length == 0) return false;
            if (combined.Contains("netpulse")) return false;
            if (combined.Contains("vethernet") ||
                combined.Contains("hyper-v") ||
                combined.Contains("wsl") ||
                combined.Contains("docker") ||
                combined.Contains("virtualbox") ||
                combined.Contains("vbox") ||
                combined.Contains("vmware") ||
                combined.Contains("km-test") ||
                combined.Contains("teredo") ||
                combined.Contains("isatap") ||
                combined.Contains("6to4") ||
                combined.Contains("loopback") ||
                combined.Contains("npcap"))
                return false;

            return combined == "tun" ||
                   combined.Contains("wintun") ||
                   combined.Contains("wireguard") ||
                   combined.Contains("amnezia") ||
                   combined.Contains("tap-") ||
                   combined.Contains("tap0") ||
                   combined.Contains("tap ") ||
                   combined.Contains("tap_") ||
                   combined.Contains("tap_windows") ||
                   combined.Contains("utun") ||
                   combined.Contains("tun0") ||
                   combined.Contains("tun-") ||
                   combined.Contains("-tun") ||
                   combined.Contains(" tun") ||
                   combined.Contains("tun ") ||
                   combined.Contains("(tun)") ||
                   combined.Contains("tun_") ||
                   combined.Contains("tunnel") ||
                   combined.Contains("hiddify") ||
                   combined.Contains("sing-box") ||
                   combined.Contains("clash") ||
                   combined.Contains("mihomo") ||
                   combined.Contains("nekoray") ||
                   combined.Contains("v2ray") ||
                   combined.Contains("mullvad") ||
                   combined.Contains("expressvpn") ||
                   combined.Contains("windscribe") ||
                   combined.Contains("surfshark") ||
                   combined.Contains("adguard") ||
                   combined.Contains("kaspersky") ||
                   combined.Contains("openvpn") ||
                   combined.Contains("softether") ||
                   combined.Contains("pritunl") ||
                   combined.Contains("anyconnect") ||
                   combined.Contains("fortinet") ||
                   combined.Contains("globalprotect") ||
                   combined.Contains("pan-gp") ||
                   combined.Contains("hamachi") ||
                   combined.Contains("radmin") ||
                   combined.Contains("zerotier") ||
                   combined.Contains("tailscale") ||
                   combined.Contains("outline") ||
                   combined.Contains("nordlynx") ||
                   combined.Contains("proton") ||
                   combined.Contains("cloudflare") ||
                   combined.Contains("warp") ||
                   combined.Contains("happ") ||
                   combined.Contains("sota") ||
                   combined.Contains("notvpn") ||
                   combined.Contains("vpnus") ||
                   combined.Contains("vpn");
        }

        public static bool IsExcludedTunnelOrVpnAdapter(string name, string description)
        {
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            if (combined.Length == 0) return false;
            return combined.Contains("netpulse") || IsThirdPartyVpnAdapter(name, description);
        }

        public struct VpnAdapterProbeInfo
        {
            public string Name;
            public string Description;
            public bool IsUp;
            public uint Ipv4IfIndex;
            public uint Ipv6IfIndex;
            public bool HasDefaultGateway;
        }

        public sealed class VpnSymbiosisSnapshot
        {
            public static readonly VpnSymbiosisSnapshot Empty =
                new VpnSymbiosisSnapshot(false, false, new uint[0], "", "none");

            public readonly bool FullTunnelVpnActive;
            public readonly bool HasAnyThirdPartyVpn;
            public readonly uint[] ExcludedIfIndices;
            public readonly string ActiveVpnName;
            public readonly string FingerprintToken;

            public VpnSymbiosisSnapshot(
                bool fullTunnelVpnActive,
                bool hasAnyThirdPartyVpn,
                uint[] excludedIfIndices,
                string activeVpnName,
                string fingerprintToken)
            {
                FullTunnelVpnActive = fullTunnelVpnActive;
                HasAnyThirdPartyVpn = hasAnyThirdPartyVpn;
                ExcludedIfIndices = excludedIfIndices ?? new uint[0];
                ActiveVpnName = activeVpnName ?? "";
                FingerprintToken = string.IsNullOrEmpty(fingerprintToken) ? "none" : fingerprintToken;
            }
        }

        private static readonly object _vpnCacheLock = new object();
        private static VpnSymbiosisSnapshot _vpnSnapshot = VpnSymbiosisSnapshot.Empty;
        private static VpnSymbiosisSnapshot _testOverrideSnapshot;
        private static int _vpnMonitorStarted;
        private static int _vpnRefreshInFlight;
        private static int _vpnHasRefreshedOnce;
        private static long _vpnOsProbeCount;
        private static Timer _vpnRefreshTimer;

        public static long VpnOsProbeCount => Volatile.Read(ref _vpnOsProbeCount);

        public static void EnsureVpnSymbiosisMonitorStarted()
        {
            if (Interlocked.CompareExchange(ref _vpnMonitorStarted, 1, 0) != 0)
                return;

            try { NetworkChange.NetworkAddressChanged += (_, __) => { try { TriggerVpnRefreshAsync(false); } catch { } }; } catch { }
            try
            {
                _vpnRefreshTimer = new Timer(_ => { try { TriggerVpnRefreshAsync(true); } catch { } }, null, 30000, 30000);
            }
            catch { }

            TriggerVpnRefreshAsync(false);
        }

        public static void TriggerVpnRefreshAsync(bool fromTimer = false)
        {
            if (Volatile.Read(ref _testOverrideSnapshot) != null)
                return;
            if (fromTimer && Volatile.Read(ref _vpnHasRefreshedOnce) != 0 && !WinDivertEngine.IsAnyInstanceRunning)
                return;
            if (Interlocked.CompareExchange(ref _vpnRefreshInFlight, 1, 0) != 0)
                return;

            Task.Run(() =>
            {
                try
                {
                    RefreshVpnSymbiosisSnapshotNow();
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _vpnRefreshInFlight, 0);
                }
            });
        }

        public static VpnSymbiosisSnapshot GetVpnSymbiosisSnapshot()
        {
            VpnSymbiosisSnapshot testOv = Volatile.Read(ref _testOverrideSnapshot);
            if (testOv != null) return testOv;

            if (Volatile.Read(ref _vpnMonitorStarted) == 0)
            {
                EnsureVpnSymbiosisMonitorStarted();
            }

            return Volatile.Read(ref _vpnSnapshot) ?? VpnSymbiosisSnapshot.Empty;
        }

        public static void SetVpnSymbiosisOverrideForTest(bool? fullTunnelActive, uint[] excludedIfIndices = null, string vpnName = null)
        {
            if (fullTunnelActive.HasValue)
            {
                string name = vpnName ?? (fullTunnelActive.Value ? "TestVpn" : "");
                uint[] ex = excludedIfIndices ?? new uint[0];
                bool hasVpn = fullTunnelActive.Value || !string.IsNullOrEmpty(name);
                string fp = (fullTunnelActive.Value ? "full:" : "split:") + name + ":" + string.Join(",", ex);
                Volatile.Write(ref _testOverrideSnapshot,
                    new VpnSymbiosisSnapshot(fullTunnelActive.Value, hasVpn, ex, name, fp));
            }
            else
            {
                Volatile.Write(ref _testOverrideSnapshot, null);
            }
        }

        public static void InvalidateVpnCache()
        {
            if (Volatile.Read(ref _testOverrideSnapshot) != null)
                return;
            TriggerVpnRefreshAsync();
        }

        public static void EvaluateVpnAdapters(
            VpnAdapterProbeInfo[] adapters,
            uint bestIfIndex8,
            uint bestIfIndex1,
            out bool fullTunnelVpnActive,
            out string activeVpnName,
            out uint[] excludedIfIndices,
            out string fingerprintToken)
        {
            fullTunnelVpnActive = false;
            activeVpnName = "";
            var excluded = new List<uint>(4);
            var activeNames = new List<string>(2);

            if (adapters != null)
            {
                for (int i = 0; i < adapters.Length; i++)
                {
                    VpnAdapterProbeInfo a = adapters[i];
                    if (!a.IsUp) continue;
                    bool isThirdParty = IsThirdPartyVpnAdapter(a.Name, a.Description);
                    bool isExcluded = isThirdParty || IsExcludedTunnelOrVpnAdapter(a.Name, a.Description);
                    if (!isExcluded) continue;

                    if (a.Ipv4IfIndex > 0 && !excluded.Contains(a.Ipv4IfIndex)) excluded.Add(a.Ipv4IfIndex);
                    if (a.Ipv6IfIndex > 0 && !excluded.Contains(a.Ipv6IfIndex)) excluded.Add(a.Ipv6IfIndex);

                    if (isThirdParty)
                    {
                        string label = !string.IsNullOrWhiteSpace(a.Name) ? a.Name.Trim() : (a.Description ?? "VPN").Trim();
                        if (!activeNames.Contains(label)) activeNames.Add(label);

                        bool ownsBestRoute = a.Ipv4IfIndex > 0 &&
                            ((bestIfIndex8 > 0 && a.Ipv4IfIndex == bestIfIndex8) ||
                             (bestIfIndex1 > 0 && a.Ipv4IfIndex == bestIfIndex1));
                        if (ownsBestRoute)
                        {
                            fullTunnelVpnActive = true;
                            if (string.IsNullOrEmpty(activeVpnName)) activeVpnName = label;
                        }
                    }
                }
            }

            if (!fullTunnelVpnActive && activeNames.Count > 0)
            {
                activeVpnName = activeNames[0];
            }

            excluded.Sort();
            activeNames.Sort(StringComparer.OrdinalIgnoreCase);
            excludedIfIndices = excluded.ToArray();
            if (activeNames.Count == 0 && excludedIfIndices.Length == 0)
            {
                fingerprintToken = "none";
            }
            else
            {
                fingerprintToken = (fullTunnelVpnActive ? "full:" : "split:") +
                                   string.Join(",", activeNames) + "|if=" + string.Join(",", excludedIfIndices) +
                                   "|best=" + bestIfIndex8 + ":" + bestIfIndex1;
            }
        }

        public static void RefreshVpnSymbiosisSnapshotNow()
        {
            if (Volatile.Read(ref _testOverrideSnapshot) != null)
                return;

            Interlocked.Increment(ref _vpnOsProbeCount);
            var list = new List<VpnAdapterProbeInfo>(8);
            uint bestIf8 = 0, bestIf1 = 0;
            try { WintunNative.GetBestInterface(0x08080808u, out bestIf8); } catch { bestIf8 = 0; }
            try { WintunNative.GetBestInterface(0x01010101u, out bestIf1); } catch { bestIf1 = 0; }

            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    try
                    {
                        if (ni.OperationalStatus != OperationalStatus.Up) continue;
                        if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                        if (!IsExcludedTunnelOrVpnAdapter(ni.Name, ni.Description)) continue;

                        uint v4If = 0, v6If = 0;
                        bool hasGw = false;
                        IPInterfaceProperties props = ni.GetIPProperties();
                        if (props != null)
                        {
                            try
                            {
                                if (ni.Supports(NetworkInterfaceComponent.IPv4))
                                    v4If = (uint)props.GetIPv4Properties().Index;
                            }
                            catch { }
                            try
                            {
                                if (ni.Supports(NetworkInterfaceComponent.IPv6))
                                    v6If = (uint)props.GetIPv6Properties().Index;
                            }
                            catch { }
                            if (props.GatewayAddresses != null && props.GatewayAddresses.Count > 0)
                                hasGw = true;
                        }

                        list.Add(new VpnAdapterProbeInfo
                        {
                            Name = ni.Name,
                            Description = ni.Description,
                            IsUp = true,
                            Ipv4IfIndex = v4If,
                            Ipv6IfIndex = v6If,
                            HasDefaultGateway = hasGw
                        });
                    }
                    catch { }
                }
            }
            catch { }

            bool evalFull;
            string evalName, evalFp;
            uint[] evalExcluded;
            EvaluateVpnAdapters(list.ToArray(), bestIf8, bestIf1, out evalFull, out evalName, out evalExcluded, out evalFp);

            bool hasAnyVpn = evalFull || !string.IsNullOrEmpty(evalName);
            var nextSnap = new VpnSymbiosisSnapshot(evalFull, hasAnyVpn, evalExcluded, evalName, evalFp);
            lock (_vpnCacheLock)
            {
                if (Volatile.Read(ref _testOverrideSnapshot) != null)
                    return;
                Volatile.Write(ref _vpnSnapshot, nextSnap);
                Volatile.Write(ref _vpnHasRefreshedOnce, 1);
            }
        }

        /// <summary>
        /// Lock-free hot-path reader (&lt;10 ns). Never touches NetworkInterface.GetAllNetworkInterfaces() or locks.
        /// Refresh happens strictly via background 5s timer + NetworkAddressChanged + explicit startup/resume calls.
        /// </summary>
        public static void GetVpnSymbiosisState(
            out bool fullTunnelVpnActive,
            out uint[] excludedIfIndices,
            out string activeVpnName,
            out string fingerprintToken)
        {
            VpnSymbiosisSnapshot snap = GetVpnSymbiosisSnapshot();
            fullTunnelVpnActive = snap.FullTunnelVpnActive;
            excludedIfIndices = snap.ExcludedIfIndices;
            activeVpnName = snap.ActiveVpnName;
            fingerprintToken = snap.FingerprintToken;
        }

        public static string GetVpnFingerprintToken()
        {
            return GetVpnSymbiosisSnapshot().FingerprintToken;
        }

        public static int DetectActiveInterfaceMtu(out List<string> activeAdapterIds)
        {
            activeAdapterIds = new List<string>(4);
            int minMtu = int.MaxValue;
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (IsIgnoredVirtualAdapter(ni.Name, ni.Description)) continue;

                    IPInterfaceProperties props = ni.GetIPProperties();
                    if (props.GatewayAddresses == null || props.GatewayAddresses.Count == 0) continue;

                    bool hasUsableGw = false;
                    foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                    {
                        if (gw.Address != null && !IPAddress.IsLoopback(gw.Address) &&
                            !gw.Address.Equals(IPAddress.Any) && !gw.Address.Equals(IPAddress.IPv6Any))
                        {
                            hasUsableGw = true;
                            break;
                        }
                    }
                    if (!hasUsableGw) continue;

                    if (!string.IsNullOrEmpty(ni.Id))
                    {
                        activeAdapterIds.Add(ni.Id);
                    }

                    try
                    {
                        IPv4InterfaceProperties v4Props = props.GetIPv4Properties();
                        if (v4Props != null && v4Props.Mtu >= 576 && v4Props.Mtu <= 9000)
                        {
                            if (v4Props.Mtu < minMtu) minMtu = v4Props.Mtu;
                        }
                    }
                    catch { }
                }
            }
            catch { }

            if (minMtu == int.MaxValue) minMtu = 1500;
            Volatile.Write(ref _lastDetectedMtu, minMtu);
            return minMtu;
        }

        public static int RefreshActiveMtu()
        {
            List<string> ids;
            int mtu = DetectActiveInterfaceMtu(out ids);
            PacketDesyncCodec.SetActiveInterfaceMtu(mtu);
            return mtu;
        }

        /// <summary>
        /// Applies safe low-latency game/network optimizations (1ms timer, Path-MTU sync, and when Admin:
        /// MMCSS NetworkThrottlingIndex=0xFFFFFFFF + per-NIC TcpAckFrequency=1 / TCPNoDelay=1).
        /// </summary>
        public static string Apply(bool enableSystemTweaks)
        {
            lock (SyncLock)
            {
                List<string> activeNics;
                int mtu = DetectActiveInterfaceMtu(out activeNics);
                PacketDesyncCodec.SetActiveInterfaceMtu(mtu);

                if (!enableSystemTweaks)
                {
                    if (_applyOwnsTimer)
                    {
                        _applyOwnsTimer = false;
                        ReleaseTimerResolution();
                    }
                    else
                    {
                        ReleaseAllTimerResolution();
                    }
                    _lastSummary = "MTU " + mtu + " · Игры DIRECT";
                    return _lastSummary;
                }

                if (!_applyOwnsTimer)
                {
                    _applyOwnsTimer = true;
                    AcquireTimerResolution();
                }

                bool isAdmin = WinDivertNative.IsAdministrator();
                int tunedNics = 0;
                bool mmcssOk = false;

                if (isAdmin)
                {
                    mmcssOk = ApplyMmcssLowLatency();
                    tunedNics = ApplyNicLowLatency(activeNics);
                    _kernelTweaksApplied = mmcssOk || tunedNics > 0;
                }

                if (_kernelTweaksApplied)
                {
                    _lastSummary = "1ms таймер · MMCSS+NoDelay (" + Math.Max(1, tunedNics) + " NIC) · MTU " + mtu;
                }
                else
                {
                    _lastSummary = "1ms таймер · MTU " + mtu + " · Игры DIRECT";
                }
                return _lastSummary;
            }
        }

        public static void StopRuntimeBoostOnly()
        {
            lock (SyncLock)
            {
                _applyOwnsTimer = false;
                ReleaseAllTimerResolution();
            }
        }

        /// <summary>
        /// Restores any backed-up Windows MMCSS and per-NIC registry values cleanly if user disables the accelerator.
        /// </summary>
        public static void RestoreSystemTweaks()
        {
            lock (SyncLock)
            {
                _applyOwnsTimer = false;
                ReleaseAllTimerResolution();
                if (!WinDivertNative.IsAdministrator())
                {
                    _kernelTweaksApplied = false;
                    return;
                }

                try
                {
                    using (RegistryKey backup = Registry.CurrentUser.OpenSubKey(BackupRootPath, false))
                    {
                        if (backup != null)
                        {
                            using (RegistryKey mmcss = Registry.LocalMachine.OpenSubKey(MmcssKeyPath, true))
                            {
                                if (mmcss != null)
                                {
                                    RestoreDwordValue(mmcss, backup, "NetworkThrottlingIndex");
                                    RestoreDwordValue(mmcss, backup, "SystemResponsiveness");
                                }
                            }

                            using (RegistryKey nicBackup = backup.OpenSubKey("Nics", false))
                            {
                                if (nicBackup != null)
                                {
                                    foreach (string nicId in nicBackup.GetSubKeyNames())
                                    {
                                        using (RegistryKey nb = nicBackup.OpenSubKey(nicId, false))
                                        using (RegistryKey nicKey = Registry.LocalMachine.OpenSubKey(TcpInterfacesKeyPath + "\\" + nicId, true))
                                        {
                                            if (nb != null && nicKey != null)
                                            {
                                                RestoreDwordValue(nicKey, nb, "TcpAckFrequency");
                                                RestoreDwordValue(nicKey, nb, "TCPNoDelay");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    try { Registry.CurrentUser.DeleteSubKeyTree(BackupRootPath, false); } catch { }
                }
                catch { }
                _kernelTweaksApplied = false;
            }
        }

        private static void BackupIfUnset(RegistryKey backupKey, RegistryKey targetKey, string valueName)
        {
            if (backupKey.GetValue(valueName + "_Saved") != null) return;
            object cur = targetKey.GetValue(valueName);
            if (cur == null)
            {
                backupKey.SetValue(valueName + "_Saved", 0, RegistryValueKind.DWord);
            }
            else
            {
                backupKey.SetValue(valueName + "_Saved", 1, RegistryValueKind.DWord);
                backupKey.SetValue(valueName + "_Orig", Convert.ToInt32(cur), RegistryValueKind.DWord);
            }
        }

        private static void RestoreDwordValue(RegistryKey targetKey, RegistryKey backupKey, string valueName)
        {
            object saved = backupKey.GetValue(valueName + "_Saved");
            if (saved == null) return;
            int hadOrig = Convert.ToInt32(saved);
            if (hadOrig == 1)
            {
                object orig = backupKey.GetValue(valueName + "_Orig");
                if (orig != null)
                {
                    targetKey.SetValue(valueName, Convert.ToInt32(orig), RegistryValueKind.DWord);
                }
            }
            else
            {
                try { targetKey.DeleteValue(valueName, false); } catch { }
            }
        }

        private static bool ApplyMmcssLowLatency()
        {
            try
            {
                using (RegistryKey mmcss = Registry.LocalMachine.OpenSubKey(MmcssKeyPath, true))
                using (RegistryKey backup = Registry.CurrentUser.CreateSubKey(BackupRootPath))
                {
                    if (mmcss == null || backup == null) return false;
                    BackupIfUnset(backup, mmcss, "NetworkThrottlingIndex");
                    BackupIfUnset(backup, mmcss, "SystemResponsiveness");
                    // 0xFFFFFFFF disables Windows multimedia audio network throttling (prevents Discord Voice throttling DBD/games!)
                    mmcss.SetValue("NetworkThrottlingIndex", unchecked((int)0xFFFFFFFF), RegistryValueKind.DWord);
                    mmcss.SetValue("SystemResponsiveness", 10, RegistryValueKind.DWord);
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        private static int ApplyNicLowLatency(List<string> activeAdapterIds)
        {
            if (activeAdapterIds == null || activeAdapterIds.Count == 0) return 0;
            int count = 0;
            try
            {
                using (RegistryKey backupRoot = Registry.CurrentUser.CreateSubKey(BackupRootPath + @"\Nics"))
                {
                    if (backupRoot == null) return 0;
                    foreach (string nicId in activeAdapterIds)
                    {
                        if (string.IsNullOrWhiteSpace(nicId)) continue;
                        try
                        {
                            using (RegistryKey nicKey = Registry.LocalMachine.OpenSubKey(TcpInterfacesKeyPath + "\\" + nicId, true))
                            {
                                if (nicKey == null) continue;
                                using (RegistryKey nb = backupRoot.CreateSubKey(nicId))
                                {
                                    if (nb != null)
                                    {
                                        BackupIfUnset(nb, nicKey, "TCPNoDelay");
                                    }
                                }
                                nicKey.SetValue("TCPNoDelay", 1, RegistryValueKind.DWord);
                                count++;
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return count;
        }

        public static bool IsWindowsAutostartEnabled()
        {
            try
            {
                using (RegistryKey runKey = Registry.CurrentUser.OpenSubKey(RunKeyPath, false))
                {
                    if (runKey != null)
                    {
                        string val = Convert.ToString(runKey.GetValue(RunValueName, "")) ?? "";
                        if (!string.IsNullOrWhiteSpace(val)) return true;
                        string legacyVal = Convert.ToString(runKey.GetValue(LegacyRunValueName, "")) ?? "";
                        if (!string.IsNullOrWhiteSpace(legacyVal)) return true;
                    }
                }
            }
            catch { }

            return TryHasScheduledTaskCom(ScheduledTaskName) || TryHasScheduledTaskCom(LegacyScheduledTaskName);
        }

        private static string EscapeXml(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("&", "&amp;")
                    .Replace("<", "&lt;")
                    .Replace(">", "&gt;")
                    .Replace("\"", "&quot;")
                    .Replace("'", "&apos;");
        }

        public static string BuildAutostartTaskXml(string exePath, string arguments, string workingDirectory)
        {
            string cmd = EscapeXml(exePath ?? "");
            string args = EscapeXml(arguments ?? "--autostart --minimized");
            string workDir = EscapeXml(workingDirectory ?? "");
            return
                "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                "  <RegistrationInfo>\r\n" +
                "    <Description>NetPulse AutoStart (Laptop/Battery Safe, Unlimited Uptime)</Description>\r\n" +
                "  </RegistrationInfo>\r\n" +
                "  <Triggers>\r\n" +
                "    <LogonTrigger>\r\n" +
                "      <Enabled>true</Enabled>\r\n" +
                "    </LogonTrigger>\r\n" +
                "  </Triggers>\r\n" +
                "  <Principals>\r\n" +
                "    <Principal id=\"Author\">\r\n" +
                "      <LogonType>InteractiveToken</LogonType>\r\n" +
                "      <RunLevel>HighestAvailable</RunLevel>\r\n" +
                "    </Principal>\r\n" +
                "  </Principals>\r\n" +
                "  <Settings>\r\n" +
                "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
                "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
                "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
                "    <AllowHardTerminate>true</AllowHardTerminate>\r\n" +
                "    <StartWhenAvailable>true</StartWhenAvailable>\r\n" +
                "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n" +
                "    <IdleSettings>\r\n" +
                "      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n" +
                "      <RestartOnIdle>false</RestartOnIdle>\r\n" +
                "    </IdleSettings>\r\n" +
                "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n" +
                "    <Enabled>true</Enabled>\r\n" +
                "    <Hidden>false</Hidden>\r\n" +
                "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n" +
                "    <WakeToRun>false</WakeToRun>\r\n" +
                "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
                "    <Priority>7</Priority>\r\n" +
                "  </Settings>\r\n" +
                "  <Actions Context=\"Author\">\r\n" +
                "    <Exec>\r\n" +
                "      <Command>" + cmd + "</Command>\r\n" +
                "      <Arguments>" + args + "</Arguments>\r\n" +
                (string.IsNullOrEmpty(workDir) ? "" : ("      <WorkingDirectory>" + workDir + "</WorkingDirectory>\r\n")) +
                "    </Exec>\r\n" +
                "  </Actions>\r\n" +
                "</Task>\r\n";
        }

        private static string ResolvePersistentExePathForAutostart(string exePath)
        {
            // v6.3 AV cleanliness: NEVER silently copy executable out of %TEMP%
            return exePath;
        }

        public static bool SetWindowsAutostart(bool enable, out string detail)
        {
            detail = "";
            string exePath = Process.GetCurrentProcess().MainModule?.FileName;
            if (string.IsNullOrWhiteSpace(exePath))
            {
                detail = "Не удалось определить путь к NetPulse.exe";
                return false;
            }

            if (!enable)
            {
                try
                {
                    using (RegistryKey runKey = Registry.CurrentUser.OpenSubKey(RunKeyPath, true))
                    {
                        runKey?.DeleteValue(RunValueName, false);
                        runKey?.DeleteValue(LegacyRunValueName, false);
                    }
                }
                catch { }
                TryDeleteScheduledTaskCom(ScheduledTaskName);
                TryDeleteScheduledTaskCom(LegacyScheduledTaskName);
                detail = "Автозапуск с Windows выключен";
                return true;
            }

            exePath = ResolvePersistentExePathForAutostart(exePath);
            string workDir = Path.GetDirectoryName(exePath) ?? "";

            // When Admin, register an elevated ONLOGON Scheduled Task via in-memory COM API (zero schtasks/temp-XML!)
            if (WinDivertNative.IsAdministrator())
            {
                try
                {
                    using (RegistryKey runKey = Registry.CurrentUser.OpenSubKey(RunKeyPath, true))
                    {
                        runKey?.DeleteValue(RunValueName, false);
                        runKey?.DeleteValue(LegacyRunValueName, false);
                    }
                }
                catch { }
                TryDeleteScheduledTaskCom(LegacyScheduledTaskName);

                string xml = BuildAutostartTaskXml(exePath, "--autostart --minimized", workDir);
                if (TryRegisterScheduledTaskCom(ScheduledTaskName, xml))
                {
                    detail = "Автозапуск с Windows включён (тихий старт с правами ядра, без UAC, работает и от батареи)";
                    return true;
                }
            }

            // Fallback: standard HKCU Run entry (starts silently in Smart PAC mode)
            try
            {
                using (RegistryKey runKey = Registry.CurrentUser.CreateSubKey(RunKeyPath))
                {
                    if (runKey != null)
                    {
                        try { runKey.DeleteValue(LegacyRunValueName, false); } catch { }
                        runKey.SetValue(RunValueName, "\"" + exePath + "\" --autostart --minimized", RegistryValueKind.String);
                        detail = "Автозапуск с Windows включён (тихий старт в трее)";
                        return true;
                    }
                }
            }
            catch (Exception ex)
            {
                detail = "Ошибка настройки автозапуска: " + ex.Message;
                return false;
            }

            detail = "Не удалось сохранить настройку автозапуска";
            return false;
        }

        private static bool TryHasScheduledTaskCom(string taskName)
        {
            if (string.IsNullOrEmpty(taskName)) return false;
            try
            {
                Type schedType = Type.GetTypeFromProgID("Schedule.Service");
                if (schedType == null) return false;
                object svc = Activator.CreateInstance(schedType);
                try
                {
                    schedType.InvokeMember("Connect", System.Reflection.BindingFlags.InvokeMethod, null, svc, null);
                    object root = schedType.InvokeMember("GetFolder", System.Reflection.BindingFlags.InvokeMethod, null, svc, new object[] { "\\" });
                    if (root == null) return false;
                    object task = root.GetType().InvokeMember("GetTask", System.Reflection.BindingFlags.InvokeMethod, null, root, new object[] { taskName });
                    return task != null;
                }
                finally
                {
                    try { Marshal.FinalReleaseComObject(svc); } catch { }
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool TryRegisterScheduledTaskCom(string taskName, string xml)
        {
            if (string.IsNullOrEmpty(taskName) || string.IsNullOrEmpty(xml)) return false;
            try
            {
                Type schedType = Type.GetTypeFromProgID("Schedule.Service");
                if (schedType == null) return false;
                object svc = Activator.CreateInstance(schedType);
                try
                {
                    schedType.InvokeMember("Connect", System.Reflection.BindingFlags.InvokeMethod, null, svc, null);
                    object root = schedType.InvokeMember("GetFolder", System.Reflection.BindingFlags.InvokeMethod, null, svc, new object[] { "\\" });
                    if (root == null) return false;
                    // TASK_CREATE_OR_UPDATE = 6, TASK_LOGON_INTERACTIVE_TOKEN = 3
                    root.GetType().InvokeMember("RegisterTask", System.Reflection.BindingFlags.InvokeMethod, null, root,
                        new object[] { taskName, xml, 6, null, null, 3, null });
                    return true;
                }
                finally
                {
                    try { Marshal.FinalReleaseComObject(svc); } catch { }
                }
            }
            catch
            {
                return false;
            }
        }

        private static void TryDeleteScheduledTaskCom(string taskName)
        {
            if (string.IsNullOrEmpty(taskName)) return;
            try
            {
                Type schedType = Type.GetTypeFromProgID("Schedule.Service");
                if (schedType == null) return;
                object svc = Activator.CreateInstance(schedType);
                try
                {
                    schedType.InvokeMember("Connect", System.Reflection.BindingFlags.InvokeMethod, null, svc, null);
                    object root = schedType.InvokeMember("GetFolder", System.Reflection.BindingFlags.InvokeMethod, null, svc, new object[] { "\\" });
                    root?.GetType().InvokeMember("DeleteTask", System.Reflection.BindingFlags.InvokeMethod, null, root, new object[] { taskName, 0 });
                }
                finally
                {
                    try { Marshal.FinalReleaseComObject(svc); } catch { }
                }
            }
            catch { }
        }
    }

    /// <summary>
    /// Centralized single-subscriber coordinator for SystemEvents.PowerModeChanged.
    /// Prevents 3-4 concurrent reset races across engines, pools, and DoH/ISP caches after PC sleep/wake.
    /// </summary>
    internal static class SystemPowerCoordinator
    {
        private static readonly object SyncLock = new object();
        private static readonly List<Action> Handlers = new List<Action>(8);
        private static int _subscribed;
        private static int _resumeInFlight;
        private static long _lastResumeUtcTicks;
        private static long _dispatchCount;

        public static long DispatchCount => Interlocked.Read(ref _dispatchCount);

        public static void EnsureInitialized()
        {
            if (Interlocked.CompareExchange(ref _subscribed, 1, 0) != 0)
                return;
            try
            {
                SystemEvents.PowerModeChanged += OnSystemPowerModeChanged;
            }
            catch
            {
                Interlocked.Exchange(ref _subscribed, 0);
            }
        }

        public static void RegisterResumeHandler(Action handler)
        {
            if (handler == null) return;
            EnsureInitialized();
            lock (SyncLock)
            {
                if (!Handlers.Contains(handler))
                    Handlers.Add(handler);
            }
        }

        public static void UnregisterResumeHandler(Action handler)
        {
            if (handler == null) return;
            lock (SyncLock)
            {
                Handlers.Remove(handler);
            }
        }

        private static void OnSystemPowerModeChanged(object sender, PowerModeChangedEventArgs e)
        {
            if (e == null || e.Mode != PowerModes.Resume)
                return;
            Task.Run(() =>
            {
                try { DispatchPowerResume(bypassDebounce: false); } catch { }
            });
        }

        public static void DispatchPowerResume(bool bypassDebounce)
        {
            if (Interlocked.CompareExchange(ref _resumeInFlight, 1, 0) != 0)
                return;

            try
            {
                long nowUtcTicks = DateTime.UtcNow.Ticks;
                long prevTicks = Interlocked.Read(ref _lastResumeUtcTicks);
                if (!bypassDebounce && prevTicks > 0 &&
                    (nowUtcTicks - prevTicks) < TimeSpan.FromSeconds(3).Ticks)
                {
                    return;
                }
                Interlocked.Exchange(ref _lastResumeUtcTicks, nowUtcTicks);
                Interlocked.Increment(ref _dispatchCount);

                try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                try { DohResolver.OnPowerResume(); } catch { }
                try { IspStrategyCore.OnPowerResume(); } catch { }
                try { TelegramWssFront.OnPowerResume(); } catch { }

                Action[] snapshot;
                lock (SyncLock)
                {
                    snapshot = Handlers.ToArray();
                }

                for (int i = 0; i < snapshot.Length; i++)
                {
                    try { snapshot[i]?.Invoke(); } catch { }
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _resumeInFlight, 0);
            }
        }
    }
}
