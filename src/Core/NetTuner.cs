using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;
using NetPulse.Bypass;

namespace NetPulse.V6
{
    public static class GameActivityMonitor
    {
        private const int QunsRunningD3dFullscreen = 3;
        private const long CacheTtlMs = 3000;
        internal const long ForegroundGameGraceMs = 15000;
        private const uint ProcessQueryLimitedInformation = 0x1000u;

        [DllImport("shell32.dll")]
        private static extern int SHQueryUserNotificationState(out int pquns);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        internal static bool? GameActiveOverrideForTest { get; set; }

        private static volatile bool _cachedActive;
        private static volatile string _cachedReason = "";
        private static long _lastCheckSw;
        private static long _lastForegroundGameSw;
        private static int _refreshing;
        private static int _lastLoggedActive;

        public static bool IsGameActive
        {
            get
            {
                bool? ov = GameActiveOverrideForTest;
                if (ov.HasValue) return ov.Value;
                RefreshIfStale();
                return _cachedActive;
            }
        }

        public static string ActiveGameReason
        {
            get
            {
                bool? ov = GameActiveOverrideForTest;
                if (ov.HasValue) return ov.Value ? "TestOverride" : "";
                RefreshIfStale();
                return _cachedReason ?? "";
            }
        }

        private static string TryGetForegroundProcessName()
        {
            IntPtr hProc = IntPtr.Zero;
            try
            {
                IntPtr hwnd = GetForegroundWindow();
                if (hwnd == IntPtr.Zero) return "";
                uint fgPid;
                GetWindowThreadProcessId(hwnd, out fgPid);
                if (fgPid == 0) return "";
                hProc = OpenProcess(ProcessQueryLimitedInformation, false, fgPid);
                if (hProc == IntPtr.Zero) return "";
                var sb = new StringBuilder(260);
                int size = sb.Capacity;
                if (!QueryFullProcessImageNameW(hProc, 0u, sb, ref size) || size <= 0)
                    return "";
                string fullPath = sb.ToString(0, size);
                return Path.GetFileNameWithoutExtension(fullPath) ?? "";
            }
            catch
            {
                return "";
            }
            finally
            {
                if (hProc != IntPtr.Zero) { try { CloseHandle(hProc); } catch { } }
            }
        }

        internal static bool EvaluateGameActive(
            bool d3dFullscreen,
            string transientAc,
            string runningGameName,
            string foregroundProcessName,
            long nowSw,
            ref long lastForegroundGameSw,
            out string reason)
        {
            if (d3dFullscreen)
            {
                reason = "D3D-Fullscreen";
                return true;
            }
            if (!string.IsNullOrEmpty(transientAc))
            {
                reason = "AC:" + transientAc;
                return true;
            }
            if (!string.IsNullOrEmpty(foregroundProcessName) &&
                WinDivertNative.IsKnownGameProcessName(foregroundProcessName))
            {
                lastForegroundGameSw = nowSw;
                reason = foregroundProcessName;
                return true;
            }
            if (!string.IsNullOrEmpty(runningGameName) && lastForegroundGameSw != 0)
            {
                long elapsedMs = (nowSw - lastForegroundGameSw) * 1000L / Stopwatch.Frequency;
                if (elapsedMs >= 0 && elapsedMs < ForegroundGameGraceMs)
                {
                    reason = runningGameName;
                    return true;
                }
            }
            reason = "";
            return false;
        }

        private static void RefreshIfStale()
        {
            long nowSw = Stopwatch.GetTimestamp();
            long last = Volatile.Read(ref _lastCheckSw);
            if (last != 0 && ((nowSw - last) * 1000L / Stopwatch.Frequency) < CacheTtlMs)
                return;
            if (Interlocked.CompareExchange(ref _refreshing, 1, 0) != 0)
                return;
            try
            {
                Volatile.Write(ref _lastCheckSw, nowSw);
                bool d3dFullscreen = false;
                try
                {
                    int quns;
                    if (SHQueryUserNotificationState(out quns) == 0 && quns == QunsRunningD3dFullscreen)
                        d3dFullscreen = true;
                }
                catch { }

                string ac = d3dFullscreen ? "" : WinDivertNative.DetectTransientGameAntiCheats();
                string runningGameName = "";
                string fgName = "";
                if (!d3dFullscreen && string.IsNullOrEmpty(ac))
                {
                    fgName = TryGetForegroundProcessName();
                    if (string.IsNullOrEmpty(fgName) || !WinDivertNative.IsKnownGameProcessName(fgName))
                    {
                        int ignoredOthers;
                        WinDivertNative.ScanProcessesToolhelp32(out ignoredOthers, out runningGameName);
                    }
                }

                long lastFg = Volatile.Read(ref _lastForegroundGameSw);
                string reason;
                bool active = EvaluateGameActive(d3dFullscreen, ac, runningGameName, fgName, nowSw, ref lastFg, out reason);
                Volatile.Write(ref _lastForegroundGameSw, lastFg);

                _cachedReason = reason;
                _cachedActive = active;

                int prevLogged = Interlocked.Exchange(ref _lastLoggedActive, active ? 1 : 0);
                if (active && prevLogged == 0)
                    RingLog.Info("GameShield активен (" + reason + ") — фоновый радар и преконнекты в тихом режиме");
                else if (!active && prevLogged != 0)
                    RingLog.Info("GameShield завершён — фоновые задачи возобновлены");
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _refreshing, 0);
            }
        }
    }

    public sealed class NetTuner
    {
        private const string AfdKey = @"SYSTEM\CurrentControlSet\Services\AFD\Parameters";
        private const string MmcssKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
        private const string TcpIfKey = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
        private const string AutoStartTaskName = "NetPulseAutoStart";

        private static readonly string BackupPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetPulse", "v6-netbackup.json");

        private static readonly string[] VpnServices =
        {
            "AmneziaVPN-service",
            "CloudflareWARP",
            "HappService",
            "NotVPNService",
            "VpnusService",
            "OpenVPNService",
            "WireGuardManager",
            "Tailscale",
            "ZeroTierOneService"
        };

        private static readonly string[] DriverServices =
        {
            "AmneziaVPNSplitTunnel",
            "RvNetMP60",
            "tap0901",
            "wintun"
        };

        private static readonly string[] AntiCheatServices =
        {
            "EasyAntiCheat",
            "EasyAntiCheat_EOS",
            "BEService",
            "vgc",
            "vgk",
            "EAAntiCheatService"
        };

        private static readonly string[] ExcludedAdapterKeywords =
        {
            "radmin", "rvnet", "hamachi", "hyper-v", "vethernet", "wsl",
            "vmware", "virtualbox", "vbox", "loopback", "teredo", "isatap"
        };

        private static readonly string[] VpnAdapterKeywords =
        {
            "wintun", "wireguard", "tap-", "tap0", "tun0", "utun", "tunnel", "amnezia", "warp", "cloudflare",
            "happ", "openvpn", "nord", "mullvad", "proton", "tailscale", "zerotier",
            "v2ray", "xray", "sing-box", "outline", "nekobox", "hiddify",
            "windscribe", "expressvpn", "surfshark", "shadowsocks", "clash", "throne", "awg", "vpn"
        };

        [DllImport("winmm.dll")]
        private static extern uint timeBeginPeriod(uint uPeriod);

        [DllImport("winmm.dll")]
        private static extern uint timeEndPeriod(uint uPeriod);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetProcessInformation(
            IntPtr hProcess,
            int ProcessInformationClass,
            ref PROCESS_POWER_THROTTLING_STATE ProcessInformation,
            int ProcessInformationSize);

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_POWER_THROTTLING_STATE
        {
            public uint Version;
            public uint ControlMask;
            public uint StateMask;
        }

        private static readonly object _highResTimerLock = new object();
        private static bool _highResTimerEnabled;

        public static void EnableHighResTimers()
        {
            lock (_highResTimerLock)
            {
                if (!_highResTimerEnabled)
                {
                    try
                    {
                        if (timeBeginPeriod(1) == 0)
                            _highResTimerEnabled = true;
                    }
                    catch { }
                }
            }
            try
            {
                var ppt = new PROCESS_POWER_THROTTLING_STATE
                {
                    Version = 1u,
                    ControlMask = 0x5u, // PROCESS_POWER_THROTTLING_EXECUTION_SPEED | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
                    StateMask = 0u
                };
                SetProcessInformation(GetCurrentProcess(), 4 /* ProcessPowerThrottling */, ref ppt, Marshal.SizeOf(typeof(PROCESS_POWER_THROTTLING_STATE)));
            }
            catch { }
        }

        public static void DisableHighResTimers()
        {
            lock (_highResTimerLock)
            {
                if (_highResTimerEnabled)
                {
                    try { timeEndPeriod(1); } catch { }
                    _highResTimerEnabled = false;
                }
            }
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetBestInterface(uint dwDestAddr, out uint pdwBestIfIndex);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManagerW(string machine, string db, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryServiceStatus(IntPtr svc, out SERVICE_STATUS status);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseServiceHandle(IntPtr h);

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_STATUS
        {
            public uint dwServiceType;
            public uint dwCurrentState;
            public uint dwControlsAccepted;
            public uint dwWin32ExitCode;
            public uint dwServiceSpecificExitCode;
            public uint dwCheckPoint;
            public uint dwWaitHint;
        }

        private sealed class BackupItem
        {
            public string Root = "HKLM";
            public string KeyPath;
            public string ValueName;
            public bool Existed;
            public int Value;
            public bool IsString;
            public string StrValue = "";
            public bool KeyCreated;
        }

        private readonly List<BackupItem> _backup = new List<BackupItem>();
        private readonly object _netshLock = new object();
        private volatile bool _applied;
        private bool _timerActive;

        public bool IsApplied { get { return _applied; } }
        public bool IsBrowserGuardApplied { get; private set; }

        public NetTuner()
        {
            // Crash-recovery: restore orphaned backup left by a previous killed process before applying again.
            if (File.Exists(BackupPath))
            {
                try
                {
                    LoadBackup();
                    RestoreRegistryItems();
                    RunNetshQuiet("int tcp set global initialRto=3000");
                    File.Delete(BackupPath);
                }
                catch { }
                _backup.Clear();
            }
        }

        public void Apply()
        {
            if (_applied) return;
            _backup.Clear();

            try { if (timeBeginPeriod(1) == 0) _timerActive = true; } catch { }

            SaveAndSetDword(Registry.LocalMachine, AfdKey, "FastSendDatagramThreshold", 65536);
            SaveAndSetDword(Registry.LocalMachine, AfdKey, "FastCopyReceiveThreshold", 65536);
            SaveAndSetDword(Registry.LocalMachine, MmcssKey, "NetworkThrottlingIndex", unchecked((int)0xFFFFFFFFu));
            SaveAndSetDword(Registry.LocalMachine, MmcssKey, "SystemResponsiveness", 0);

            try
            {
                using (var ifs = Registry.LocalMachine.OpenSubKey(TcpIfKey, true))
                {
                    if (ifs != null)
                    {
                        foreach (string sub in ifs.GetSubKeyNames())
                        {
                            using (var k = ifs.OpenSubKey(sub, true))
                            {
                                if (k == null) continue;
                                object gw = k.GetValue("DhcpDefaultGateway") ?? k.GetValue("DefaultGateway");
                                if (gw == null) continue;
                                SaveAndSetDword(Registry.LocalMachine, TcpIfKey + "\\" + sub, "TCPNoDelay", 1);
                                SaveAndSetDword(Registry.LocalMachine, TcpIfKey + "\\" + sub, "TcpAckFrequency", 1);
                            }
                        }
                    }
                }
            }
            catch { }

            // Colexit v16.0 QuantumWave unlocks native HTTP/3 (QUIC) across browsers by clearing legacy QuicAllowed=0
            // and legacy ProxyMode="system" locks (which also unblocks browser VPN extensions like Bunny/Urban VPN).
            CleanupStaleQuicDisabledPolicy(Registry.CurrentUser, @"Software\Policies\YandexBrowser");
            CleanupStaleQuicDisabledPolicy(Registry.LocalMachine, @"Software\Policies\YandexBrowser");
            CleanupStaleQuicDisabledPolicy(Registry.LocalMachine, @"Software\WOW6432Node\Policies\YandexBrowser");
            CleanupStaleQuicDisabledPolicy(Registry.CurrentUser, @"Software\Policies\Google\Chrome");
            CleanupStaleQuicDisabledPolicy(Registry.LocalMachine, @"Software\Policies\Google\Chrome");
            CleanupStaleQuicDisabledPolicy(Registry.CurrentUser, @"Software\Policies\Microsoft\Edge");
            CleanupStaleQuicDisabledPolicy(Registry.LocalMachine, @"Software\Policies\Microsoft\Edge");
            CleanupStaleSystemProxyModePolicy(Registry.CurrentUser, @"Software\Policies\YandexBrowser");
            CleanupStaleSystemProxyModePolicy(Registry.LocalMachine, @"Software\Policies\YandexBrowser");
            CleanupStaleSystemProxyModePolicy(Registry.LocalMachine, @"Software\WOW6432Node\Policies\YandexBrowser");
            CleanupStaleSystemProxyModePolicy(Registry.CurrentUser, @"Software\Policies\Google\Chrome");
            CleanupStaleSystemProxyModePolicy(Registry.LocalMachine, @"Software\Policies\Google\Chrome");
            CleanupStaleSystemProxyModePolicy(Registry.CurrentUser, @"Software\Policies\Microsoft\Edge");
            CleanupStaleSystemProxyModePolicy(Registry.LocalMachine, @"Software\Policies\Microsoft\Edge");
            IsBrowserGuardApplied = true;

            PersistBackup();
            _applied = true;

            lock (_netshLock)
            {
                if (!RunNetshQuiet("int tcp set global timestamps=enabled autotuninglevel=normal rss=enabled ecncapability=disabled initialRto=1000"))
                {
                    RunNetshQuiet("int tcp set global timestamps=enabled");
                    RunNetshQuiet("int tcp set global autotuninglevel=normal");
                    RunNetshQuiet("int tcp set global rss=enabled");
                    RunNetshQuiet("int tcp set global ecncapability=disabled");
                    RunNetshQuiet("int tcp set global initialRto=1000");
                }
            }
        }

        public void Restore()
        {
            if (_timerActive)
            {
                try { timeEndPeriod(1); } catch { }
                _timerActive = false;
            }
            bool wasApplied = _applied;
            _applied = false;
            if (wasApplied)
            {
                lock (_netshLock)
                {
                    RunNetshQuiet("int tcp set global initialRto=3000");
                }
            }
            RestoreRegistryItems();
            _backup.Clear();
            IsBrowserGuardApplied = false;
            try { if (File.Exists(BackupPath)) File.Delete(BackupPath); } catch { }
        }

        private static bool RunNetshQuiet(string args)
        {
            try
            {
                var psi = new ProcessStartInfo("netsh.exe", args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null) return false;
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();
                    if (!p.WaitForExit(2000)) return false;
                    return p.ExitCode == 0;
                }
            }
            catch { return false; }
        }

        /// <summary>
        /// Queries the Windows routing table via GetBestInterface(1.1.1.1) to determine the exact
        /// interface owning the internet default route and whether it is a full-tunnel VPN/TUN/TAP adapter.
        /// Excludes Radmin VPN (26.x game LAN) and virtual switches (Hyper-V/WSL/vEthernet).
        /// </summary>
        public static bool TryGetBestInterfaceIndexFast(out uint ifIndex)
        {
            ifIndex = 0;
            try
            {
                if (GetBestInterface(0x01010101u, out ifIndex) == 0 && ifIndex != 0)
                    return true;
            }
            catch { }
            ifIndex = 0;
            return false;
        }

        public static string GetActiveDefaultInterfaceName(out int ifIndex, out bool isVpnTunnel)
        {
            ifIndex = 0;
            isVpnTunnel = false;
            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                uint bestIdx = 0;
                int rc = GetBestInterface(0x01010101u, out bestIdx); // 1.1.1.1
                if (rc == 0 && bestIdx != 0)
                {
                    for (int i = 0; i < nics.Length; i++)
                    {
                        NetworkInterface ni = nics[i];
                        if (ni == null) continue;
                        int idx = TryGetIpv4Index(ni);
                        if (idx == (int)bestIdx)
                        {
                            ifIndex = idx;
                            isVpnTunnel = IsFullTunnelVpnAdapter(ni);
                            return FormatAdapterName(ni);
                        }
                    }
                }

                // Fallback only if GetBestInterface failed or could not match an adapter index.
                int bestMetric = int.MaxValue;
                NetworkInterface bestVpn = null;
                NetworkInterface bestAny = null;
                int bestAnyMetric = int.MaxValue;

                for (int i = 0; i < nics.Length; i++)
                {
                    NetworkInterface ni = nics[i];
                    if (ni == null || ni.OperationalStatus != OperationalStatus.Up ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                        continue;

                    IPInterfaceProperties props;
                    try { props = ni.GetIPProperties(); } catch { continue; }
                    if (props == null || props.GatewayAddresses == null || props.GatewayAddresses.Count == 0)
                        continue;

                    bool hasIpv4Gw = false;
                    for (int g = 0; g < props.GatewayAddresses.Count; g++)
                    {
                        var ga = props.GatewayAddresses[g].Address;
                        if (ga != null && ga.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            hasIpv4Gw = true;
                            break;
                        }
                    }
                    if (!hasIpv4Gw) continue;

                    int metric = TryGetIpv4Metric(props);
                    if (IsFullTunnelVpnAdapter(ni) && metric < bestMetric)
                    {
                        bestMetric = metric;
                        bestVpn = ni;
                    }
                    if (!IsExcludedNonInternetAdapter(ni) && metric < bestAnyMetric)
                    {
                        bestAnyMetric = metric;
                        bestAny = ni;
                    }
                }

                if (bestAny != null)
                {
                    ifIndex = TryGetIpv4Index(bestAny);
                    isVpnTunnel = IsFullTunnelVpnAdapter(bestAny);
                    return FormatAdapterName(bestAny);
                }
                if (bestVpn != null)
                {
                    ifIndex = TryGetIpv4Index(bestVpn);
                    isVpnTunnel = true;
                    return FormatAdapterName(bestVpn);
                }
            }
            catch { }
            return "";
        }

        public static bool DetectFullTunnelVpn(out string vpnName)
        {
            int ifIndex;
            bool isVpn;
            string name = GetActiveDefaultInterfaceName(out ifIndex, out isVpn);
            if (isVpn)
            {
                vpnName = name;
                return true;
            }
            vpnName = "";
            return false;
        }

        private static bool IsExcludedNonInternetAdapter(NetworkInterface ni)
        {
            string combined = ((ni.Name ?? "") + " " + (ni.Description ?? "")).ToLowerInvariant();
            for (int i = 0; i < ExcludedAdapterKeywords.Length; i++)
            {
                if (combined.Contains(ExcludedAdapterKeywords[i])) return true;
            }
            return false;
        }

        internal static bool IsFullTunnelVpnNameForTest(NetworkInterfaceType niType, string name, string description)
        {
            if (niType == NetworkInterfaceType.Loopback) return false;
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            for (int i = 0; i < ExcludedAdapterKeywords.Length; i++)
                if (combined.Contains(ExcludedAdapterKeywords[i])) return false;
            for (int i = 0; i < VpnAdapterKeywords.Length; i++)
                if (combined.Contains(VpnAdapterKeywords[i])) return true;
            if (niType == NetworkInterfaceType.Tunnel) return true;
            if (niType == NetworkInterfaceType.Ppp)
            {
                if (combined.Contains("pppoe")) return false;
                return combined.Contains("vpn") || combined.Contains("l2tp") ||
                       combined.Contains("pptp") || combined.Contains("sstp") ||
                       combined.Contains("ikev2");
            }
            return false;
        }

        private static bool IsFullTunnelVpnAdapter(NetworkInterface ni)
        {
            if (ni == null || ni.OperationalStatus != OperationalStatus.Up) return false;
            return IsFullTunnelVpnNameForTest(ni.NetworkInterfaceType, ni.Name, ni.Description);
        }

        private static int TryGetIpv4Index(NetworkInterface ni)
        {
            try
            {
                IPInterfaceProperties props = ni.GetIPProperties();
                if (props == null) return 0;
                IPv4InterfaceProperties v4 = props.GetIPv4Properties();
                return v4 != null ? v4.Index : 0;
            }
            catch { return 0; }
        }

        private static int TryGetIpv4Metric(IPInterfaceProperties props)
        {
            try
            {
                IPv4InterfaceProperties v4 = props.GetIPv4Properties();
                if (v4 == null) return int.MaxValue;
                return v4.Index > 0 ? 100 : int.MaxValue;
            }
            catch { return int.MaxValue; }
        }

        private static string FormatAdapterName(NetworkInterface ni)
        {
            string name = (ni.Name ?? "").Trim();
            string desc = (ni.Description ?? "").Trim();
            if (desc.Length == 0 || string.Equals(name, desc, StringComparison.OrdinalIgnoreCase))
                return name;
            return name.Length > 0 ? (name + " (" + desc + ")") : desc;
        }

        public static bool IsWindowsAutoStartEnabled()
        {
            try
            {
                var psi = new ProcessStartInfo("schtasks.exe", "/Query /TN \"" + AutoStartTaskName + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null) return false;
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();
                    if (!p.WaitForExit(3000)) return false;
                    return p.ExitCode == 0;
                }
            }
            catch { return false; }
        }

        public static bool SetWindowsAutoStart(bool enabled, string exePath, out string error)
        {
            error = "";
            string args;
            if (enabled)
            {
                if (string.IsNullOrWhiteSpace(exePath))
                {
                    error = "Empty executable path";
                    return false;
                }
                args = "/Create /TN \"" + AutoStartTaskName + "\" /SC ONLOGON /RL HIGHEST /TR \"\\\"" +
                       exePath.Trim() + "\\\" --minimized\" /F";
            }
            else
            {
                args = "/Delete /TN \"" + AutoStartTaskName + "\" /F";
            }

            try
            {
                var psi = new ProcessStartInfo("schtasks.exe", args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null)
                    {
                        error = "Failed to start schtasks.exe";
                        return false;
                    }
                    var outSb = new StringBuilder();
                    var errSb = new StringBuilder();
                    p.OutputDataReceived += (s, e) => { if (e.Data != null) lock (outSb) outSb.AppendLine(e.Data); };
                    p.ErrorDataReceived += (s, e) => { if (e.Data != null) lock (errSb) errSb.AppendLine(e.Data); };
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();
                    if (!p.WaitForExit(5000))
                    {
                        error = "schtasks.exe timed out";
                        return false;
                    }
                    p.WaitForExit(); // flush async OutputDataReceived/ErrorDataReceived buffers
                    if (p.ExitCode == 0) return true;
                    if (!enabled && !IsWindowsAutoStartEnabled()) return true;

                    string errText;
                    lock (errSb) errText = errSb.ToString().Trim();
                    if (errText.Length == 0) lock (outSb) errText = outSb.ToString().Trim();
                    error = errText.Length > 0 ? errText : ("schtasks exit code " + p.ExitCode);
                    return false;
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public CoexistenceReport ScanCoexistence()
        {
            var report = new CoexistenceReport();
            var runningProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int selfPid;
            using (var cur = Process.GetCurrentProcess()) selfPid = cur.Id;

            try
            {
                Process[] procs = Process.GetProcesses();
                for (int i = 0; i < procs.Length; i++)
                {
                    try
                    {
                        string pn = procs[i].ProcessName ?? "";
                        runningProcs.Add(pn);
                        if (procs[i].Id != selfPid && pn.StartsWith("NetPulse", StringComparison.OrdinalIgnoreCase))
                        {
                            report.OtherNetPulseApps.Add(pn + " (pid " + procs[i].Id + ")");
                        }
                    }
                    catch { }
                    finally { try { procs[i].Dispose(); } catch { } }
                }
            }
            catch { }

            string vpnName;
            if (DetectFullTunnelVpn(out vpnName))
            {
                report.FullTunnelVpnActive = true;
                report.FullTunnelVpnName = vpnName;
                report.ActiveHints.Add("Full-Tunnel VPN: " + vpnName);
            }

            if (runningProcs.Contains("ag_dns")) report.ActiveHints.Add("AGUnlocker/AdGuard (ag_dns)");
            if (runningProcs.Contains("AdguardSvc") || runningProcs.Contains("Adguard")) report.ActiveHints.Add("AdGuard");
            if (runningProcs.Contains("RvControlSvc"))
            {
                report.SplitVpn = "Radmin VPN";
                report.ActiveHints.Add("Radmin VPN");
            }
            if (runningProcs.Contains("winws")) report.ActiveHints.Add("zapret (winws)");
            if (runningProcs.Contains("goodbyedpi")) report.ActiveHints.Add("GoodbyeDPI");
            if (runningProcs.Contains("xray")) report.ActiveHints.Add("xray");
            if (runningProcs.Contains("sing-box")) report.ActiveHints.Add("sing-box");
            if (runningProcs.Contains("v2ray")) report.ActiveHints.Add("v2ray");
            if (runningProcs.Contains("warp-svc")) report.ActiveHints.Add("Cloudflare WARP (warp-svc)");

            if (report.OtherNetPulseApps.Count > 0)
                report.ActiveHints.Add("Другие NetPulse: " + report.OtherNetPulseApps.Count);

            var vpnRunning = CheckServicesRunning(VpnServices);
            for (int i = 0; i < VpnServices.Length; i++)
            {
                if (vpnRunning[i])
                    report.ActiveHints.Add(VpnServices[i]);
            }

            var drvRunning = CheckServicesRunning(DriverServices);
            for (int i = 0; i < DriverServices.Length; i++)
            {
                string svc = DriverServices[i];
                if (drvRunning[i]) report.ActiveHints.Add(svc);
                else if (IsServiceInstalled(svc)) report.InstalledInactive.Add(svc);
            }

            var acRunning = CheckServicesRunning(AntiCheatServices);
            for (int i = 0; i < AntiCheatServices.Length; i++)
            {
                if (acRunning[i])
                {
                    report.KernelAntiCheatActive = true;
                    report.ActiveAntiCheatName = AntiCheatServices[i];
                    break;
                }
            }

            ScanActiveBrowserVpnExtensions(report.BrowserVpnExtensions, runningProcs);
            return report;
        }

        private void SaveAndSetDword(RegistryKey root, string path, string name, int newVal)
        {
            try
            {
                using (var key = root.OpenSubKey(path, true))
                {
                    if (key == null) return;
                    object old = key.GetValue(name);
                    // Never overwrite or later delete an existing non-DWORD registry value.
                    if (old != null && !(old is int)) return;
                    _backup.Add(new BackupItem
                    {
                        Root = ReferenceEquals(root, Registry.CurrentUser) ? "HKCU" : "HKLM",
                        KeyPath = path,
                        ValueName = name,
                        Existed = old is int,
                        Value = old is int ? (int)old : 0
                    });
                    key.SetValue(name, newVal, RegistryValueKind.DWord);
                }
            }
            catch { }
        }

        internal bool SaveAndSetPolicyDword(RegistryKey root, string rootTag, string path, string name, int newVal)
        {
            try
            {
                bool created = false;
                RegistryKey key = root.OpenSubKey(path, true);
                if (key == null)
                {
                    key = root.CreateSubKey(path);
                    created = key != null;
                }
                if (key == null) return false;
                using (key)
                {
                    object old = key.GetValue(name);
                    if (old != null && !(old is int)) return false;
                    _backup.Add(new BackupItem
                    {
                        Root = rootTag,
                        KeyPath = path,
                        ValueName = name,
                        Existed = old is int,
                        Value = old is int ? (int)old : 0,
                        IsString = false,
                        KeyCreated = created
                    });
                    key.SetValue(name, newVal, RegistryValueKind.DWord);
                    return true;
                }
            }
            catch { return false; }
        }

        internal static bool CleanupStaleQuicDisabledPolicy(RegistryKey root, string path)
        {
            try
            {
                using (var key = root.OpenSubKey(path, true))
                {
                    if (key == null) return false;
                    object val = key.GetValue("QuicAllowed");
                    if (val is int && (int)val == 0)
                    {
                        key.DeleteValue("QuicAllowed", false);
                        return true;
                    }
                    return false;
                }
            }
            catch { return false; }
        }

        internal static bool CleanupStaleSystemProxyModePolicy(RegistryKey root, string path)
        {
            try
            {
                using (var key = root.OpenSubKey(path, true))
                {
                    if (key == null) return false;
                    object val = key.GetValue("ProxyMode");
                    if (val is string && string.Equals((string)val, "system", StringComparison.OrdinalIgnoreCase))
                    {
                        key.DeleteValue("ProxyMode", false);
                        return true;
                    }
                    return false;
                }
            }
            catch { return false; }
        }

        internal bool SaveAndSetPolicyString(RegistryKey root, string rootTag, string path, string name, string newVal)
        {
            try
            {
                bool created = false;
                RegistryKey key = root.OpenSubKey(path, true);
                if (key == null)
                {
                    key = root.CreateSubKey(path);
                    created = key != null;
                }
                if (key == null) return false;
                using (key)
                {
                    object old = key.GetValue(name);
                    if (old != null && !(old is string)) return false;
                    _backup.Add(new BackupItem
                    {
                        Root = rootTag,
                        KeyPath = path,
                        ValueName = name,
                        Existed = old is string,
                        StrValue = old is string ? (string)old : "",
                        IsString = true,
                        KeyCreated = created
                    });
                    key.SetValue(name, newVal ?? "", RegistryValueKind.String);
                    return true;
                }
            }
            catch { return false; }
        }

        internal void RestoreRegistryItems()
        {
            for (int i = _backup.Count - 1; i >= 0; i--)
            {
                BackupItem item = _backup[i];
                try
                {
                    RegistryKey root = string.Equals(item.Root, "HKCU", StringComparison.OrdinalIgnoreCase)
                        ? Registry.CurrentUser
                        : Registry.LocalMachine;
                    using (var key = root.OpenSubKey(item.KeyPath, true))
                    {
                        if (key == null) continue;
                        if (item.Existed)
                        {
                            if (item.IsString) key.SetValue(item.ValueName, item.StrValue ?? "", RegistryValueKind.String);
                            else key.SetValue(item.ValueName, item.Value, RegistryValueKind.DWord);
                        }
                        else
                        {
                            key.DeleteValue(item.ValueName, false);
                        }
                    }
                    if (item.KeyCreated)
                    {
                        using (var check = root.OpenSubKey(item.KeyPath, false))
                        {
                            if (check != null && check.ValueCount == 0 && check.SubKeyCount == 0)
                            {
                                check.Close();
                                root.DeleteSubKey(item.KeyPath, false);
                            }
                        }
                    }
                }
                catch { }
            }
        }

        internal string SerializeBackupJson()
        {
            var sb = new StringBuilder(512);
            sb.Append('[');
            for (int i = 0; i < _backup.Count; i++)
            {
                if (i > 0) sb.Append(',');
                var b = _backup[i];
                sb.Append("{\"r\":\"").Append(JsonLite.Escape(b.Root ?? "HKLM"))
                  .Append("\",\"k\":\"").Append(JsonLite.Escape(b.KeyPath ?? ""))
                  .Append("\",\"n\":\"").Append(JsonLite.Escape(b.ValueName ?? ""))
                  .Append("\",\"e\":").Append(b.Existed ? "true" : "false")
                  .Append(",\"v\":").Append(b.Value)
                  .Append(",\"s\":").Append(b.IsString ? "true" : "false")
                  .Append(",\"sv\":\"").Append(JsonLite.Escape(b.StrValue ?? ""))
                  .Append("\",\"c\":").Append(b.KeyCreated ? "true" : "false").Append('}');
            }
            sb.Append(']');
            return sb.ToString();
        }

        internal void LoadBackupFromJson(string text)
        {
            _backup.Clear();
            if (string.IsNullOrEmpty(text)) return;
            var objRx = new Regex("\\{[^{}]*\\}");
            var kRx = new Regex("\"k\":\"(?<v>(?:\\\\.|[^\"])*)\"");
            var nRx = new Regex("\"n\":\"(?<v>(?:\\\\.|[^\"])*)\"");
            var rRx = new Regex("\"r\":\"(?<v>(?:\\\\.|[^\"])*)\"");
            var svRx = new Regex("\"sv\":\"(?<v>(?:\\\\.|[^\"])*)\"");
            var eRx = new Regex("\"e\":(?<v>true|false)");
            var sRx = new Regex("\"s\":(?<v>true|false)");
            var cRx = new Regex("\"c\":(?<v>true|false)");
            var vRx = new Regex("\"v\":(?<v>-?\\d+)");

            foreach (Match om in objRx.Matches(text))
            {
                string obj = om.Value;
                Match km = kRx.Match(obj);
                Match nm = nRx.Match(obj);
                if (!km.Success || !nm.Success) continue;
                Match em = eRx.Match(obj);
                Match vm = vRx.Match(obj);
                Match rm = rRx.Match(obj);
                Match sm = sRx.Match(obj);
                Match svm = svRx.Match(obj);
                Match cm = cRx.Match(obj);

                int val = 0;
                if (vm.Success) int.TryParse(vm.Groups["v"].Value, out val);
                _backup.Add(new BackupItem
                {
                    Root = rm.Success ? UnescapeJson(rm.Groups["v"].Value) : "HKLM",
                    KeyPath = UnescapeJson(km.Groups["v"].Value),
                    ValueName = UnescapeJson(nm.Groups["v"].Value),
                    Existed = em.Success && em.Groups["v"].Value == "true",
                    Value = val,
                    IsString = sm.Success && sm.Groups["v"].Value == "true",
                    StrValue = svm.Success ? UnescapeJson(svm.Groups["v"].Value) : "",
                    KeyCreated = cm.Success && cm.Groups["v"].Value == "true"
                });
            }
        }

        private static string UnescapeJson(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\\"", "\"").Replace("\\\\", "\\");
        }

        private void PersistBackup()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(BackupPath));
                File.WriteAllText(BackupPath, SerializeBackupJson(), Encoding.UTF8);
            }
            catch { }
        }

        private void LoadBackup()
        {
            LoadBackupFromJson(File.ReadAllText(BackupPath, Encoding.UTF8));
        }

        internal void ClearBackupForTest()
        {
            _backup.Clear();
        }

        public static bool DetectRunningBrowserStartedBefore(DateTime cutoffUtc, out string browserNames)
        {
            browserNames = "";
            string[][] targets =
            {
                new[] { "browser", "Yandex Browser" },
                new[] { "chrome", "Chrome" },
                new[] { "msedge", "Edge" }
            };

            var matched = new List<string>(3);
            for (int i = 0; i < targets.Length; i++)
            {
                Process[] procs = null;
                try
                {
                    procs = Process.GetProcessesByName(targets[i][0]);
                    if (procs == null || procs.Length == 0) continue;
                    bool startedBefore = false;
                    for (int p = 0; p < procs.Length; p++)
                    {
                        Process proc = procs[p];
                        if (proc == null) continue;
                        try
                        {
                            if (!startedBefore && proc.StartTime.ToUniversalTime() < cutoffUtc)
                                startedBefore = true;
                        }
                        catch { }
                    }
                    if (startedBefore)
                        matched.Add(targets[i][1]);
                }
                catch { }
                finally
                {
                    if (procs != null)
                    {
                        for (int p = 0; p < procs.Length; p++)
                        {
                            try { if (procs[p] != null) procs[p].Dispose(); } catch { }
                        }
                    }
                }
            }

            if (matched.Count == 0) return false;
            browserNames = string.Join(", ", matched.ToArray());
            return true;
        }

        public static string CleanStaleBrowserYouTubeCache(out int filesRemoved, out int browsersRunningLocked)
        {
            filesRemoved = 0;
            browsersRunningLocked = 0;
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(local)) return "Каталог профиля не найден";

            string[][] targets =
            {
                new[] { "YandexBrowser", @"Yandex\YandexBrowser\User Data\Default\Service Worker\ScriptCache", "browser" },
                new[] { "Chrome", @"Google\Chrome\User Data\Default\Service Worker\ScriptCache", "chrome" },
                new[] { "Edge", @"Microsoft\Edge\User Data\Default\Service Worker\ScriptCache", "msedge" }
            };

            var lockedNames = new List<string>();
            for (int i = 0; i < targets.Length; i++)
            {
                string dir = Path.Combine(local, targets[i][1]);
                if (!Directory.Exists(dir)) continue;

                bool running = false;
                try
                {
                    Process[] procs = Process.GetProcessesByName(targets[i][2]);
                    running = procs != null && procs.Length > 0;
                    if (procs != null)
                        for (int p = 0; p < procs.Length; p++) try { procs[p].Dispose(); } catch { }
                }
                catch { }

                if (running)
                {
                    browsersRunningLocked++;
                    lockedNames.Add(targets[i][0]);
                    continue;
                }

                try
                {
                    foreach (string file in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
                    {
                        try { File.Delete(file); filesRemoved++; } catch { }
                    }
                }
                catch { }
            }

            if (filesRemoved > 0 && browsersRunningLocked > 0)
                return string.Format("Очищено файлов SW: {0}; закройте {1} для полной очистки", filesRemoved, string.Join(", ", lockedNames));
            if (filesRemoved > 0)
                return "Очищено файлов ServiceWorker ScriptCache: " + filesRemoved;
            if (browsersRunningLocked > 0)
                return "Закройте " + string.Join(", ", lockedNames) + " для очистки кэша ServiceWorker YouTube";
            return "Устаревший кэш ServiceWorker не найден";
        }

        private static bool[] CheckServicesRunning(string[] names)
        {
            var results = new bool[names != null ? names.Length : 0];
            if (names == null || names.Length == 0) return results;
            IntPtr scm = IntPtr.Zero;
            try
            {
                scm = OpenSCManagerW(null, null, 0x0001u);
                if (scm == IntPtr.Zero) return results;
                for (int i = 0; i < names.Length; i++)
                {
                    IntPtr svc = IntPtr.Zero;
                    try
                    {
                        svc = OpenServiceW(scm, names[i], 0x0004u);
                        if (svc == IntPtr.Zero) continue;
                        SERVICE_STATUS st;
                        results[i] = QueryServiceStatus(svc, out st) && st.dwCurrentState == 4u;
                    }
                    catch { }
                    finally
                    {
                        if (svc != IntPtr.Zero) try { CloseServiceHandle(svc); } catch { }
                    }
                }
            }
            catch { }
            finally
            {
                if (scm != IntPtr.Zero) try { CloseServiceHandle(scm); } catch { }
            }
            return results;
        }

        private sealed class ExtScanCacheEntry
        {
            public long LastWriteTicks;
            public long Length;
            public List<string> Results;
        }

        private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, ExtScanCacheEntry> _extScanCache =
            new System.Collections.Concurrent.ConcurrentDictionary<string, ExtScanCacheEntry>(StringComparer.OrdinalIgnoreCase);

        private static bool IsServiceInstalled(string name)
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name, false))
                {
                    if (k == null) return false;
                    object start = k.GetValue("Start");
                    return start is int && (int)start >= 0 && (int)start <= 3;
                }
            }
            catch { return false; }
        }

        private static readonly string[] VpnExtNameKeywords =
        {
            "vpn", "proxy", "browsec", "urban", "bunny", "unblock", "обход", "1vpn", "veepn", "planet", "hotspot"
        };

        private static readonly Regex ExtModeRx = new Regex("\"proxy\"\\s*:\\s*\\{[^{}]*\"mode\"\\s*:\\s*\"(?<m>[^\"]+)\"", RegexOptions.IgnoreCase);
        private static readonly Regex ExtManifestNameRx = new Regex("\"manifest\"\\s*:\\s*\\{[^{}]*\"name\"\\s*:\\s*\"(?<n>[^\"]+)\"", RegexOptions.IgnoreCase);
        private static readonly Regex ExtFallbackNameRx = new Regex("\"name\"\\s*:\\s*\"(?<n>[^\"]+)\"", RegexOptions.IgnoreCase);
        private static readonly Regex ExtDisableReasonsNonEmptyRx = new Regex("\"disable_reasons\"\\s*:\\s*\\[\\s*\\d+", RegexOptions.IgnoreCase);
        private static readonly Regex ExtPermissionsRx = new Regex("\"permissions\"\\s*:\\s*\\[(?<p>[^\\]]*)\\]", RegexOptions.IgnoreCase);

        internal static List<string> ParseBrowserVpnExtensionsFromJsonForTest(string browserName, string json)
        {
            var results = new List<string>();
            if (!string.IsNullOrEmpty(json))
                InspectBrowserProxyExtensions(browserName, json, ExtModeRx, ExtManifestNameRx, ExtFallbackNameRx, results);
            return results;
        }

        private static void ScanActiveBrowserVpnExtensions(List<string> results, HashSet<string> runningProcs)
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(local)) return;
            string[][] browsers =
            {
                new[] { "Chrome", @"Google\Chrome\User Data\Default\Secure Preferences", "chrome" },
                new[] { "Edge", @"Microsoft\Edge\User Data\Default\Secure Preferences", "msedge" },
                new[] { "Yandex", @"Yandex\YandexBrowser\User Data\Default\Secure Preferences", "browser" },
                new[] { "Brave", @"BraveSoftware\Brave-Browser\User Data\Default\Secure Preferences", "brave" }
            };

            for (int i = 0; i < browsers.Length; i++)
            {
                if (!runningProcs.Contains(browsers[i][2])) continue;
                string path = Path.Combine(local, browsers[i][1]);
                if (!File.Exists(path)) continue;
                try
                {
                    var fi = new FileInfo(path);
                    if (!fi.Exists || fi.Length > 8 * 1024 * 1024) continue;
                    long mtime = fi.LastWriteTimeUtc.Ticks;
                    long flen = fi.Length;
                    ExtScanCacheEntry cached;
                    if (_extScanCache.TryGetValue(path, out cached) && cached != null &&
                        cached.LastWriteTicks == mtime && cached.Length == flen)
                    {
                        for (int k = 0; k < cached.Results.Count; k++)
                            if (!results.Contains(cached.Results[k])) results.Add(cached.Results[k]);
                        continue;
                    }
                    var localFound = new List<string>();
                    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        if (fs.Length > 8 * 1024 * 1024) continue;
                        using (var sr = new StreamReader(fs, Encoding.UTF8))
                        {
                            string txt = sr.ReadToEnd();
                            InspectBrowserProxyExtensions(browsers[i][0], txt, ExtModeRx, ExtManifestNameRx, ExtFallbackNameRx, localFound);
                        }
                    }
                    _extScanCache[path] = new ExtScanCacheEntry { LastWriteTicks = mtime, Length = flen, Results = localFound };
                    for (int k = 0; k < localFound.Count; k++)
                        if (!results.Contains(localFound[k])) results.Add(localFound[k]);
                }
                catch { }
            }
        }

        private static bool IsActiveBrowserProxyMode(string mode)
        {
            if (string.IsNullOrEmpty(mode)) return false;
            return mode.Equals("fixed_servers", StringComparison.OrdinalIgnoreCase) ||
                   mode.Equals("pac_script", StringComparison.OrdinalIgnoreCase) ||
                   mode.Equals("auto_detect", StringComparison.OrdinalIgnoreCase);
        }

        private static void InspectBrowserProxyExtensions(
            string browserName, string json, Regex modeRx, Regex manifestNameRx, Regex fallbackNameRx, List<string> results)
        {
            int settingsStart = FindSettingsObjectStart(json);
            if (settingsStart < 0) return;
            int settingsEnd = FindMatchingBrace(json, settingsStart);
            if (settingsEnd <= settingsStart) return;

            var foundLabels = new List<string>(6);
            var holdsProxyFlags = new List<bool>(6);
            int pos = settingsStart + 1;
            while (pos < settingsEnd)
            {
                int objStart = json.IndexOf('{', pos);
                if (objStart < 0 || objStart >= settingsEnd) break;
                int objEnd = FindMatchingBrace(json, objStart);
                if (objEnd <= objStart || objEnd > settingsEnd) break;

                int sliceLen = objEnd - objStart + 1;
                string extObj = json.Substring(objStart, sliceLen);

                bool isDisabled = ExtDisableReasonsNonEmptyRx.IsMatch(extObj) ||
                                  Regex.IsMatch(extObj, "\"state\"\\s*:\\s*0\\b");
                bool holdsProxyPref = false;
                if (!isDisabled && extObj.IndexOf("\"preferences\"", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    MatchCollection prefMatches = ExtModeRx.Matches(extObj);
                    for (int mIdx = 0; mIdx < prefMatches.Count; mIdx++)
                    {
                        if (IsActiveBrowserProxyMode(prefMatches[mIdx].Groups["m"].Value))
                        {
                            holdsProxyPref = true;
                            break;
                        }
                    }
                }

                bool added = false;
                if (!isDisabled && extObj.IndexOf("\"proxy\"", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Match mm = modeRx.Match(extObj);
                    if (mm.Success)
                    {
                        string mode = mm.Groups["m"].Value;
                        if (IsActiveBrowserProxyMode(mode) ||
                            (!mode.Equals("direct", StringComparison.OrdinalIgnoreCase) &&
                             !mode.Equals("system", StringComparison.OrdinalIgnoreCase)))
                        {
                            string extName = ExtractExtName(extObj, manifestNameRx, fallbackNameRx);
                            string label = browserName + ": " +
                                (!string.IsNullOrWhiteSpace(extName) ? extName : ("proxy:" + mode));
                            if (!foundLabels.Contains(label))
                            {
                                foundLabels.Add(label);
                                holdsProxyFlags.Add(holdsProxyPref);
                            }
                            added = true;
                        }
                    }
                }

                // Also catch enabled VPN/proxy extensions in Yandex/Chrome/Edge with empty/absent disable_reasons
                // and proxy/webRequest permissions even when no static proxy.mode block is persisted.
                if (!added && !isDisabled)
                {
                    string extName = ExtractExtName(extObj, manifestNameRx, fallbackNameRx);
                    if (!string.IsNullOrWhiteSpace(extName))
                    {
                        string lowerName = extName.ToLowerInvariant();
                        bool nameIsVpn = false;
                        for (int k = 0; k < VpnExtNameKeywords.Length; k++)
                        {
                            if (lowerName.Contains(VpnExtNameKeywords[k])) { nameIsVpn = true; break; }
                        }
                        if (nameIsVpn)
                        {
                            Match pm = ExtPermissionsRx.Match(extObj);
                            if (pm.Success)
                            {
                                string perms = pm.Groups["p"].Value;
                                if (perms.IndexOf("\"proxy\"", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    perms.IndexOf("\"webRequest\"", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    string label = browserName + ": " + extName;
                                    if (!foundLabels.Contains(label))
                                    {
                                        foundLabels.Add(label);
                                        holdsProxyFlags.Add(holdsProxyPref);
                                    }
                                }
                            }
                        }
                    }
                }
                pos = objEnd + 1;
            }

            bool hasConflict = foundLabels.Count >= 2;
            for (int i = 0; i < foundLabels.Count; i++)
            {
                string lbl = (hasConflict && holdsProxyFlags[i])
                    ? (foundLabels[i] + " [держит прокси]")
                    : foundLabels[i];
                if (!results.Contains(lbl)) results.Add(lbl);
            }
        }

        private static string ExtractExtName(string extObj, Regex manifestNameRx, Regex fallbackNameRx)
        {
            Match nm = manifestNameRx.Match(extObj);
            if (nm.Success) return nm.Groups["n"].Value;
            Match fn = fallbackNameRx.Match(extObj);
            return fn.Success ? fn.Groups["n"].Value : "";
        }

        private static int FindSettingsObjectStart(string json)
        {
            int extIdx = json.IndexOf("\"extensions\"", StringComparison.Ordinal);
            if (extIdx < 0) return -1;
            int setIdx = json.IndexOf("\"settings\"", extIdx, StringComparison.Ordinal);
            if (setIdx < 0) return -1;
            return json.IndexOf('{', setIdx);
        }

        private static int FindMatchingBrace(string json, int openIdx)
        {
            int depth = 0;
            bool inStr = false;
            for (int i = openIdx; i < json.Length; i++)
            {
                char c = json[i];
                if (inStr)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"') inStr = false;
                    continue;
                }
                if (c == '"') { inStr = true; continue; }
                if (c == '{') depth++;
                else if (c == '}')
                {
                    depth--;
                    if (depth == 0) return i;
                }
            }
            return -1;
        }
    }
}
