using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace NetPulse.Bypass
{
    /// <summary>
    /// One-Click Windows System Proxy Toggle & Crash-Safe Auto-Restore.
    /// Configures HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings and notifies
    /// wininet.dll via InternetSetOptionW (INTERNET_OPTION_SETTINGS_CHANGED + INTERNET_OPTION_REFRESH)
    /// so Chrome, Edge, Yandex Browser, Discord, and Windows apps pick it up immediately.
    /// </summary>
    public static class SystemProxyManager
    {
        private const string InternetSettingsKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private const string GuardKeyPath = @"Software\NetPulse";
        private const string LegacyGuardKeyPath = @"Software\NetPulseBypass";

        internal static string InternetSettingsKeyPathOverrideForTest;
        internal static string GuardKeyPathOverrideForTest;

        private static string ActiveInternetSettingsKeyPath =>
            string.IsNullOrEmpty(InternetSettingsKeyPathOverrideForTest) ? InternetSettingsKeyPath : InternetSettingsKeyPathOverrideForTest;

        private static string ActiveGuardKeyPath =>
            string.IsNullOrEmpty(GuardKeyPathOverrideForTest) ? GuardKeyPath : GuardKeyPathOverrideForTest;

        private static bool IsSelfTestRegistryOverrideActive =>
            !string.IsNullOrEmpty(InternetSettingsKeyPathOverrideForTest) || !string.IsNullOrEmpty(GuardKeyPathOverrideForTest);

        private static bool IsStaleSelfTestProxySentinel(string autoConfigUrl, string proxyOverride)
        {
            if (IsSelfTestRegistryOverrideActive) return false;
            return string.Equals(autoConfigUrl, "http://127.0.0.1:7890/clash.pac", StringComparison.OrdinalIgnoreCase) &&
                   string.Equals(proxyOverride, "*.corp.internal;<local>", StringComparison.OrdinalIgnoreCase);
        }

        private const int INTERNET_OPTION_REFRESH = 37;
        private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        private const int INTERNET_OPTION_PROXY_SETTINGS_CHANGED = 95;
        private const uint WM_SETTINGCHANGE = 0x001A;
        private static readonly IntPtr HWND_BROADCAST = new IntPtr(0xFFFF);

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool InternetSetOptionW(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SendNotifyMessageW(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam);

        private static readonly object SyncLock = new object();
        private static bool _isEnabledByUs;

        private static bool IsProcessAlive(int pid)
        {
            if (pid <= 0) return false;
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    return !p.HasExited;
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool IsSystemProxyEnabledByUs
        {
            get
            {
                lock (SyncLock)
                {
                    return _isEnabledByUs;
                }
            }
        }

        /// <summary>
        /// Called at application startup: if a previous session crashed while System Proxy was active
        /// (or left ProxyServer pointing to 127.0.0.1:10809 / 127.0.0.1:10808), restores ProxyEnable=0
        /// and refreshes wininet.dll immediately so the user's internet is never stranded.
        /// </summary>
        public static bool RecoverIfCrashed(int httpPort = BypassProxyEngine.DefaultHttpPort)
        {
            lock (SyncLock)
            {
                try
                {
                    bool wasManaged = false;
                    int savedHttpPort = httpPort;
                    int ownerPid = 0;
                    using (RegistryKey guardKey = Registry.CurrentUser.OpenSubKey(ActiveGuardKeyPath, false))
                    {
                        if (guardKey != null)
                        {
                            int active = Convert.ToInt32(guardKey.GetValue("ManagedActive", 0));
                            wasManaged = (active == 1);
                            int p = Convert.ToInt32(guardKey.GetValue("ManagedHttpPort", httpPort));
                            if (p > 0 && p <= 65535) savedHttpPort = p;
                            try { ownerPid = Convert.ToInt32(guardKey.GetValue("ManagedOwnerPid", 0)); } catch { ownerPid = 0; }
                        }
                    }

                    // Never wipe system proxy if a live NetPulse owner process holds it
                    int currentPid = Process.GetCurrentProcess().Id;
                    if (wasManaged && ownerPid > 0 && ownerPid != currentPid && IsProcessAlive(ownerPid))
                    {
                        return false;
                    }

                    using (RegistryKey inetKey = Registry.CurrentUser.OpenSubKey(ActiveInternetSettingsKeyPath, true))
                    {
                        if (inetKey == null) return false;
                        int proxyEnable = Convert.ToInt32(inetKey.GetValue("ProxyEnable", 0));
                        string proxyServer = Convert.ToString(inetKey.GetValue("ProxyServer", "")) ?? "";
                        string proxyOverride = Convert.ToString(inetKey.GetValue("ProxyOverride", "")) ?? "";
                        string autoConfigUrl = Convert.ToString(inetKey.GetValue("AutoConfigURL", "")) ?? "";

                        bool pointsToLocalBypass =
                            proxyServer.Contains("127.0.0.1:" + httpPort) ||
                            proxyServer.Contains("127.0.0.1:" + savedHttpPort) ||
                            proxyServer.Contains("127.0.0.1:10809") ||
                            proxyServer.Contains("127.0.0.1:10808") ||
                            autoConfigUrl.Contains("127.0.0.1:" + httpPort) ||
                            autoConfigUrl.Contains("127.0.0.1:" + savedHttpPort) ||
                            autoConfigUrl.Contains("127.0.0.1:10809") ||
                            autoConfigUrl.Contains("127.0.0.1:10808") ||
                            IsStaleSelfTestProxySentinel(autoConfigUrl, proxyOverride) ||
                            (autoConfigUrl.StartsWith("http://127.0.0.1:", StringComparison.OrdinalIgnoreCase) &&
                             autoConfigUrl.EndsWith("/proxy.pac", StringComparison.OrdinalIgnoreCase));

                        if (wasManaged || ((proxyEnable == 1 || !string.IsNullOrEmpty(autoConfigUrl)) && pointsToLocalBypass))
                        {
                            RestoreCleanStateInternal(inetKey);
                            RefreshWinInet();
                            return true;
                        }
                    }
                }
                catch { }
                return false;
            }
        }

        public const string DefaultProxyOverride =
            "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;" +
            "172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;" +
            "192.168.*;169.254.*;100.64.*;100.65.*;100.66.*;100.67.*;100.68.*;100.69.*;100.70.*;100.71.*;" +
            "100.72.*;100.73.*;100.74.*;100.75.*;100.76.*;100.77.*;100.78.*;100.79.*;100.80.*;100.81.*;" +
            "100.82.*;100.83.*;100.84.*;100.85.*;100.86.*;100.87.*;100.88.*;100.89.*;100.90.*;100.91.*;" +
            "100.92.*;100.93.*;100.94.*;100.95.*;100.96.*;100.97.*;100.98.*;100.99.*;100.100.*;100.101.*;" +
            "100.102.*;100.103.*;100.104.*;100.105.*;100.106.*;100.107.*;100.108.*;100.109.*;100.110.*;" +
            "100.111.*;100.112.*;100.113.*;100.114.*;100.115.*;100.116.*;100.117.*;100.118.*;100.119.*;" +
            "100.120.*;100.121.*;100.122.*;100.123.*;100.124.*;100.125.*;100.126.*;100.127.*;" +
            "*.ru;*.xn--p1ai;*.su;*.by;*.kz;*.local;" +
            "*.yandex.*;*.yandex.net;*.vk.com;*.userapi.com;*.vkuseraudio.net;*.vkuservideo.net;" +
            "*.ozon.ru;*.wb.ru;*.sberbank.ru;*.gosuslugi.ru;*.mail.ru;*.dzen.ru;*.avito.ru;*.kinopoisk.ru;" +
            "[::1];[fe80::*];[fc00::*];[fd00::*];" +
            "*.steampowered.com;*.steamcommunity.com;*.steamcontent.com;*.steamstatic.com;*.steamserver.net;*.steamgames.com;*.valvesoftware.com;" +
            "*.epicgames.com;*.epicgames.dev;*.epic.gm;*.fortnite.com;*.unrealengine.com;*.easyanticheat.net;*.easy.ac;*.eac-cdn.com;" +
            "*.bhvrdbd.com;*.bhvrinteractive.com;*.deadbydaylight.com;" +
            "*.amazonaws.com;*.cloudfront.net;*.akamaized.net;*.akamaihd.net;*.fastly.net;*.azureedge.net;" +
            "*.vivox.com;*.playfabapi.com;*.playfab.com;*.multiplay.com;*.hathora.dev;*.edgegap.com;" +
            "*.photonengine.com;*.photoncloud.com;*.roblox.com;*.rbxcdn.com;*.parsec.app;" +
            "*.battleye.com;*.riotgames.com;*.riotcdn.net;*.xboxlive.com;*.playstation.net;" +
            "*.rockstargames.com;*.ubisoft.com;*.ea.com;*.blizzard.com;*.battle.net;" +
            "198.18.*;198.19.*;25.*;26.*;" +
            "<local>";

        /// <summary>
        /// Enables Windows System Proxy (with Smart PAC AutoConfigURL + game/private overrides) and notifies wininet.dll.
        /// </summary>
        public static bool EnableSystemProxy(int httpPort = BypassProxyEngine.DefaultHttpPort)
        {
            return EnableSystemProxy(httpPort, true);
        }

        /// <summary>
        /// Enables Smart PAC (ProxyEnable=0 + AutoConfigURL=/proxy.pac so libcurl/UE5/EOS games keep direct GeoDNS)
        /// or fallback full-system HTTP proxy (ProxyEnable=1 + ProxyServer=127.0.0.1:httpPort when useSmartPac is false).
        /// </summary>
        public static bool EnableSystemProxy(int httpPort, bool useSmartPac)
        {
            lock (SyncLock)
            {
                try
                {
                    string ourServer = "127.0.0.1:" + httpPort;
                    string ourOverride = DefaultProxyOverride;
                    string ourPacUrl = "http://127.0.0.1:" + httpPort + "/proxy.pac";

                    using (RegistryKey inetKey = Registry.CurrentUser.CreateSubKey(ActiveInternetSettingsKeyPath))
                    {
                        if (inetKey == null) return false;

                        int prevEnable = Convert.ToInt32(inetKey.GetValue("ProxyEnable", 0));
                        string prevServer = Convert.ToString(inetKey.GetValue("ProxyServer", "")) ?? "";
                        string prevOverride = Convert.ToString(inetKey.GetValue("ProxyOverride", "")) ?? "";
                        string prevAutoConfig = Convert.ToString(inetKey.GetValue("AutoConfigURL", "")) ?? "";

                        // Save previous user settings only when transitioning from unmanaged state
                        using (RegistryKey guardKey = Registry.CurrentUser.CreateSubKey(ActiveGuardKeyPath))
                        {
                            if (guardKey != null)
                            {
                                int alreadyManaged = Convert.ToInt32(guardKey.GetValue("ManagedActive", 0));
                                if (alreadyManaged == 0)
                                {
                                    bool isStaleTestSentinel = IsStaleSelfTestProxySentinel(prevAutoConfig, prevOverride);
                                    bool prevOverrideWasOurs = string.Equals(prevOverride, ourOverride, StringComparison.OrdinalIgnoreCase) ||
                                                               prevOverride.Contains("bhvrdbd.com") ||
                                                               isStaleTestSentinel;
                                    bool isOurs = prevServer.Contains("127.0.0.1:" + httpPort) ||
                                                  prevServer.Contains("127.0.0.1:10809") ||
                                                  prevServer.Contains("127.0.0.1:10808") ||
                                                  prevAutoConfig.Contains("127.0.0.1:" + httpPort) ||
                                                  prevAutoConfig.Contains("127.0.0.1:10809") ||
                                                  prevAutoConfig.Contains("127.0.0.1:10808") ||
                                                  isStaleTestSentinel;
                                    guardKey.SetValue("ManagedActive", 1, RegistryValueKind.DWord);
                                    guardKey.SetValue("ManagedHttpPort", httpPort, RegistryValueKind.DWord);
                                    guardKey.SetValue("ManagedOwnerPid", Process.GetCurrentProcess().Id, RegistryValueKind.DWord);
                                    guardKey.SetValue("PrevProxyEnable", isOurs ? 0 : prevEnable, RegistryValueKind.DWord);
                                    guardKey.SetValue("PrevProxyServer", isOurs ? "" : prevServer, RegistryValueKind.String);
                                    guardKey.SetValue("PrevProxyOverride", (isOurs || prevOverrideWasOurs) ? "" : prevOverride, RegistryValueKind.String);
                                    guardKey.SetValue("PrevAutoConfigURL", isOurs ? "" : prevAutoConfig, RegistryValueKind.String);
                                }
                                else
                                {
                                    guardKey.SetValue("ManagedHttpPort", httpPort, RegistryValueKind.DWord);
                                    guardKey.SetValue("ManagedOwnerPid", Process.GetCurrentProcess().Id, RegistryValueKind.DWord);
                                }
                            }
                        }

                        inetKey.SetValue("ProxyOverride", ourOverride, RegistryValueKind.String);
                        if (useSmartPac)
                        {
                            // Keep ProxyEnable=0 & delete ProxyServer so UE5/libcurl/EOS games ignore proxy and use regional GeoDNS,
                            // while Windows/Chrome/Edge/Discord still apply AutoConfigURL (/proxy.pac).
                            inetKey.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                            try { inetKey.DeleteValue("ProxyServer", false); } catch { }
                            inetKey.SetValue("AutoConfigURL", ourPacUrl, RegistryValueKind.String);
                        }
                        else
                        {
                            inetKey.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                            inetKey.SetValue("ProxyServer", ourServer, RegistryValueKind.String);
                            try { inetKey.DeleteValue("AutoConfigURL", false); } catch { }
                        }
                    }

                    _isEnabledByUs = true;
                    RefreshWinInet();
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }

        /// <summary>
        /// Disables Windows System Proxy (restores ProxyEnable=0) and refreshes wininet.dll immediately.
        /// Safe to call multiple times on exit, button click, or crash handler.
        /// </summary>
        public static bool DisableSystemProxy()
        {
            lock (SyncLock)
            {
                try
                {
                    bool needsRestore = _isEnabledByUs;
                    if (!needsRestore)
                    {
                        using (RegistryKey guardKey = Registry.CurrentUser.OpenSubKey(ActiveGuardKeyPath, false))
                        {
                            if (guardKey != null)
                            {
                                int active = Convert.ToInt32(guardKey.GetValue("ManagedActive", 0));
                                int ownerPid = 0;
                                try { ownerPid = Convert.ToInt32(guardKey.GetValue("ManagedOwnerPid", 0)); } catch { ownerPid = 0; }
                                int currentPid = Process.GetCurrentProcess().Id;
                                if (active == 1 && ownerPid > 0 && ownerPid != currentPid && IsProcessAlive(ownerPid))
                                {
                                    // Another live NetPulse instance owns the active system proxy — do not wipe it
                                    return true;
                                }
                                if (active == 1) needsRestore = true;
                            }
                        }
                    }

                    using (RegistryKey inetKey = Registry.CurrentUser.OpenSubKey(ActiveInternetSettingsKeyPath, true))
                    {
                        if (inetKey != null)
                        {
                            if (!needsRestore)
                            {
                                string curSrv = Convert.ToString(inetKey.GetValue("ProxyServer", "")) ?? "";
                                string curPac = Convert.ToString(inetKey.GetValue("AutoConfigURL", "")) ?? "";
                                string curOvr = Convert.ToString(inetKey.GetValue("ProxyOverride", "")) ?? "";
                                if (curSrv.Contains("127.0.0.1:10809") || curSrv.Contains("127.0.0.1:10808") ||
                                    curPac.Contains("127.0.0.1:10809") || curPac.Contains("127.0.0.1:10808") ||
                                    IsStaleSelfTestProxySentinel(curPac, curOvr))
                                {
                                    needsRestore = true;
                                }
                            }
                            if (!needsRestore)
                            {
                                // Proxy was never enabled by NetPulse — skip WM_SETTINGCHANGE broadcast so WSL2/desktop never receive spurious proxy notices
                                _isEnabledByUs = false;
                                return true;
                            }
                            RestoreCleanStateInternal(inetKey);
                        }
                    }

                    _isEnabledByUs = false;
                    RefreshWinInet();
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }

        private static void RestoreCleanStateInternal(RegistryKey inetKey)
        {
            int restoreEnable = 0;
            int managedHttpPort = 0;
            string restoreServer = "";
            string restoreOverride = "<local>";
            string restoreAutoConfig = "";

            try
            {
                using (RegistryKey guardKey = Registry.CurrentUser.CreateSubKey(ActiveGuardKeyPath))
                {
                    if (guardKey != null)
                    {
                        restoreEnable = Convert.ToInt32(guardKey.GetValue("PrevProxyEnable", 0));
                        try { managedHttpPort = Convert.ToInt32(guardKey.GetValue("ManagedHttpPort", 0)); } catch { managedHttpPort = 0; }
                        restoreServer = Convert.ToString(guardKey.GetValue("PrevProxyServer", "")) ?? "";
                        restoreOverride = Convert.ToString(guardKey.GetValue("PrevProxyOverride", "<local>")) ?? "<local>";
                        restoreAutoConfig = Convert.ToString(guardKey.GetValue("PrevAutoConfigURL", "")) ?? "";
                        if (IsStaleSelfTestProxySentinel(restoreAutoConfig, restoreOverride))
                        {
                            restoreAutoConfig = "";
                            restoreOverride = "";
                            guardKey.SetValue("PrevAutoConfigURL", "", RegistryValueKind.String);
                            guardKey.SetValue("PrevProxyOverride", "", RegistryValueKind.String);
                        }
                        guardKey.SetValue("ManagedActive", 0, RegistryValueKind.DWord);
                        guardKey.SetValue("ManagedOwnerPid", 0, RegistryValueKind.DWord);
                    }
                }
                if (!IsSelfTestRegistryOverrideActive)
                {
                    using (RegistryKey legacyGuard = Registry.CurrentUser.OpenSubKey(LegacyGuardKeyPath, true))
                    {
                        if (legacyGuard != null)
                        {
                            legacyGuard.SetValue("ManagedActive", 0, RegistryValueKind.DWord);
                            legacyGuard.SetValue("ManagedOwnerPid", 0, RegistryValueKind.DWord);
                        }
                    }
                }
            }
            catch { }

            // Never restore ProxyEnable=1 if the saved server was our own local port or empty
            if (string.IsNullOrWhiteSpace(restoreServer) ||
                restoreServer.Contains("127.0.0.1:10809") ||
                restoreServer.Contains("127.0.0.1:10808"))
            {
                restoreEnable = 0;
            }

            inetKey.SetValue("ProxyEnable", restoreEnable, RegistryValueKind.DWord);
            bool hasCustomPriorOverride = !string.IsNullOrWhiteSpace(restoreOverride) &&
                                          !string.Equals(restoreOverride, DefaultProxyOverride, StringComparison.OrdinalIgnoreCase) &&
                                          !restoreOverride.Contains("bhvrdbd.com");
            if (!string.IsNullOrWhiteSpace(restoreServer) && restoreEnable == 1)
            {
                inetKey.SetValue("ProxyServer", restoreServer, RegistryValueKind.String);
                inetKey.SetValue("ProxyOverride", string.IsNullOrWhiteSpace(restoreOverride) ? "<local>" : restoreOverride, RegistryValueKind.String);
            }
            else
            {
                try { inetKey.DeleteValue("ProxyServer", false); } catch { }
                if (hasCustomPriorOverride)
                    inetKey.SetValue("ProxyOverride", restoreOverride, RegistryValueKind.String);
                else
                    try { inetKey.DeleteValue("ProxyOverride", false); } catch { }
            }

            if (!string.IsNullOrWhiteSpace(restoreAutoConfig) &&
                !restoreAutoConfig.Contains("127.0.0.1:10809") &&
                !restoreAutoConfig.Contains("127.0.0.1:10808") &&
                (managedHttpPort <= 0 || !restoreAutoConfig.Contains("127.0.0.1:" + managedHttpPort + "/proxy.pac")))
            {
                inetKey.SetValue("AutoConfigURL", restoreAutoConfig, RegistryValueKind.String);
            }
            else
            {
                try { inetKey.DeleteValue("AutoConfigURL", false); } catch { }
            }
        }

        /// <summary>
        /// Reads current Windows Internet Settings state for diagnostics & self-tests.
        /// </summary>
        public static void ReadCurrentSettings(out int proxyEnable, out string proxyServer, out string proxyOverride)
        {
            string ignoredAutoConfig;
            ReadCurrentSettings(out proxyEnable, out proxyServer, out proxyOverride, out ignoredAutoConfig);
        }

        public static void ReadCurrentSettings(out int proxyEnable, out string proxyServer, out string proxyOverride, out string autoConfigUrl)
        {
            proxyEnable = 0;
            proxyServer = "";
            proxyOverride = "";
            autoConfigUrl = "";
            try
            {
                using (RegistryKey inetKey = Registry.CurrentUser.OpenSubKey(ActiveInternetSettingsKeyPath, false))
                {
                    if (inetKey != null)
                    {
                        proxyEnable = Convert.ToInt32(inetKey.GetValue("ProxyEnable", 0));
                        proxyServer = Convert.ToString(inetKey.GetValue("ProxyServer", "")) ?? "";
                        proxyOverride = Convert.ToString(inetKey.GetValue("ProxyOverride", "")) ?? "";
                        autoConfigUrl = Convert.ToString(inetKey.GetValue("AutoConfigURL", "")) ?? "";
                    }
                }
            }
            catch { }
        }

        public static void RefreshWinInet()
        {
            if (IsSelfTestRegistryOverrideActive) return;
            try
            {
                InternetSetOptionW(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                InternetSetOptionW(IntPtr.Zero, INTERNET_OPTION_PROXY_SETTINGS_CHANGED, IntPtr.Zero, 0);
                InternetSetOptionW(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
                SendNotifyMessageW(HWND_BROADCAST, WM_SETTINGCHANGE, UIntPtr.Zero, InternetSettingsKeyPath);
            }
            catch { }
        }
    }
}
