using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("NetPulse")]
[assembly: AssemblyDescription("NetPulse 3.1.0 — Dual-Marker Pure-L4 Universal Bypass (Fake-URG/OOB + Benign-TLS), Packet-1 Protection & Fast Telegram")]
[assembly: AssemblyConfiguration("")]
[assembly: AssemblyCompany("NetPulse")]
[assembly: AssemblyProduct("NetPulse")]
[assembly: AssemblyCopyright("Copyright © 2026 NetPulse")]
[assembly: AssemblyTrademark("")]
[assembly: AssemblyCulture("")]
[assembly: AssemblyVersion("3.1.0.0")]
[assembly: AssemblyFileVersion("3.1.0.0")]
[assembly: AssemblyInformationalVersion("3.1.0")]

namespace NetPulse.Bypass
{
    internal static class Program
    {
        private const int ATTACH_PARENT_PROCESS = -1;
        internal const string AppVersionString = NetPulseBuild.Version;
        internal const string SingleInstanceMutexName = @"Local\NetPulse_SingleInstance_Mutex";
        internal const string LegacyInstanceMutexName = @"Local\NetPulseBypass_SingleInstance_Mutex";
        internal const string ShowWindowEventName = @"Local\NetPulse_ShowWindow_Event";
        internal const string ShutdownForUpgradeEventName = @"Local\NetPulse_ShutdownForUpgrade_Event";
        internal const string LegacyShutdownEventName = @"Local\NetPulseBypass_ShutdownForUpgrade_Event";
        internal const string RunningStateRegistryPath = @"Software\NetPulse";

        private const uint WM_CLOSE = 0x0010;

        private static Mutex _singleInstanceMutex;
        private static volatile bool _ownsSingleInstanceMutex;
        private static EventWaitHandle _showWindowEvent;
        private static EventWaitHandle _shutdownForUpgradeEvent;
        private static readonly object StartupLogLock = new object();

        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder text, int count);

        public static string GetAppDataDirectory()
        {
            try
            {
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrWhiteSpace(localAppData))
                    return Path.Combine(localAppData, "NetPulse");
            }
            catch { }

            try
            {
                string commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (!string.IsNullOrWhiteSpace(commonAppData))
                    return Path.Combine(commonAppData, "NetPulse");
            }
            catch { }

            return Path.Combine(AppDomain.CurrentDomain.BaseDirectory ?? ".", "NetPulseData");
        }

        public static void ReleaseMutexForElevation()
        {
            ClearRunningInstanceMetadata();

            EventWaitHandle ev = Interlocked.Exchange(ref _showWindowEvent, null);
            if (ev != null)
            {
                try { ev.Set(); } catch { }
                try { ev.Dispose(); } catch { }
            }

            EventWaitHandle upgEv = Interlocked.Exchange(ref _shutdownForUpgradeEvent, null);
            if (upgEv != null)
            {
                try { upgEv.Dispose(); } catch { }
            }

            Mutex m = Interlocked.Exchange(ref _singleInstanceMutex, null);
            if (m != null)
            {
                if (_ownsSingleInstanceMutex)
                {
                    _ownsSingleInstanceMutex = false;
                    try { m.ReleaseMutex(); } catch { }
                }
                try { m.Dispose(); } catch { }
            }
        }

        private static void WriteRunningInstanceMetadata()
        {
            try
            {
                string exePath = GetCurrentExePathSafe();
                int pid = Process.GetCurrentProcess().Id;
                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(RunningStateRegistryPath))
                {
                    if (key != null)
                    {
                        key.SetValue("RunningVersion", AppVersionString, RegistryValueKind.String);
                        key.SetValue("RunningExePath", exePath ?? "", RegistryValueKind.String);
                        key.SetValue("RunningPid", pid, RegistryValueKind.DWord);
                    }
                }
            }
            catch { }
        }

        private static void ClearRunningInstanceMetadata()
        {
            try
            {
                int myPid = Process.GetCurrentProcess().Id;
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(RunningStateRegistryPath, true))
                {
                    if (key == null) return;
                    object pidVal = key.GetValue("RunningPid");
                    if (pidVal is int && (int)pidVal == myPid)
                    {
                        try { key.DeleteValue("RunningPid", false); } catch { }
                        try { key.DeleteValue("RunningVersion", false); } catch { }
                        try { key.DeleteValue("RunningExePath", false); } catch { }
                    }
                }
            }
            catch { }
        }

        private static string GetCurrentExePathSafe()
        {
            try
            {
                using (Process cur = Process.GetCurrentProcess())
                {
                    if (cur.MainModule != null && !string.IsNullOrEmpty(cur.MainModule.FileName))
                        return Path.GetFullPath(cur.MainModule.FileName);
                }
            }
            catch { }
            try { return Path.GetFullPath(Application.ExecutablePath); } catch { return ""; }
        }

        private static bool ShouldReplaceExistingInstance(bool explicitReplace)
        {
            if (explicitReplace) return true;

            try
            {
                string runningVer = null;
                string runningExe = null;
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(RunningStateRegistryPath, false))
                {
                    if (key != null)
                    {
                        runningVer = key.GetValue("RunningVersion") as string;
                        runningExe = key.GetValue("RunningExePath") as string;
                    }
                }

                if (!string.Equals(runningVer, AppVersionString, StringComparison.Ordinal))
                    return true;

                string currentExe = GetCurrentExePathSafe();
                if (!string.IsNullOrEmpty(runningExe) && !string.IsNullOrEmpty(currentExe) &&
                    !string.Equals(Path.GetFullPath(runningExe), currentExe, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            catch
            {
                return true;
            }

            return false;
        }

        private static bool TrySignalRunningInstanceUpgradeShutdown(out bool accessDeniedDueToUipi)
        {
            accessDeniedDueToUipi = false;
            bool signaledAny = false;

            foreach (string evName in new[] { ShutdownForUpgradeEventName, LegacyShutdownEventName })
            {
                try
                {
                    using (EventWaitHandle ev = EventWaitHandle.OpenExisting(evName))
                    {
                        ev.Set();
                        signaledAny = true;
                    }
                }
                catch (UnauthorizedAccessException)
                {
                    accessDeniedDueToUipi = true;
                }
                catch { }
            }

            int myPid = Process.GetCurrentProcess().Id;
            var peerPids = new HashSet<int>();
            try
            {
                string myName = Process.GetCurrentProcess().ProcessName;
                foreach (string procName in new[] { myName, "NetPulse", "NetBypass" })
                {
                    if (string.IsNullOrEmpty(procName)) continue;
                    foreach (Process p in Process.GetProcessesByName(procName))
                    {
                        try
                        {
                            if (p.Id != myPid) peerPids.Add(p.Id);
                        }
                        catch { }
                        finally { try { p.Dispose(); } catch { } }
                    }
                }
            }
            catch { }

            if (peerPids.Count > 0)
            {
                bool uipiDeniedLocal = false;
                EnumWindows((hWnd, lParam) =>
                {
                    uint pid;
                    GetWindowThreadProcessId(hWnd, out pid);
                    if (peerPids.Contains((int)pid))
                    {
                        var title = new System.Text.StringBuilder(128);
                        GetWindowText(hWnd, title, title.Capacity);
                        string titleStr = title.ToString();
                        if (titleStr.IndexOf("NetPulse", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            if (PostMessage(hWnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero))
                            {
                                signaledAny = true;
                            }
                            else
                            {
                                int err = Marshal.GetLastWin32Error();
                                if (err == 5) uipiDeniedLocal = true;
                            }
                        }
                    }
                    return true;
                }, IntPtr.Zero);
                if (uipiDeniedLocal) accessDeniedDueToUipi = true;
            }

            return signaledAny;
        }

        internal static EventWaitHandle CreateAndResetUpgradeEvent(string eventName)
        {
            if (string.IsNullOrEmpty(eventName)) return null;
            EventWaitHandle handle = null;
            try
            {
                var sec = new EventWaitHandleSecurity();
                SecurityIdentifier curUser = WindowsIdentity.GetCurrent().User;
                if (curUser != null)
                {
                    sec.AddAccessRule(new EventWaitHandleAccessRule(
                        curUser,
                        EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize,
                        AccessControlType.Allow));
                }
                bool created;
                handle = new EventWaitHandle(
                    false, EventResetMode.AutoReset, eventName, out created, sec);
            }
            catch
            {
                try
                {
                    bool created;
                    handle = new EventWaitHandle(false, EventResetMode.AutoReset, eventName, out created);
                }
                catch { }
            }

            if (handle != null)
            {
                try { handle.Reset(); } catch { }
            }
            return handle;
        }

        private static void SignalRunningInstanceToShow()
        {
            try
            {
                using (EventWaitHandle ev = EventWaitHandle.OpenExisting(ShowWindowEventName))
                {
                    ev.Set();
                }
            }
            catch { }
        }

        private static void StartShowWindowListener(MainForm form, CancellationToken stopToken)
        {
            EventWaitHandle ev = _showWindowEvent;
            EventWaitHandle upgEv = _shutdownForUpgradeEvent;
            if (form == null || (ev == null && upgEv == null)) return;

            var thread = new Thread(() =>
            {
                var handleList = new List<WaitHandle>(3);
                int showIdx = -1;
                int upgIdx = -1;
                if (ev != null)
                {
                    showIdx = handleList.Count;
                    handleList.Add(ev);
                }
                if (upgEv != null)
                {
                    upgIdx = handleList.Count;
                    handleList.Add(upgEv);
                }
                handleList.Add(stopToken.WaitHandle);
                WaitHandle[] handles = handleList.ToArray();

                while (!stopToken.IsCancellationRequested)
                {
                    try
                    {
                        int idx = WaitHandle.WaitAny(handles);
                        if (stopToken.IsCancellationRequested) break;
                        if (idx == showIdx && Volatile.Read(ref _showWindowEvent) != null)
                        {
                            form.ShowFromExternalSignal();
                        }
                        else if (idx == upgIdx && Volatile.Read(ref _shutdownForUpgradeEvent) != null)
                        {
                            AppendStartupLog("Received ShutdownForUpgrade signal — closing cleanly.");
                            form.RequestCleanUpgradeShutdown();
                            break;
                        }
                        else
                        {
                            break;
                        }
                    }
                    catch
                    {
                        break;
                    }
                }
            });
            thread.IsBackground = true;
            thread.Name = "NetPulseSignalListener";
            thread.Start();
        }

        public static void AppendStartupLog(string line)
        {
            if (string.IsNullOrEmpty(line)) return;
            try
            {
                string dir = GetAppDataDirectory();
                Directory.CreateDirectory(dir);
                string logPath = Path.Combine(dir, "startup.log");
                lock (StartupLogLock)
                {
                    try
                    {
                        var fi = new FileInfo(logPath);
                        if (fi.Exists && fi.Length > 262144)
                        {
                            File.WriteAllText(logPath, "");
                        }
                    }
                    catch { }
                    File.AppendAllText(logPath, "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + "] " + line + Environment.NewLine);
                }
            }
            catch { }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AttachConsole(int dwProcessId);

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

        private static void TryEnableHighDpiAwareness()
        {
            try
            {
                // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (IntPtr)(-4)
                if (SetProcessDpiAwarenessContext(new IntPtr(-4)))
                {
                    return;
                }
            }
            catch { }

            try
            {
                SetProcessDPIAware();
            }
            catch { }
        }

        [STAThread]
        private static int Main(string[] args)
        {
            DohResolver.ConfigureSafeGlobalTls();
            try
            {
                int curW, curIo;
                ThreadPool.GetMinThreads(out curW, out curIo);
                int minWorkers = Math.Max(64, UserspaceTcpStack.TargetMinThreads);
                ThreadPool.SetMinThreads(Math.Max(curW, minWorkers), Math.Max(curIo, minWorkers));
            }
            catch { }
            try
            {
                ServicePointManager.DefaultConnectionLimit = 512;
                ServicePointManager.Expect100Continue = false;
                ServicePointManager.UseNagleAlgorithm = false;
            }
            catch { }

            bool autoStart = true;
            bool startMinimized = false;
            int handoffParentPid = 0;
            bool replaceExisting = false;

            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    string arg = args[i];
                    if (string.IsNullOrEmpty(arg)) continue;

                    if (string.Equals(arg, "--selftest", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(arg, "-selftest", StringComparison.OrdinalIgnoreCase))
                    {
                        try { AttachConsole(ATTACH_PARENT_PROCESS); } catch { }
#if NETPULSE_SELFTEST
                        using (var sw = new StringWriter())
                        {
                            int code = SelfTestRunner.RunAllTests(sw);
                            string report = sw.ToString();
                            try { Console.WriteLine(report); } catch { }
                            try
                            {
                                string exeDir = AppDomain.CurrentDomain.BaseDirectory;
                                File.WriteAllText(Path.Combine(exeDir, "selftest-report.txt"), report);
                            }
                            catch { }
                            return code;
                        }
#else
                        try { Console.WriteLine("Self-test suite is not bundled in release NetPulse.exe. Run build.ps1 -RunSelfTest to build and execute NetPulse.SelfTest.exe."); } catch { }
                        return 2;
#endif
                    }
                    if (string.Equals(arg, "--probe-live", StringComparison.OrdinalIgnoreCase))
                    {
                        try { AttachConsole(ATTACH_PARENT_PROCESS); } catch { }
                        return RunCliLiveProbe();
                    }
                    if (string.Equals(arg, "--benchmark-live", StringComparison.OrdinalIgnoreCase))
                    {
                        try { AttachConsole(ATTACH_PARENT_PROCESS); } catch { }
                        using (var cap = new StringWriter())
                        using (var tee = new DualTextWriter(Console.Out, cap))
                        {
                            int code = LiveBenchmarkRunner.RunLiveBenchmark(tee);
                            tee.Flush();
                            try
                            {
                                string exeDir = AppDomain.CurrentDomain.BaseDirectory;
                                File.WriteAllText(Path.Combine(exeDir, "benchmark-live-report.txt"), cap.ToString());
                            }
                            catch { }
                            return code;
                        }
                    }
                    if (string.Equals(arg, "--replace", StringComparison.OrdinalIgnoreCase))
                    {
                        replaceExisting = true;
                    }
                    else if (arg.StartsWith("--elevated-handoff:", StringComparison.OrdinalIgnoreCase))
                    {
                        int.TryParse(arg.Substring("--elevated-handoff:".Length), out handoffParentPid);
                    }
                    else if (string.Equals(arg, "--elevated-handoff", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        int.TryParse(args[++i], out handoffParentPid);
                    }
                    else if (string.Equals(arg, "--minimized", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(arg, "--tray", StringComparison.OrdinalIgnoreCase))
                    {
                        startMinimized = true;
                        autoStart = true;
                    }
                    else if (string.Equals(arg, "--autostart", StringComparison.OrdinalIgnoreCase))
                    {
                        autoStart = true;
                    }
                    else if (string.Equals(arg, "--no-autostart", StringComparison.OrdinalIgnoreCase))
                    {
                        autoStart = false;
                    }
                    else if (string.Equals(arg, "--autostart-windivert", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(arg, "--autostart-aggressive", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(arg, "--autostart-pac", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(arg, "--autostart-proxy", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(arg, "--autostart-wintun", StringComparison.OrdinalIgnoreCase))
                    {
                        // Backwards-compatible legacy CLI switches — v7.0 always runs the unified automatic engine
                        autoStart = true;
                    }
                }
            }

            AppendStartupLog("Starting " + NetPulseBuild.DisplayName + " (v" + AppVersionString + ", pid=" + Process.GetCurrentProcess().Id +
                ", admin=" + WinDivertNative.IsAdministrator() + ", autoStart=" + autoStart +
                ", minimized=" + startMinimized + ", replace=" + replaceExisting +
                (handoffParentPid > 0 ? (", handoffPid=" + handoffParentPid) : "") + ")");

            if (handoffParentPid > 0 && handoffParentPid != Process.GetCurrentProcess().Id)
            {
                try
                {
                    using (Process parent = Process.GetProcessById(handoffParentPid))
                    {
                        AppendStartupLog("Waiting for parent handoff pid=" + handoffParentPid + " to exit...");
                        parent.WaitForExit(4000);
                    }
                }
                catch { }
            }

            // Signal any older legacy NetBypass instance to shut down cleanly if present
            try
            {
                Mutex legacyMutex;
                if (Mutex.TryOpenExisting(LegacyInstanceMutexName, out legacyMutex))
                {
                    legacyMutex.Dispose();
                    bool ignoredUipi;
                    TrySignalRunningInstanceUpgradeShutdown(out ignoredUipi);
                    Thread.Sleep(400);
                }
            }
            catch { }

            bool createdNew;
            _singleInstanceMutex = new Mutex(true, SingleInstanceMutexName, out createdNew);
            _ownsSingleInstanceMutex = createdNew;
            try
            {
                if (!createdNew)
                {
                    bool acquired = false;
                    bool shouldReplace = ShouldReplaceExistingInstance(replaceExisting);
                    if (shouldReplace)
                    {
                        bool uipiDenied;
                        TrySignalRunningInstanceUpgradeShutdown(out uipiDenied);
                        AppendStartupLog("Upgrade/replace handoff signaled (uipiDenied=" + uipiDenied + "); waiting for mutex...");
                        try
                        {
                            acquired = _singleInstanceMutex.WaitOne(uipiDenied ? 1200 : 6500);
                            _ownsSingleInstanceMutex = acquired;
                        }
                        catch (AbandonedMutexException)
                        {
                            acquired = true;
                            _ownsSingleInstanceMutex = true;
                        }
                    }

                    if (!acquired)
                    {
                        int waitMs = (handoffParentPid > 0) ? 7000 : (autoStart && !shouldReplace ? 350 : 0);
                        if (waitMs > 0)
                        {
                            try
                            {
                                acquired = _singleInstanceMutex.WaitOne(waitMs);
                                _ownsSingleInstanceMutex = acquired;
                            }
                            catch (AbandonedMutexException)
                            {
                                acquired = true;
                                _ownsSingleInstanceMutex = true;
                            }
                        }
                    }

                    if (!acquired)
                    {
                        AppendStartupLog("Single-instance mutex already held; signaling running instance and exiting.");
                        if (!startMinimized)
                        {
                            SignalRunningInstanceToShow();
                        }
                        return 0;
                    }
                }

                WriteRunningInstanceMetadata();
                try { NetworkAccelerator.ApplyProcessAntiThrottle(); } catch { }
                try
                {
                    IspStrategyCore.LoadCacheForNetwork(IspFingerprinter.GetCurrentNetworkFingerprint());
                }
                catch { }

                SystemProxyManager.RecoverIfCrashed(BypassProxyEngine.DefaultHttpPort);
                if (WinDivertNative.IsAdministrator())
                {
                    try { WinDivertEngine.CleanupStaleNetPulseWinDivertDrivers(); } catch { }
                    try { NetworkAccelerator.RecoverOrphanedSystemTweaksIfAny(); } catch { }
                    try { WintunHybridEngine.CleanupStaleAdapterIfPresent(); } catch { }
                }

                try
                {
                    bool evCreated;
                    _showWindowEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowWindowEventName, out evCreated);
                    try { _showWindowEvent.Reset(); } catch { }
                }
                catch { }
                _shutdownForUpgradeEvent = CreateAndResetUpgradeEvent(ShutdownForUpgradeEventName);

                using (var engine = new BypassProxyEngine())
                using (var winDivert = new WinDivertEngine())
                using (var wintun = new WintunHybridEngine())
                {
                    int cleanupOnce = 0;
                    Action runCleanupOnce = () =>
                    {
                        if (Interlocked.Exchange(ref cleanupOnce, 1) == 0)
                        {
                            CleanupAll(engine, winDivert, wintun);
                        }
                    };

                    AppDomain.CurrentDomain.ProcessExit += (s, e) => runCleanupOnce();
                    AppDomain.CurrentDomain.UnhandledException += (s, e) =>
                    {
                        AppendStartupLog("UNHANDLED EXCEPTION (terminating=" + e.IsTerminating + "): " + e.ExceptionObject);
                        if (e.IsTerminating) runCleanupOnce();
                    };
                    Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                    Application.ThreadException += (s, e) =>
                    {
                        // Log non-fatal WinForms UI exceptions without killing healthy running bypass engines
                        AppendStartupLog("UI THREAD EXCEPTION (recovered): " + e.Exception);
                    };
                    Application.ApplicationExit += (s, e) => runCleanupOnce();

                    TryEnableHighDpiAwareness();
                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);

                    try
                    {
                        engine.SmartPacMode = true;
                        engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort);
                    }
                    catch (Exception ex)
                    {
                        bool recoveredBind = false;
                        if (handoffParentPid > 0)
                        {
                            Thread.Sleep(350);
                            try
                            {
                                engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort);
                                recoveredBind = true;
                            }
                            catch { }
                        }
                        if (!recoveredBind)
                        {
                            AppendStartupLog("Proxy listener bind error: " + ex.Message);
                            if (!startMinimized)
                            {
                                MessageBox.Show(
                                    "Не удалось занять локальные порты 10808 / 10809:\r\n" + ex.Message,
                                    NetPulseBuild.DisplayName,
                                    MessageBoxButtons.OK,
                                    MessageBoxIcon.Warning);
                            }
                        }
                    }

                    using (var mainForm = new MainForm(engine, winDivert, wintun, autoStart, startMinimized))
                    using (var showListenerCts = new CancellationTokenSource())
                    {
                        StartShowWindowListener(mainForm, showListenerCts.Token);
                        Application.Run(mainForm);
                        showListenerCts.Cancel();
                    }
                    runCleanupOnce();
                }

                return 0;
            }
            catch (Exception ex)
            {
                AppendStartupLog("FATAL STARTUP ERROR: " + ex);
                try
                {
                    MessageBox.Show(
                        "Ошибка запуска NetPulse:\r\n" + ex.Message +
                        "\r\n\r\nПодробности: %LOCALAPPDATA%\\NetPulse\\startup.log",
                        NetPulseBuild.DisplayName,
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Error);
                }
                catch { }
                return 1;
            }
            finally
            {
                ReleaseMutexForElevation();
            }
        }

        private static int RunCliLiveProbe()
        {
            bool extTunnelBypass = BypassProxyEngine.EnablePhysicalBypassIfExternalTunnelActive();
            using (var engine = new BypassProxyEngine())
            using (var winDivert = new WinDivertEngine())
            {
                try
                {
                    bool useKernel = false;
                    if (WinDivertNative.IsAdministrator())
                    {
                        string err;
                        useKernel = winDivert.Start(KernelBypassMode.Standard, out err);
                        Console.WriteLine("WinDivert Start: " + (useKernel ? "OK" : ("FAIL (" + err + ")")));
                    }
                    else
                    {
                        Console.WriteLine("WinDivert: non-admin token, probing Proxy Mode");
                    }

                    engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort);
                    List<ServiceProbeResult> results = engine.ProbeAllServices(4800, useKernel);
                    int ok = 0;
                    foreach (var r in results)
                    {
                        Console.WriteLine(string.Format("{0,-12} | {1,-20} | {2}", r.ServiceName, r.Host, r.Detail));
                        if (r.Success) ok++;
                    }
                    CleanupAll(engine, winDivert);
                    return ok == results.Count ? 0 : 1;
                }
                finally
                {
                    if (extTunnelBypass) PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                }
            }
        }

        private static void CleanupAll(BypassProxyEngine engine, WinDivertEngine winDivert, WintunHybridEngine wintun = null)
        {
            try { IspStrategyCore.SaveCacheQuietly(); } catch { }
            try { winDivert?.Stop(); } catch { }
            try { wintun?.Stop(); } catch { }
            try { SystemProxyManager.DisableSystemProxy(); } catch { }
            try { engine?.Stop(); } catch { }
            try { NetworkAccelerator.SetVpnPollActive(false); } catch { }
            try { NetworkAccelerator.RestoreSystemTweaks(); } catch { }
        }

        private sealed class DualTextWriter : TextWriter
        {
            private readonly TextWriter _a;
            private readonly TextWriter _b;
            public DualTextWriter(TextWriter a, TextWriter b) { _a = a; _b = b; }
            public override System.Text.Encoding Encoding => System.Text.Encoding.UTF8;
            public override void Write(char value) { _a.Write(value); _b.Write(value); }
            public override void Write(string value) { _a.Write(value); _b.Write(value); }
            public override void WriteLine(string value) { _a.WriteLine(value); _b.WriteLine(value); }
            public override void Flush() { _a.Flush(); _b.Flush(); }
        }
    }
}
