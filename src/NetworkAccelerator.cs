using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Safe, reversible Windows Network &amp; Game Latency Accelerator + Zero-Config Autostart &amp; VPN Symbiosis Manager:
    /// - Sets 1ms system timer resolution (winmm timeBeginPeriod) while active to cut packet-pacing jitter.
    /// - Disables Windows MMCSS background audio network throttling (NetworkThrottlingIndex = 0xFFFFFFFF, SystemResponsiveness = 0)
    ///   so active Discord Voice audio NEVER throttles DBD/Fortnite/FPS game packets.
    /// - Sets AFD FastSendDatagramThreshold = 65536 &amp; FastCopyReceiveThreshold = 65536 to cut small-packet kernel copy overhead.
    /// - Enables per-NIC TcpAckFrequency = 1 &amp; TCPNoDelay = 1 on active gateway adapters (with full backup/restore on Stop/Exit).
    /// - Detects active Path-MTU (Ethernet 1500 / PPPoE 1492 / L2TP 1400-1460 / LTE 1380-1420) so desync segments never fragment.
    /// - Tracks Full-Tunnel vs Split-Tunnel / Overlay VPNs in &lt;200ms via NetworkAddressChanged/NetworkAvailabilityChanged.
    /// - Manages silent Windows autostart (elevated Scheduled Task via COM when Admin; HKCU Run fallback; zero CLI spawns).
    /// </summary>
    public static class NetworkAccelerator
    {
        private const string MmcssKeyPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
        private const string AfdParametersKeyPath = @"SYSTEM\CurrentControlSet\Services\AFD\Parameters";
        private const string TcpInterfacesKeyPath = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
        private const string NicClassRootKeyPath = @"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
        private const string BackupRootPath = @"Software\NetPulse\NetAccelBackup";
        private const string LegacyBackupRootPath = @"Software\NetPulseBypass\NetAccelBackup";
        private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string RunValueName = "NetPulse";
        private const string LegacyRunValueName = "NetPulseBypass";
        private const string ScheduledTaskName = "NetPulseAutoStart";
        private const string LegacyScheduledTaskName = "NetPulseBypassAutoStart";

        public const int AfdFastThresholdBytes = 65536;
        public const int MmcssSystemResponsivenessTarget = 0;
        public const int VpnChangeDebounceMs = 75;

        [DllImport("winmm.dll", EntryPoint = "timeBeginPeriod")]
        private static extern uint NativeTimeBeginPeriod(uint uPeriod);

        [DllImport("winmm.dll", EntryPoint = "timeEndPeriod")]
        private static extern uint NativeTimeEndPeriod(uint uPeriod);

        // Windows 10/11 EcoQoS / Efficiency Mode, Timer-Resolution-Coalescing & Memory-Priority opt-out
        // (prevents 200-500ms tray spikes, E-core throttling & background working-set eviction!)
        private const int ProcessMemoryPriorityInfoClass = 0;
        private const int ProcessPowerThrottlingInfoClass = 4;
        private const int ThreadMemoryPriorityInfoClass = 0;
        private const int ThreadPowerThrottlingInfoClass = 3;
        private const uint PowerThrottlingCurrentVersion = 1;
        private const uint PowerThrottlingExecutionSpeed = 0x1u;
        private const uint PowerThrottlingIgnoreTimerResolution = 0x4u;
        private const uint MemoryPriorityNormal = 5u;
        internal const int PeriodicAntiThrottleIntervalMs = 30000;
        internal const int VpnFallbackPollIntervalMs = 30000;
        internal const int VpnActiveSyncPollIntervalMs = 15000;
        internal const int TrayReassertShortDelayMs = 250;
        internal const int TrayReassertLongDelayMs = 1500;

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_POWER_THROTTLING_STATE
        {
            public uint Version;
            public uint ControlMask;
            public uint StateMask;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MEMORY_PRIORITY_INFORMATION
        {
            public uint MemoryPriority;
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentThread();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetProcessInformation(
            IntPtr hProcess,
            int ProcessInformationClass,
            ref PROCESS_POWER_THROTTLING_STATE ProcessInformation,
            uint ProcessInformationSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetProcessInformation(
            IntPtr hProcess,
            int ProcessInformationClass,
            ref MEMORY_PRIORITY_INFORMATION ProcessInformation,
            uint ProcessInformationSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetThreadInformation(
            IntPtr hThread,
            int ThreadInformationClass,
            ref PROCESS_POWER_THROTTLING_STATE ThreadInformation,
            uint ThreadInformationSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetThreadInformation(
            IntPtr hThread,
            int ThreadInformationClass,
            ref MEMORY_PRIORITY_INFORMATION ThreadInformation,
            uint ThreadInformationSize);

        private static readonly object SyncLock = new object();
        private static int _timerRefCount;
        private static int _processExitHooked;
        private static bool _applyOwnsTimer;
        private static bool _timerBoostAllowedByPolicy;
        internal static Func<bool> ActiveGameOrVoiceOverrideForTest;
        private static bool _kernelTweaksApplied;
        private static bool _ecoQosDisabled;
        private static bool _memoryPriorityLocked;
        private static bool _interactiveGcActive;
        private static GCLatencyMode _savedGcLatencyMode = GCLatencyMode.Interactive;
        private static int _antiThrottleEpoch;
        private static long _processAntiThrottleApplyCount;
        private static long _threadAntiThrottleApplyCount;
        private static long _trayReassertCount;
        private static Timer _antiThrottleGuardTimer;
        private static Timer _trayReassertShortTimer;
        private static Timer _trayReassertLongTimer;
        private static int _trayEnsureHighPriorityFlag;
        private static long _lastTrafficActivityUtcTicks;
        private static long _lastGuardProcCpuTicks = -1;
        private static long _lastGuardCheckUtcTicks;
        private static int _consecutiveIdleGuardTicks;
        private static long _lastIdleLohCompactUtcTicks;
        private static long _idleLohCompactionCount;
        private static int _idleLohCompactInFlight;
        private const long IdleLohCompactMinManagedBytes = 40L * 1024L * 1024L;
        private const long IdleLohCompactCooldownMinutes = 15L;
        private const long IdleLohCompactCpuQuietThresholdMs = 20L;
        private const int IdleLohCompactMaxActiveBridges = 4;
        private const long GameDetectCacheMs = 2000L;
        private static long _lastGameDetectTimestamp;
        private static string _cachedRunningGameName;
        private static bool _nicHardwareTweaksApplied;
        private static int _lastDetectedMtu = 1500;
        private static long _lastMtuDetectedUtcTicks;
        private static string _lastSummary = "Готов к ускорению";

        public static int LastDetectedMtu => Volatile.Read(ref _lastDetectedMtu);
        public static string LastSummary => _lastSummary;
        public static bool IsTimerBoostActive => Volatile.Read(ref _timerRefCount) > 0;
        public static bool AreKernelTweaksApplied => _kernelTweaksApplied;
        public static bool IsEcoQoSDisabled => _ecoQosDisabled;
        public static bool IsMemoryPriorityLocked => _memoryPriorityLocked;
        public static bool UsesSustainedLowLatencyGc { get { return false; } }
        public static bool IsLowLatencyGcActive { get { return false; } }
        public static bool IsInteractiveGcActive { get { return _interactiveGcActive; } }
        public static int AntiThrottleEpoch => Volatile.Read(ref _antiThrottleEpoch);
        internal static long ProcessAntiThrottleApplyCountForTest => Interlocked.Read(ref _processAntiThrottleApplyCount);
        internal static long ThreadAntiThrottleApplyCountForTest => Interlocked.Read(ref _threadAntiThrottleApplyCount);
        internal static long TrayReassertCountForTest => Interlocked.Read(ref _trayReassertCount);
        internal static long IdleLohCompactionCountForTest { get { return Interlocked.Read(ref _idleLohCompactionCount); } }
        internal static bool HasActiveAntiThrottleGuardTimerForTest => Volatile.Read(ref _antiThrottleGuardTimer) != null;

        public static void NotifyTrafficActivity()
        {
            Interlocked.Exchange(ref _lastTrafficActivityUtcTicks, DateTime.UtcNow.Ticks);
        }

        /// <summary>
        /// Opts this process out of Windows 11 Efficiency Mode (EcoQoS), background timer-resolution ignoring,
        /// and background memory-priority trimming when minimized to tray, AND pins GCSettings.Interactive
        /// (preventing SustainedLowLatency LOH bloat and emergency Gen2 STW freezes) + a lightweight 15s
        /// re-assertion guard so Windows 11 DWM can never silently re-throttle NetPulse.
        /// Pure Win32 API (zero CLI spawns), 100% reversible via RestoreProcessAntiThrottle().
        /// </summary>
        public static bool ApplyProcessAntiThrottle()
        {
            EnsureProcessExitCleanupHooked();
            lock (SyncLock)
            {
                bool ecoOk = DisableProcessEcoQoSLocked();
                ApplyProcessMemoryPriorityLocked();
                ApplyInteractiveGcPolicyLocked();
                EnsureAntiThrottleGuardTimerLocked();
                Interlocked.Increment(ref _antiThrottleEpoch);
                Interlocked.Increment(ref _processAntiThrottleApplyCount);
                return ecoOk || _interactiveGcActive;
            }
        }

        /// <summary>
        /// Explicitly re-asserts Win11 ProcessPowerThrottling opt-out, MEMORY_PRIORITY_NORMAL,
        /// Interactive GC mode, and (when active) ProcessPriorityClass.High, and bumps AntiThrottleEpoch
        /// so every hot packet thread re-asserts ThreadPowerThrottling on its very next loop iteration.
        /// </summary>
        public static bool ReassertProcessAntiThrottle(bool ensureHighPriority = false)
        {
            EnsureProcessExitCleanupHooked();
            bool ok;
            lock (SyncLock)
            {
                bool ecoOk = DisableProcessEcoQoSLocked();
                ApplyProcessMemoryPriorityLocked();
                ApplyInteractiveGcPolicyLocked();
                EnsureAntiThrottleGuardTimerLocked();
                Interlocked.Increment(ref _antiThrottleEpoch);
                Interlocked.Increment(ref _processAntiThrottleApplyCount);
                ok = ecoOk || _interactiveGcActive;
            }

            if (ensureHighPriority || WinDivertEngine.IsAnyInstanceRunning || WintunHybridEngine.IsAnyInstanceRunning)
            {
                EnsureHighProcessPrioritySafe();
            }
            return ok;
        }

        /// <summary>
        /// Called right after MainForm.Hide() inside HideToTray() (and on --minimized start):
        /// immediately re-asserts EcoQoS / Timer-Resolution / Memory-Priority / High-Priority lock
        /// and schedules delayed +250ms &amp; +1500ms re-assertions to defeat Windows 11 DWM's async post-hide throttling.
        /// </summary>
        public static void OnWindowHiddenToTray(bool ensureHighPriority)
        {
            Interlocked.Exchange(ref _trayEnsureHighPriorityFlag, ensureHighPriority ? 1 : 0);
            ReassertProcessAntiThrottle(ensureHighPriority);
            Interlocked.Increment(ref _trayReassertCount);
            ScheduleDelayedTrayReassertsLockedSafe();
        }

        public static void CancelPendingTrayReasserts()
        {
            lock (SyncLock)
            {
                DisposeTrayReassertTimersLocked();
            }
        }

        /// <summary>
        /// Opts the calling hot packet/network thread out of Windows 10/11 ThreadPowerThrottling (EcoQoS E-core parking)
        /// and locks ThreadMemoryPriority = MEMORY_PRIORITY_NORMAL (5). Lock-free &amp; safe on Windows 7-11.
        /// </summary>
        public static bool ApplyCurrentThreadAntiThrottle()
        {
            bool powerOk = false;
            try
            {
                IntPtr hThread = GetCurrentThread();
                uint sz = (uint)Marshal.SizeOf(typeof(PROCESS_POWER_THROTTLING_STATE));
                // Try combined mask first (future-proof), then Win10/11 standard THREAD_POWER_THROTTLING_EXECUTION_SPEED (0x1)
                var stateFull = new PROCESS_POWER_THROTTLING_STATE
                {
                    Version = PowerThrottlingCurrentVersion,
                    ControlMask = PowerThrottlingExecutionSpeed | PowerThrottlingIgnoreTimerResolution,
                    StateMask = 0u
                };
                if (SetThreadInformation(hThread, ThreadPowerThrottlingInfoClass, ref stateFull, sz))
                {
                    powerOk = true;
                }
                else
                {
                    var stateExec = new PROCESS_POWER_THROTTLING_STATE
                    {
                        Version = PowerThrottlingCurrentVersion,
                        ControlMask = PowerThrottlingExecutionSpeed,
                        StateMask = 0u
                    };
                    if (SetThreadInformation(hThread, ThreadPowerThrottlingInfoClass, ref stateExec, sz))
                    {
                        powerOk = true;
                    }
                }

                var memPrio = new MEMORY_PRIORITY_INFORMATION { MemoryPriority = MemoryPriorityNormal };
                SetThreadInformation(hThread, ThreadMemoryPriorityInfoClass, ref memPrio, (uint)Marshal.SizeOf(typeof(MEMORY_PRIORITY_INFORMATION)));
            }
            catch { }

            if (powerOk)
            {
                Interlocked.Increment(ref _threadAntiThrottleApplyCount);
            }
            return powerOk;
        }

        /// <summary>
        /// Zero-allocation hot-path helper (~1 ns steady-state): re-applies thread-level EcoQoS opt-out only
        /// when AntiThrottleEpoch advances (e.g. right after HideToTray or periodic 15s guard tick).
        /// </summary>
        public static void EnsureCurrentThreadAntiThrottleSynced(ref int localEpoch)
        {
            int curEpoch = Volatile.Read(ref _antiThrottleEpoch);
            if (localEpoch != curEpoch)
            {
                localEpoch = curEpoch;
                ApplyCurrentThreadAntiThrottle();
            }
        }

        private static volatile bool _forceVpnPollActive;

        public static void SetVpnPollActive(bool active)
        {
            bool prev = _forceVpnPollActive;
            _forceVpnPollActive = active;
            if (prev != active)
            {
                try
                {
                    Timer t = Volatile.Read(ref _vpnRefreshTimer);
                    if (t != null)
                    {
                        int period = active ? VpnActiveSyncPollIntervalMs : VpnFallbackPollIntervalMs;
                        t.Change(period, period);
                    }
                }
                catch { }
            }
        }

        public static void RestoreProcessAntiThrottle()
        {
            lock (SyncLock)
            {
                DisposeTrayReassertTimersLocked();
                DisposeAntiThrottleGuardTimerLocked();
                RestoreProcessEcoQoSLocked();
                _memoryPriorityLocked = false;
                RestoreGcLatencyModeLocked();
            }
            if (!WinDivertEngine.IsAnyInstanceRunning && !WintunHybridEngine.IsAnyInstanceRunning)
            {
                RestoreProcessPriorityNormalSafe();
            }
        }

        public static void RestoreProcessPriorityNormalSafe()
        {
            try
            {
                using (var proc = Process.GetCurrentProcess())
                {
                    if (proc.PriorityClass == ProcessPriorityClass.High || proc.PriorityClass == ProcessPriorityClass.AboveNormal)
                    {
                        proc.PriorityClass = ProcessPriorityClass.Normal;
                    }
                }
            }
            catch { }
        }

        private static void EnsureHighProcessPrioritySafe()
        {
            try
            {
                using (var proc = Process.GetCurrentProcess())
                {
                    ProcessPriorityClass cur = proc.PriorityClass;
                    if (cur != ProcessPriorityClass.AboveNormal &&
                        cur != ProcessPriorityClass.High &&
                        cur != ProcessPriorityClass.RealTime)
                    {
                        proc.PriorityClass = ProcessPriorityClass.AboveNormal;
                    }
                    else if (cur == ProcessPriorityClass.High)
                    {
                        proc.PriorityClass = ProcessPriorityClass.AboveNormal;
                    }
                }
            }
            catch { }
        }

        private static void ScheduleDelayedTrayReassertsLockedSafe()
        {
            lock (SyncLock)
            {
                if (!_ecoQosDisabled) return;
                try
                {
                    if (_trayReassertShortTimer == null)
                    {
                        _trayReassertShortTimer = new Timer(_ => RunDelayedTrayReassertTick(), null, TrayReassertShortDelayMs, Timeout.Infinite);
                    }
                    else
                    {
                        _trayReassertShortTimer.Change(TrayReassertShortDelayMs, Timeout.Infinite);
                    }
                }
                catch { }
                try
                {
                    if (_trayReassertLongTimer == null)
                    {
                        _trayReassertLongTimer = new Timer(_ => RunDelayedTrayReassertTick(), null, TrayReassertLongDelayMs, Timeout.Infinite);
                    }
                    else
                    {
                        _trayReassertLongTimer.Change(TrayReassertLongDelayMs, Timeout.Infinite);
                    }
                }
                catch { }
            }
        }

        private static void RunDelayedTrayReassertTick()
        {
            try
            {
                if (!_ecoQosDisabled) return;
                bool highPrio = Volatile.Read(ref _trayEnsureHighPriorityFlag) != 0 ||
                                WinDivertEngine.IsAnyInstanceRunning ||
                                WintunHybridEngine.IsAnyInstanceRunning;
                ReassertProcessAntiThrottle(highPrio);
                Interlocked.Increment(ref _trayReassertCount);
            }
            catch { }
        }

        private static void EnsureAntiThrottleGuardTimerLocked()
        {
            if (_antiThrottleGuardTimer != null) return;
            try
            {
                _antiThrottleGuardTimer = new Timer(
                    _ => RunPeriodicAntiThrottleGuardTick(),
                    null,
                    PeriodicAntiThrottleIntervalMs,
                    PeriodicAntiThrottleIntervalMs);
            }
            catch { }
        }

        private static void RunPeriodicAntiThrottleGuardTick()
        {
            try
            {
                if (!_ecoQosDisabled) return;
                bool enginesActive = WinDivertEngine.IsAnyInstanceRunning || WintunHybridEngine.IsAnyInstanceRunning;
                lock (SyncLock)
                {
                    if (!_ecoQosDisabled) return;
                    DisableProcessEcoQoSLocked();
                    ApplyProcessMemoryPriorityLocked();
                    ApplyInteractiveGcPolicyLocked();
                    Interlocked.Increment(ref _antiThrottleEpoch);
                    Interlocked.Increment(ref _processAntiThrottleApplyCount);
                }
                if (enginesActive)
                {
                    EnsureHighProcessPrioritySafe();
                }
                SyncTimerResolutionForActiveGameOrVoice();
                TryScheduleGentleIdleLohCompaction();
            }
            catch { }
        }

        private static void TryScheduleGentleIdleLohCompaction()
        {
            try
            {
                long nowTicks = DateTime.UtcNow.Ticks;
                long lastTraffic = Interlocked.Read(ref _lastTrafficActivityUtcTicks);
                long lastTg = TelegramWssFront.LastTelegramProxyActivityTicks;
                long idleThresholdTicks = TimeSpan.FromSeconds(30).Ticks;

                bool busyTraffic =
                    TelegramWssFront.ActiveBridgeCount > IdleLohCompactMaxActiveBridges ||
                    (lastTraffic > 0 && (nowTicks - lastTraffic) < idleThresholdTicks) ||
                    (lastTg > 0 && (nowTicks - lastTg) < idleThresholdTicks) ||
                    DetectRunningGameProcess() != null;

                long curCpuTicks = -1;
                try
                {
                    using (var proc = Process.GetCurrentProcess())
                    {
                        curCpuTicks = proc.TotalProcessorTime.Ticks;
                    }
                }
                catch { }

                long prevCheckTicks = Interlocked.Read(ref _lastGuardCheckUtcTicks);
                long prevCpuTicks = Interlocked.Read(ref _lastGuardProcCpuTicks);
                bool windowReady = prevCheckTicks > 0 && prevCpuTicks >= 0 &&
                    (nowTicks - prevCheckTicks) >= TimeSpan.FromSeconds(25).Ticks;

                if (!windowReady)
                {
                    if (prevCheckTicks == 0 || prevCpuTicks < 0)
                    {
                        Interlocked.Exchange(ref _lastGuardCheckUtcTicks, nowTicks);
                        Interlocked.Exchange(ref _lastGuardProcCpuTicks, curCpuTicks);
                    }
                    return;
                }

                Interlocked.Exchange(ref _lastGuardCheckUtcTicks, nowTicks);
                Interlocked.Exchange(ref _lastGuardProcCpuTicks, curCpuTicks);

                bool cpuQuiet = curCpuTicks >= prevCpuTicks &&
                    (curCpuTicks - prevCpuTicks) < TimeSpan.FromMilliseconds(IdleLohCompactCpuQuietThresholdMs).Ticks;

                if (busyTraffic || !cpuQuiet)
                {
                    Volatile.Write(ref _consecutiveIdleGuardTicks, 0);
                    return;
                }

                // A full >=25-30s quiet window with CPU delta < 20ms and <= 4 active bridges qualifies for non-blocking background Gen2 GC
                Interlocked.Increment(ref _consecutiveIdleGuardTicks);

                long lastCompact = Interlocked.Read(ref _lastIdleLohCompactUtcTicks);
                if (lastCompact != 0 &&
                    (nowTicks - lastCompact) < TimeSpan.FromMinutes(IdleLohCompactCooldownMinutes).Ticks)
                {
                    return;
                }

                if (GC.GetTotalMemory(false) <= IdleLohCompactMinManagedBytes)
                {
                    return;
                }

                if (Interlocked.CompareExchange(ref _idleLohCompactInFlight, 1, 0) != 0)
                    return;

                Interlocked.Exchange(ref _lastIdleLohCompactUtcTicks, nowTicks);
                Volatile.Write(ref _consecutiveIdleGuardTicks, 0);
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        // Non-blocking background Gen2 (ZERO EmptyWorkingSet thrash!) keeps 24/7 steady-state WS lean
                        GC.Collect(2, GCCollectionMode.Optimized, false, false);
                        Interlocked.Increment(ref _idleLohCompactionCount);
                    }
                    catch { }
                    finally
                    {
                        Interlocked.Exchange(ref _idleLohCompactInFlight, 0);
                    }
                });
            }
            catch { }
        }

        private static void DisposeAntiThrottleGuardTimerLocked()
        {
            Timer t = _antiThrottleGuardTimer;
            _antiThrottleGuardTimer = null;
            if (t != null)
            {
                try { t.Dispose(); } catch { }
            }
        }

        private static void DisposeTrayReassertTimersLocked()
        {
            Timer ts = _trayReassertShortTimer;
            _trayReassertShortTimer = null;
            if (ts != null)
            {
                try { ts.Dispose(); } catch { }
            }
            Timer tl = _trayReassertLongTimer;
            _trayReassertLongTimer = null;
            if (tl != null)
            {
                try { tl.Dispose(); } catch { }
            }
        }

        private static void ApplyProcessMemoryPriorityLocked()
        {
            try
            {
                IntPtr hProc = GetCurrentProcess();
                var memPrio = new MEMORY_PRIORITY_INFORMATION { MemoryPriority = MemoryPriorityNormal };
                if (SetProcessInformation(hProc, ProcessMemoryPriorityInfoClass, ref memPrio, (uint)Marshal.SizeOf(typeof(MEMORY_PRIORITY_INFORMATION))))
                {
                    _memoryPriorityLocked = true;
                }
            }
            catch { }
        }

        private static bool DisableProcessEcoQoSLocked()
        {
            try
            {
                IntPtr hProc = GetCurrentProcess();
                uint sz = (uint)Marshal.SizeOf(typeof(PROCESS_POWER_THROTTLING_STATE));
                var stateWin11 = new PROCESS_POWER_THROTTLING_STATE
                {
                    Version = PowerThrottlingCurrentVersion,
                    ControlMask = PowerThrottlingExecutionSpeed | PowerThrottlingIgnoreTimerResolution,
                    StateMask = 0u
                };
                if (SetProcessInformation(hProc, ProcessPowerThrottlingInfoClass, ref stateWin11, sz))
                {
                    _ecoQosDisabled = true;
                    return true;
                }
                // Fallback for Windows 10 (< Win11 22H2 where IGNORE_TIMER_RESOLUTION 0x4 flag is unsupported)
                var stateWin10 = new PROCESS_POWER_THROTTLING_STATE
                {
                    Version = PowerThrottlingCurrentVersion,
                    ControlMask = PowerThrottlingExecutionSpeed,
                    StateMask = 0u
                };
                if (SetProcessInformation(hProc, ProcessPowerThrottlingInfoClass, ref stateWin10, sz))
                {
                    _ecoQosDisabled = true;
                    return true;
                }
            }
            catch { }
            return false;
        }

        private static void RestoreProcessEcoQoSLocked()
        {
            if (!_ecoQosDisabled) return;
            try
            {
                IntPtr hProc = GetCurrentProcess();
                uint sz = (uint)Marshal.SizeOf(typeof(PROCESS_POWER_THROTTLING_STATE));
                var resetState = new PROCESS_POWER_THROTTLING_STATE
                {
                    Version = PowerThrottlingCurrentVersion,
                    ControlMask = 0u,
                    StateMask = 0u
                };
                SetProcessInformation(hProc, ProcessPowerThrottlingInfoClass, ref resetState, sz);
            }
            catch { }
            _ecoQosDisabled = false;
        }

        private static void ApplyInteractiveGcPolicyLocked()
        {
            try
            {
                if (!_interactiveGcActive)
                {
                    _savedGcLatencyMode = GCSettings.LatencyMode;
                }
                if (GCSettings.LatencyMode != GCLatencyMode.Interactive)
                {
                    GCSettings.LatencyMode = GCLatencyMode.Interactive;
                }
                _interactiveGcActive = true;
            }
            catch { }
        }

        private static void RestoreGcLatencyModeLocked()
        {
            if (!_interactiveGcActive) return;
            try
            {
                if (GCSettings.LatencyMode != _savedGcLatencyMode)
                {
                    GCSettings.LatencyMode = _savedGcLatencyMode;
                }
            }
            catch { }
            _interactiveGcActive = false;
        }

        private static void EnsureProcessExitCleanupHooked()
        {
            if (Interlocked.CompareExchange(ref _processExitHooked, 1, 0) == 0)
            {
                try
                {
                    AppDomain.CurrentDomain.ProcessExit += (_, __) =>
                    {
                        try { ReleaseAllTimerResolution(); } catch { }
                        try { RestoreProcessAntiThrottle(); } catch { }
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

        private static bool MatchesThirdPartyVpnOrTunnelKeyword(string combined)
        {
            return combined == "tun" ||
                   combined == "wg0" ||
                   combined == "wg1" ||
                   combined == "awg0" ||
                   combined == "awg1" ||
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
                   combined.Contains("tun2socks") ||
                   combined.Contains("tunnel") ||
                   combined.Contains("hiddify") ||
                   combined.Contains("sing-box") ||
                   combined.Contains("singbox") ||
                   combined.Contains("clash") ||
                   combined.Contains("mihomo") ||
                   combined.Contains("nekoray") ||
                   combined.Contains("nekobox") ||
                   combined.Contains("throne") ||
                   combined.Contains("karing") ||
                   combined.Contains("v2ray") ||
                   combined.Contains("xray") ||
                   combined.Contains("shadowsocks") ||
                   combined.Contains("mullvad") ||
                   combined.Contains("expressvpn") ||
                   combined.Contains("windscribe") ||
                   combined.Contains("surfshark") ||
                   combined.Contains("adguard") ||
                   combined.Contains("kaspersky") ||
                   combined.Contains("openvpn") ||
                   combined.Contains("ovpn") ||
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
                   combined.Contains("psiphon") ||
                   combined.Contains("lantern") ||
                   combined.Contains("ivpn") ||
                   combined.Contains("cyberghost") ||
                   combined.Contains("goodbyedpi") ||
                   combined.Contains("zapret") ||
                   combined.Contains("byedpi") ||
                   combined.Contains("sota") ||
                   combined.Contains("notvpn") ||
                   combined.Contains("vpnus") ||
                   combined.Contains("vpn");
        }

        public static bool IsIgnoredVirtualAdapter(string name, string description)
        {
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            if (combined.Length == 0) return false;
            return combined.Contains("vethernet") ||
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
                   combined.Contains("netpulse") ||
                   MatchesThirdPartyVpnOrTunnelKeyword(combined);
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

            return MatchesThirdPartyVpnOrTunnelKeyword(combined);
        }

        public static bool IsOwnNetPulseTunnelAdapter(string name, string description)
        {
            return IsOwnNetPulseTunnelAdapter(name, description, 0u);
        }

        public static bool IsOwnNetPulseTunnelAdapter(string name, string description, uint ipv4AddrHostOrder)
        {
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            if (combined.Length > 0 && combined.Contains("netpulse"))
                return true;
            // Zero false positives even if Windows temporarily names our Wintun adapter "Ethernet N" before friendly-name propagation
            if (ipv4AddrHostOrder == WintunHybridEngine.TunnelIpv4HostOrder &&
                (combined.Length == 0 || combined.Contains("wintun") || combined.Contains("tunnel")))
            {
                return true;
            }
            return false;
        }

        public static bool IsExternalDpiToolProcessName(string processName)
        {
            if (string.IsNullOrWhiteSpace(processName)) return false;
            string p = processName.Trim().ToLowerInvariant();
            if (p.EndsWith(".exe", StringComparison.Ordinal))
            {
                p = p.Substring(0, p.Length - 4);
            }
            return p == "goodbyedpi" ||
                   p == "winws" ||
                   p == "winws2" ||
                   p == "byedpi" ||
                   p == "ciadpi" ||
                   p == "spoofdpi";
        }

        private static readonly string[] ExternalDpiToolNames = new string[]
        {
            "goodbyedpi", "winws", "winws2", "byedpi", "ciadpi", "spoofdpi"
        };

        /// <summary>
        /// On-demand coexistence check for running external DPI bypass processes (GoodbyeDPI / Zapret / ByeDPI).
        /// Never called on packet hot paths.
        /// </summary>
        public static string DetectRunningExternalDpiTool()
        {
            for (int i = 0; i < ExternalDpiToolNames.Length; i++)
            {
                string name = ExternalDpiToolNames[i];
                try
                {
                    Process[] procs = Process.GetProcessesByName(name);
                    bool found = procs != null && procs.Length > 0;
                    if (procs != null)
                    {
                        for (int j = 0; j < procs.Length; j++)
                        {
                            try { procs[j].Dispose(); } catch { }
                        }
                    }
                    if (found) return name;
                }
                catch { }
            }
            return "";
        }

        public static bool IsExcludedTunnelOrVpnAdapter(string name, string description)
        {
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            if (combined.Length == 0) return false;
            return IsOwnNetPulseTunnelAdapter(name, description) || IsThirdPartyVpnAdapter(name, description);
        }

        public static bool IsOverlayOnlyMeshVpnAdapter(string name, string description)
        {
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            if (combined.Length == 0) return false;
            return combined.Contains("radmin") ||
                   combined.Contains("hamachi") ||
                   combined.Contains("zerotier");
        }

        public static bool IsPureLanMeshNoInternetAdapter(string name, string description)
        {
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            if (combined.Length == 0) return false;
            // Radmin VPN (26/8, dummy metric 9256 0.0.0.0/0) and Hamachi (25/8) are strictly LAN mesh adapters
            // and NEVER act as full-tunnel internet VPNs even during transient Ethernet/Wi-Fi DHCP flaps.
            return combined.Contains("radmin") || combined.Contains("hamachi");
        }

        public struct VpnAdapterProbeInfo
        {
            public string Name;
            public string Description;
            public bool IsUp;
            public uint Ipv4IfIndex;
            public uint Ipv6IfIndex;
            public bool HasDefaultGateway;
            public uint Ipv4AddressHostOrder;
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

            public bool SplitTunnelVpnActive => HasAnyThirdPartyVpn && !FullTunnelVpnActive;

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
        private static bool _lastNotifiedFullTunnel;
        private static string _lastNotifiedVpnName = "";
        private static int _vpnMonitorStarted;
        private static int _vpnRefreshInFlight;
        private static int _vpnRefreshPending;
        private static int _vpnHasRefreshedOnce;
        private static long _vpnOsProbeCount;
        private static Timer _vpnRefreshTimer;
        private static Timer _vpnDebounceTimer;

        /// <summary>
        /// Fires whenever the active VPN symbiosis state changes (FullTunnelVpnActive or ActiveVpnName transition).
        /// Args: (bool fullTunnelVpnActive, string activeVpnName).
        /// Refreshes within &lt;200ms on NetworkAddressChanged / NetworkAvailabilityChanged.
        /// </summary>
        public static event Action<bool, string> OnVpnSymbiosisChanged;

        public static long VpnOsProbeCount => Volatile.Read(ref _vpnOsProbeCount);

        public static void EnsureVpnSymbiosisMonitorStarted()
        {
            if (Interlocked.CompareExchange(ref _vpnMonitorStarted, 1, 0) != 0)
                return;

            try { NetworkChange.NetworkAddressChanged += OnNetworkAddressChangedForVpn; } catch { }
            try { NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChangedForVpn; } catch { }
            try
            {
                _vpnDebounceTimer = new Timer(_ => { try { TriggerVpnRefreshAsync(false); } catch { } },
                    null, Timeout.Infinite, Timeout.Infinite);
            }
            catch { }
            try
            {
                int pollPeriod = _forceVpnPollActive ? VpnActiveSyncPollIntervalMs : VpnFallbackPollIntervalMs;
                _vpnRefreshTimer = new Timer(_ => { try { TriggerVpnRefreshAsync(true); } catch { } },
                    null, pollPeriod, pollPeriod);
            }
            catch { }

            TriggerVpnRefreshAsync(false);
        }

        private static void OnNetworkAddressChangedForVpn(object sender, EventArgs e)
        {
            InvalidateCanonicalFingerprintCache();
            ScheduleFastVpnRefresh();
        }

        private static void OnNetworkAvailabilityChangedForVpn(object sender, NetworkAvailabilityEventArgs e)
        {
            InvalidateCanonicalFingerprintCache();
            ScheduleFastVpnRefresh();
        }

        private static void ScheduleFastVpnRefresh()
        {
            if (Volatile.Read(ref _testOverrideSnapshot) != null)
                return;
            try
            {
                Timer t = _vpnDebounceTimer;
                if (t != null)
                {
                    t.Change(VpnChangeDebounceMs, Timeout.Infinite);
                    return;
                }
            }
            catch { }
            TriggerVpnRefreshAsync(false);
        }

        public static void TriggerVpnRefreshAsync(bool fromTimer = false)
        {
            if (Volatile.Read(ref _testOverrideSnapshot) != null)
                return;
            if (fromTimer && Volatile.Read(ref _vpnHasRefreshedOnce) != 0 &&
                !_forceVpnPollActive &&
                !WinDivertEngine.IsAnyInstanceRunning && !WintunHybridEngine.IsAnyInstanceRunning)
                return;
            if (Interlocked.CompareExchange(ref _vpnRefreshInFlight, 1, 0) != 0)
            {
                // Coalesce rapid NetworkAddressChanged events during VPN connect/disconnect so the final settled route is never missed
                if (!fromTimer)
                {
                    Interlocked.Exchange(ref _vpnRefreshPending, 1);
                }
                return;
            }

            Task.Run(() =>
            {
                try
                {
                    int passes = 0;
                    do
                    {
                        Interlocked.Exchange(ref _vpnRefreshPending, 0);
                        RefreshVpnSymbiosisSnapshotNow();
                        passes++;
                    }
                    while (passes < 3 && Volatile.Read(ref _vpnRefreshPending) != 0 && Volatile.Read(ref _testOverrideSnapshot) == null);
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _vpnRefreshPending, 0);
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

        private static void NotifyVpnSymbiosisIfChangedLocked(VpnSymbiosisSnapshot effective, out bool shouldFire, out bool fireFull, out string fireName)
        {
            bool nextFull = effective != null && effective.FullTunnelVpnActive;
            string nextName = effective != null ? (effective.ActiveVpnName ?? "") : "";
            // P0 #5: Only emit OnVpnSymbiosisChanged when FullTunnelVpnActive transitions (or active full-tunnel VPN switches).
            // Harmless interface churn or split-tunnel adapter ordering changes while FullTunnelVpnActive stays false MUST NOT fire spurious UI/engine resets!
            shouldFire = (_lastNotifiedFullTunnel != nextFull) ||
                         (nextFull && !string.Equals(_lastNotifiedVpnName, nextName, StringComparison.Ordinal));
            if (shouldFire)
            {
                _lastNotifiedFullTunnel = nextFull;
                _lastNotifiedVpnName = nextFull ? nextName : "";
            }
            fireFull = nextFull;
            fireName = nextFull ? nextName : "";
        }

        private static void RaiseVpnSymbiosisChangedSafe(bool fullTunnel, string vpnName, bool isRealOsTransition = false)
        {
            if (isRealOsTransition)
            {
                // Refresh stale DoH sockets/caches cleanly without flushing Windows OS DNS cache
                try { DohResolver.OnVpnTransition(fullTunnel); } catch { }
            }
            Action<bool, string> handler = OnVpnSymbiosisChanged;
            if (handler != null)
            {
                try { handler(fullTunnel, vpnName ?? ""); } catch { }
            }
        }

        public static void SetVpnSymbiosisOverrideForTest(bool? fullTunnelActive, uint[] excludedIfIndices = null, string vpnName = null)
        {
            bool shouldFire = false;
            bool fireFull = false;
            string fireName = "";
            lock (_vpnCacheLock)
            {
                if (fullTunnelActive.HasValue)
                {
                    string name = vpnName ?? (fullTunnelActive.Value ? "TestVpn" : "");
                    uint[] ex = excludedIfIndices ?? new uint[0];
                    bool hasVpn = fullTunnelActive.Value || !string.IsNullOrEmpty(name);
                    string fp = (fullTunnelActive.Value ? "full:" : "split:") + name + ":" + string.Join(",", ex);
                    var ov = new VpnSymbiosisSnapshot(fullTunnelActive.Value, hasVpn, ex, name, fp);
                    Volatile.Write(ref _testOverrideSnapshot, ov);
                    NotifyVpnSymbiosisIfChangedLocked(ov, out shouldFire, out fireFull, out fireName);
                }
                else
                {
                    Volatile.Write(ref _testOverrideSnapshot, null);
                    VpnSymbiosisSnapshot cur = Volatile.Read(ref _vpnSnapshot) ?? VpnSymbiosisSnapshot.Empty;
                    NotifyVpnSymbiosisIfChangedLocked(cur, out shouldFire, out fireFull, out fireName);
                }
            }
            if (shouldFire)
            {
                RaiseVpnSymbiosisChangedSafe(fireFull, fireName, isRealOsTransition: true);
            }
        }

        public static void InvalidateVpnCache()
        {
            if (Volatile.Read(ref _testOverrideSnapshot) != null)
                return;
            ScheduleFastVpnRefresh();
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
            EvaluateVpnAdapters(
                adapters, bestIfIndex8, bestIfIndex1, 0u, 0u,
                out fullTunnelVpnActive, out activeVpnName, out excludedIfIndices, out fingerprintToken);
        }

        public static void EvaluateVpnAdapters(
            VpnAdapterProbeInfo[] adapters,
            uint bestIfIndex8,
            uint bestIfIndex1,
            uint bestIfIndexWeb,
            uint defaultRouteOwnerIf,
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
                    // NetPulse 7.0 (RC4) + v2.1.2: Never treat NetPulse's own Wintun TUN adapter as an external VPN
                    // or bake its ifIndex into VpnSymbiosisSnapshot.FingerprintToken / ActiveVpnName (even if Windows renames it)!
                    if (IsOwnNetPulseTunnelAdapter(a.Name, a.Description, a.Ipv4AddressHostOrder)) continue;
                    bool isThirdParty = IsThirdPartyVpnAdapter(a.Name, a.Description);
                    bool isExcluded = isThirdParty || IsExcludedTunnelOrVpnAdapter(a.Name, a.Description);
                    if (!isExcluded) continue;

                    if (a.Ipv4IfIndex > 0 && !excluded.Contains(a.Ipv4IfIndex)) excluded.Add(a.Ipv4IfIndex);
                    if (a.Ipv6IfIndex > 0 && !excluded.Contains(a.Ipv6IfIndex)) excluded.Add(a.Ipv6IfIndex);

                    if (isThirdParty)
                    {
                        string label = !string.IsNullOrWhiteSpace(a.Name) ? a.Name.Trim() : (a.Description ?? "VPN").Trim();
                        if (!activeNames.Contains(label)) activeNames.Add(label);

                        bool ownsBestRoute = false;
                        if (a.Ipv4IfIndex > 0 && !IsPureLanMeshNoInternetAdapter(a.Name, a.Description))
                        {
                            bool isOverlayMesh = IsOverlayOnlyMeshVpnAdapter(a.Name, a.Description);
                            bool ownsDefault = defaultRouteOwnerIf > 0 && a.Ipv4IfIndex == defaultRouteOwnerIf;
                            bool owns8 = bestIfIndex8 > 0 && a.Ipv4IfIndex == bestIfIndex8;
                            bool owns1 = bestIfIndex1 > 0 && a.Ipv4IfIndex == bestIfIndex1;
                            bool ownsWeb = bestIfIndexWeb > 0 && a.Ipv4IfIndex == bestIfIndexWeb;

                            if (bestIfIndexWeb > 0 || defaultRouteOwnerIf > 0)
                            {
                                // Full-tunnel VPN holds the active lowest-metric default route (0.0.0.0/0 or 0.0.0.0/1+128.0.0.0/1)
                                // or captures both general web traffic and DNS traffic. Split-tunnel/overlay VPNs hold only specific subnets.
                                if (isOverlayMesh)
                                {
                                    ownsBestRoute = ownsDefault && ownsWeb && (owns8 || owns1);
                                }
                                else
                                {
                                    ownsBestRoute = ownsDefault || (ownsWeb && (owns8 || owns1));
                                }
                            }
                            else
                            {
                                // Legacy 2-probe evaluation: require agreement when both DNS probes are valid so DNS-only split VPN stays split.
                                if (bestIfIndex8 > 0 && bestIfIndex1 > 0)
                                    ownsBestRoute = owns8 && owns1 && !isOverlayMesh;
                                else
                                    ownsBestRoute = (owns8 || owns1) && !isOverlayMesh;
                            }
                        }

                        if (ownsBestRoute)
                        {
                            fullTunnelVpnActive = true;
                            if (string.IsNullOrEmpty(activeVpnName)) activeVpnName = label;
                        }
                    }
                }
            }

            excluded.Sort();
            activeNames.Sort(StringComparer.OrdinalIgnoreCase);
            if (!fullTunnelVpnActive && activeNames.Count > 0)
            {
                activeVpnName = activeNames[0];
            }
            excludedIfIndices = excluded.ToArray();
            if (activeNames.Count == 0 && excludedIfIndices.Length == 0)
            {
                fingerprintToken = "none";
            }
            else
            {
                // Canonical noise-free fingerprint (depends only on full/split mode, sorted VPN names, and sorted excluded ifIndices)
                fingerprintToken = (fullTunnelVpnActive ? "full:" : "split:") +
                                   string.Join(",", activeNames) + "|if=" + string.Join(",", excludedIfIndices);
            }
        }

        public static void RefreshVpnSymbiosisSnapshotNow()
        {
            if (Volatile.Read(ref _testOverrideSnapshot) != null)
                return;

            Interlocked.Increment(ref _vpnOsProbeCount);
            var list = new List<VpnAdapterProbeInfo>(8);
            uint bestIf8 = 0, bestIf1 = 0, bestIfWeb = 0;
            uint webProbeNetOrder = unchecked((uint)IPAddress.HostToNetworkOrder(
                unchecked((int)((93u << 24) | (184u << 16) | (216u << 8) | 34u)))); // 93.184.216.34
            try { WintunNative.GetBestInterface(0x08080808u, out bestIf8); } catch { bestIf8 = 0; }
            try { WintunNative.GetBestInterface(0x01010101u, out bestIf1); } catch { bestIf1 = 0; }
            try { WintunNative.GetBestInterface(webProbeNetOrder, out bestIfWeb); } catch { bestIfWeb = 0; }
            uint defaultRouteOwnerIf = PhysicalInterfaceRouter.QueryLowestMetricDefaultIpv4IfIndex();

            bool enumSucceeded = false;
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    try
                    {
                        if (ni.OperationalStatus != OperationalStatus.Up) continue;
                        if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                        if (IsOwnNetPulseTunnelAdapter(ni.Name, ni.Description)) continue;
                        if (!IsExcludedTunnelOrVpnAdapter(ni.Name, ni.Description)) continue;

                        uint v4If = 0, v6If = 0, v4Addr = 0;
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
                            if (props.UnicastAddresses != null)
                            {
                                foreach (UnicastIPAddressInformation ua in props.UnicastAddresses)
                                {
                                    if (ua.Address != null && ua.Address.AddressFamily == AddressFamily.InterNetwork)
                                    {
                                        byte[] ab = ua.Address.GetAddressBytes();
                                        if (ab.Length == 4)
                                        {
                                            uint hOrder = ((uint)ab[0] << 24) | ((uint)ab[1] << 16) | ((uint)ab[2] << 8) | ab[3];
                                            if (hOrder == WintunHybridEngine.TunnelIpv4HostOrder)
                                            {
                                                v4Addr = hOrder;
                                                break;
                                            }
                                            if (v4Addr == 0u) v4Addr = hOrder;
                                        }
                                    }
                                }
                            }
                            if (props.GatewayAddresses != null && props.GatewayAddresses.Count > 0)
                                hasGw = true;
                        }

                        if (IsOwnNetPulseTunnelAdapter(ni.Name, ni.Description, v4Addr)) continue;

                        list.Add(new VpnAdapterProbeInfo
                        {
                            Name = ni.Name,
                            Description = ni.Description,
                            IsUp = true,
                            Ipv4IfIndex = v4If,
                            Ipv6IfIndex = v6If,
                            HasDefaultGateway = hasGw,
                            Ipv4AddressHostOrder = v4Addr
                        });
                    }
                    catch { }
                }
                enumSucceeded = true;
            }
            catch { }

            if (!enumSucceeded)
                return;

            bool evalFull;
            string evalName, evalFp;
            uint[] evalExcluded;
            EvaluateVpnAdapters(
                list.ToArray(), bestIf8, bestIf1, bestIfWeb, defaultRouteOwnerIf,
                out evalFull, out evalName, out evalExcluded, out evalFp);

            bool hasAnyVpn = evalFull || !string.IsNullOrEmpty(evalName);
            var nextSnap = new VpnSymbiosisSnapshot(evalFull, hasAnyVpn, evalExcluded, evalName, evalFp);
            bool shouldFire = false;
            bool fireFull = false;
            string fireName = "";
            lock (_vpnCacheLock)
            {
                if (Volatile.Read(ref _testOverrideSnapshot) != null)
                    return;
                Volatile.Write(ref _vpnSnapshot, nextSnap);
                Volatile.Write(ref _vpnHasRefreshedOnce, 1);
                NotifyVpnSymbiosisIfChangedLocked(nextSnap, out shouldFire, out fireFull, out fireName);
            }
            if (shouldFire)
            {
                RaiseVpnSymbiosisChangedSafe(fireFull, fireName, isRealOsTransition: true);
            }
        }

        /// <summary>
        /// Lock-free hot-path reader (&lt;10 ns). Never touches NetworkInterface.GetAllNetworkInterfaces() or locks.
        /// Refresh happens strictly via background 30s fallback timer (15s during active VPN sync) + NetworkAddressChanged (75ms) + explicit startup/resume calls.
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

        /// <summary>
        /// Internet-route-only VPN token for DohResolver.GetActiveNetworkFingerprint():
        /// ONLY changes when a Full-Tunnel VPN takes/releases the default internet route.
        /// Split/overlay LAN mesh adapters (Radmin VPN, Hamachi, ZeroTier, Tailscale) NEVER change the
        /// default ISP route and therefore NEVER trigger spurious DNS/WSS/ISP-cache wipes!
        /// </summary>
        public static string GetInternetRouteVpnFingerprintToken()
        {
            VpnSymbiosisSnapshot snap = GetVpnSymbiosisSnapshot();
            if (!snap.FullTunnelVpnActive) return "none";
            string name = string.IsNullOrWhiteSpace(snap.ActiveVpnName) ? "vpn" : snap.ActiveVpnName.Trim();
            return "full:" + name;
        }

        // ---------------------------------------------------------------------------------------------
        // Read-only coexistence telemetry (zero system mutation, never on a packet hot path).
        // Surfaces split-tunnel VPNs, local VPN/DNS daemons and enabled browser proxy/VPN extensions in
        // /status + diagnostics WITHOUT touching FullTunnelVpnActive / canonical fingerprint (vpn=none stays
        // stable so learned ISP strategies are never wiped by harmless split-tunnel/overlay software).
        // ---------------------------------------------------------------------------------------------

        public sealed class CoexistenceSnapshot
        {
            public static readonly CoexistenceSnapshot Empty =
                new CoexistenceSnapshot("", new string[0], new string[0], "", false);

            public readonly string SplitVpn;
            public readonly string[] Hints;
            public readonly string[] BrowserVpnExtensions;
            public readonly string ExternalDpiTool;
            public readonly bool Ready;

            public CoexistenceSnapshot(string splitVpn, string[] hints, string[] browserVpnExtensions, string externalDpiTool, bool ready)
            {
                SplitVpn = splitVpn ?? "";
                Hints = hints ?? new string[0];
                BrowserVpnExtensions = browserVpnExtensions ?? new string[0];
                ExternalDpiTool = externalDpiTool ?? "";
                Ready = ready;
            }

            public bool HasAnything
            {
                get
                {
                    return SplitVpn.Length > 0 || Hints.Length > 0 || BrowserVpnExtensions.Length > 0 || ExternalDpiTool.Length > 0;
                }
            }

            public string ToSummary()
            {
                var parts = new List<string>(4);
                if (SplitVpn.Length > 0) parts.Add("split-VPN: " + SplitVpn);
                if (Hints.Length > 0) parts.Add("локальные VPN/DNS: " + string.Join(", ", Hints));
                if (ExternalDpiTool.Length > 0) parts.Add("внешний DPI-обход: " + ExternalDpiTool);
                if (BrowserVpnExtensions.Length > 0) parts.Add("прокси/VPN-расширения браузера: " + string.Join("; ", BrowserVpnExtensions));
                return string.Join(" | ", parts.ToArray());
            }
        }

        internal const int CoexistenceRefreshIntervalMs = 30000;
        private static CoexistenceSnapshot _coexistenceSnapshot = CoexistenceSnapshot.Empty;
        private static long _coexistenceRefreshedTicks;
        private static int _coexistenceRefreshInFlight;

        // lower-case process image name (without .exe) -> label
        private static readonly string[][] CoexistenceProcessLabels = new string[][]
        {
            new[] { "ag_dns", "ag_dns" },
            new[] { "amneziavpn-service", "AmneziaVPN" },
            new[] { "amneziavpn", "AmneziaVPN" },
            new[] { "notvpnservice", "NotVPN" },
            new[] { "vpnus-service", "VPNUS" },
            new[] { "happd", "Happ" },
            new[] { "warp-svc", "Cloudflare WARP (service)" },
            new[] { "rvcontrolsvc", "Radmin VPN" },
            new[] { "tailscaled", "Tailscale" },
            new[] { "zerotier-one_x64", "ZeroTier" },
            new[] { "openvpnserv", "OpenVPN" },
            new[] { "wireguard", "WireGuard" },
            new[] { "nekoray", "NekoRay" },
            new[] { "sing-box", "sing-box" },
            new[] { "xray", "Xray" },
            new[] { "v2ray", "V2Ray" },
            new[] { "clash", "Clash" },
            new[] { "mihomo", "Mihomo" }
        };

        private static readonly string[][] CoexistenceDriverServices = new string[][]
        {
            new[] { "AmneziaVPNSplitTunnel", "AmneziaVPNSplitTunnel" },
            new[] { "RvNetMP60", "Radmin VPN (driver)" },
            new[] { "tap0901", "TAP-Windows" },
            new[] { "wintun", "Wintun" }
        };

        public static CoexistenceSnapshot GetCoexistenceSnapshot()
        {
            long last = Interlocked.Read(ref _coexistenceRefreshedTicks);
            long now = Stopwatch.GetTimestamp();
            bool stale = last == 0 || (now - last) < 0 ||
                         (now - last) > (long)CoexistenceRefreshIntervalMs * Stopwatch.Frequency / 1000L;
            if (stale && Interlocked.CompareExchange(ref _coexistenceRefreshInFlight, 1, 0) == 0)
            {
                Task.Run(() =>
                {
                    try { RefreshCoexistenceSnapshotCore(); }
                    catch { }
                    finally { Interlocked.Exchange(ref _coexistenceRefreshInFlight, 0); }
                });
            }
            return Volatile.Read(ref _coexistenceSnapshot) ?? CoexistenceSnapshot.Empty;
        }

        public static CoexistenceSnapshot RefreshCoexistenceSnapshotNow()
        {
            while (Interlocked.CompareExchange(ref _coexistenceRefreshInFlight, 1, 0) != 0)
            {
                Thread.Sleep(10);
            }
            try { return RefreshCoexistenceSnapshotCore(); }
            finally { Interlocked.Exchange(ref _coexistenceRefreshInFlight, 0); }
        }

        private static CoexistenceSnapshot RefreshCoexistenceSnapshotCore()
        {
            string splitVpn = "";
            try
            {
                VpnSymbiosisSnapshot vs = GetVpnSymbiosisSnapshot();
                if (vs != null && !vs.FullTunnelVpnActive && vs.HasAnyThirdPartyVpn)
                    splitVpn = vs.ActiveVpnName ?? "";
            }
            catch { }

            var runningNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                Process[] all = Process.GetProcesses();
                for (int i = 0; i < all.Length; i++)
                {
                    try { runningNames.Add(all[i].ProcessName); } catch { }
                    try { all[i].Dispose(); } catch { }
                }
            }
            catch { }

            var hints = new List<string>(8);
            for (int i = 0; i < CoexistenceProcessLabels.Length; i++)
            {
                if (runningNames.Contains(CoexistenceProcessLabels[i][0]) && !hints.Contains(CoexistenceProcessLabels[i][1]))
                    hints.Add(CoexistenceProcessLabels[i][1]);
            }
            for (int i = 0; i < CoexistenceDriverServices.Length; i++)
            {
                try
                {
                    using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + CoexistenceDriverServices[i][0], false))
                    {
                        if (k == null) continue;
                        object start = k.GetValue("Start");
                        // Auto/System/Boot/Demand drivers that can be loaded (4 = Disabled).
                        if (start is int && (int)start >= 0 && (int)start <= 3 && !hints.Contains(CoexistenceDriverServices[i][1]))
                            hints.Add(CoexistenceDriverServices[i][1]);
                    }
                }
                catch { }
            }

            string dpiTool = "";
            try { dpiTool = DetectRunningExternalDpiTool(); } catch { }

            var extensions = new List<string>(4);
            try { CollectBrowserProxyExtensions(extensions, runningNames); } catch { }

            var snap = new CoexistenceSnapshot(splitVpn, hints.ToArray(), extensions.ToArray(), dpiTool, true);
            Volatile.Write(ref _coexistenceSnapshot, snap);
            Interlocked.Exchange(ref _coexistenceRefreshedTicks, Stopwatch.GetTimestamp());
            return snap;
        }

        private static void CollectBrowserProxyExtensions(List<string> result, HashSet<string> runningNames)
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(localAppData)) return;

            string[][] browsers = new string[][]
            {
                new[] { "Chrome", @"Google\Chrome\User Data", "chrome" },
                new[] { "Yandex", @"Yandex\YandexBrowser\User Data", "browser" },
                new[] { "Edge", @"Microsoft\Edge\User Data", "msedge" },
                new[] { "Brave", @"BraveSoftware\Brave-Browser\User Data", "brave" }
            };

            for (int b = 0; b < browsers.Length; b++)
            {
                // Browser VPN/proxy extensions only matter while that browser is actually running.
                if (!runningNames.Contains(browsers[b][2])) continue;
                string userData = Path.Combine(localAppData, browsers[b][1]);
                if (!Directory.Exists(userData)) continue;

                var profiles = new List<string>(2);
                profiles.Add("Default");
                string lastUsed = TryReadChromiumLastUsedProfile(Path.Combine(userData, "Local State"));
                if (!string.IsNullOrEmpty(lastUsed) && !profiles.Contains(lastUsed)) profiles.Add(lastUsed);

                for (int p = 0; p < profiles.Count; p++)
                {
                    string secPrefs = Path.Combine(userData, profiles[p], "Secure Preferences");
                    string text = TryReadSmallSharedTextFile(secPrefs, 16 * 1024 * 1024);
                    if (text == null) continue;
                    List<string> names = ParseEnabledBrowserProxyExtensions(text);
                    for (int n = 0; n < names.Count; n++)
                    {
                        string label = browsers[b][0] + "/" + profiles[p] + ": " + names[n];
                        if (!result.Contains(label)) result.Add(label);
                    }
                }
            }
        }

        private static string TryReadSmallSharedTextFile(string path, long maxBytes)
        {
            try
            {
                if (!File.Exists(path)) return null;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (fs.Length <= 0 || fs.Length > maxBytes) return null;
                    using (var sr = new StreamReader(fs, System.Text.Encoding.UTF8, true))
                        return sr.ReadToEnd();
                }
            }
            catch
            {
                return null;
            }
        }

        private static string TryReadChromiumLastUsedProfile(string localStatePath)
        {
            string text = TryReadSmallSharedTextFile(localStatePath, 8 * 1024 * 1024);
            if (string.IsNullOrEmpty(text)) return null;
            const string token = "\"last_used\"";
            int idx = text.IndexOf(token, StringComparison.Ordinal);
            if (idx < 0) return null;
            int q1 = text.IndexOf('"', idx + token.Length);
            if (q1 < 0) return null;
            int q2 = text.IndexOf('"', q1 + 1);
            if (q2 <= q1 + 1 || q2 - q1 > 64) return null;
            string name = text.Substring(q1 + 1, q2 - q1 - 1);
            if (name.IndexOfAny(new[] { '\\', '/', ':', '.' }) >= 0) return null;
            return name;
        }

        private struct JsonMemberSpan
        {
            public string Key;
            public int ValStart;
            public int ValEnd; // exclusive
        }

        private static int JsonStringEndIndex(string s, int quoteIdx)
        {
            for (int i = quoteIdx + 1; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\\') { i++; continue; }
                if (c == '"') return i;
            }
            return -1;
        }

        // Returns index just after the JSON value starting at i (after optional whitespace), or -1 if malformed.
        private static int JsonSkipValueEnd(string s, int i, int limit)
        {
            while (i < limit && char.IsWhiteSpace(s[i])) i++;
            if (i >= limit) return -1;
            char c = s[i];
            if (c == '"')
            {
                int e = JsonStringEndIndex(s, i);
                return e < 0 ? -1 : e + 1;
            }
            if (c == '{' || c == '[')
            {
                int depth = 0;
                for (; i < limit; i++)
                {
                    char ch = s[i];
                    if (ch == '"')
                    {
                        i = JsonStringEndIndex(s, i);
                        if (i < 0) return -1;
                        continue;
                    }
                    if (ch == '{' || ch == '[') depth++;
                    else if (ch == '}' || ch == ']')
                    {
                        depth--;
                        if (depth == 0) return i + 1;
                    }
                }
                return -1;
            }
            while (i < limit && s[i] != ',' && s[i] != '}' && s[i] != ']') i++;
            return i;
        }

        // Enumerates top-level members of the object at s[objStart] == '{' whose closing brace index is objClose.
        private static List<JsonMemberSpan> JsonEnumerateMembers(string s, int objStart, int objClose)
        {
            var list = new List<JsonMemberSpan>();
            int i = objStart + 1;
            while (i < objClose)
            {
                while (i < objClose && (char.IsWhiteSpace(s[i]) || s[i] == ',')) i++;
                if (i >= objClose || s[i] != '"') break;
                int ke = JsonStringEndIndex(s, i);
                if (ke < 0) break;
                string key = s.Substring(i + 1, ke - i - 1);
                i = ke + 1;
                while (i < objClose && char.IsWhiteSpace(s[i])) i++;
                if (i >= objClose || s[i] != ':') break;
                i++;
                while (i < objClose && char.IsWhiteSpace(s[i])) i++;
                int vs = i;
                int ve = JsonSkipValueEnd(s, i, objClose);
                if (ve < 0) break;
                list.Add(new JsonMemberSpan { Key = key, ValStart = vs, ValEnd = ve });
                i = ve;
            }
            return list;
        }

        private static bool JsonTryGetObjectMember(string s, int objStart, int objClose, string key, out JsonMemberSpan member)
        {
            member = default(JsonMemberSpan);
            if (objStart < 0 || objClose <= objStart || s[objStart] != '{') return false;
            List<JsonMemberSpan> members = JsonEnumerateMembers(s, objStart, objClose);
            for (int i = 0; i < members.Count; i++)
            {
                if (string.Equals(members[i].Key, key, StringComparison.Ordinal))
                {
                    member = members[i];
                    return true;
                }
            }
            return false;
        }

        private static string JsonUnescapeString(string s, int quoteIdx, int endExclusive)
        {
            var sb = new System.Text.StringBuilder(Math.Max(8, endExclusive - quoteIdx));
            for (int i = quoteIdx + 1; i < endExclusive - 1; i++)
            {
                char c = s[i];
                if (c != '\\' || i + 1 >= endExclusive - 1) { sb.Append(c); continue; }
                char esc = s[++i];
                switch (esc)
                {
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'u':
                        int code;
                        if (i + 4 < endExclusive &&
                            int.TryParse(s.Substring(i + 1, 4), System.Globalization.NumberStyles.HexNumber,
                                System.Globalization.CultureInfo.InvariantCulture, out code))
                        {
                            sb.Append((char)code);
                            i += 4;
                        }
                        break;
                    default: sb.Append(esc); break;
                }
            }
            return sb.ToString();
        }

        private static bool JsonArrayContainsString(string s, int arrStart, int arrEndExclusive, string value)
        {
            if (arrStart < 0 || arrStart >= s.Length || s[arrStart] != '[') return false;
            int i = arrStart + 1;
            while (i < arrEndExclusive - 1)
            {
                while (i < arrEndExclusive - 1 && (char.IsWhiteSpace(s[i]) || s[i] == ',')) i++;
                if (i >= arrEndExclusive - 1) break;
                int ve = JsonSkipValueEnd(s, i, arrEndExclusive - 1);
                if (ve < 0) break;
                if (s[i] == '"' && string.Equals(JsonUnescapeString(s, i, ve), value, StringComparison.Ordinal))
                    return true;
                i = ve;
            }
            return false;
        }

        private static bool IsChromiumExtensionEntryDisabled(string s, int entryStart, int entryClose)
        {
            JsonMemberSpan m;
            if (JsonTryGetObjectMember(s, entryStart, entryClose, "state", out m))
            {
                string raw = s.Substring(m.ValStart, m.ValEnd - m.ValStart).Trim();
                if (raw == "0") return true;
            }
            if (JsonTryGetObjectMember(s, entryStart, entryClose, "disable_reasons", out m))
            {
                string raw = s.Substring(m.ValStart, m.ValEnd - m.ValStart).Trim();
                if (raw.Length > 0 && raw[0] == '[')
                {
                    for (int i = 1; i < raw.Length; i++)
                    {
                        if (char.IsWhiteSpace(raw[i])) continue;
                        return raw[i] != ']';
                    }
                    return false;
                }
                long reasons;
                if (long.TryParse(raw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out reasons))
                    return reasons != 0;
            }
            return false;
        }

        /// <summary>
        /// Lightweight, allocation-bounded scan of a Chromium "Secure Preferences" JSON document that returns the
        /// display names of ENABLED extensions holding the "proxy" permission (browser VPN / proxy extensions).
        /// Tolerates duplicate / case-colliding keys that crash strict JSON parsers (Yandex Browser).
        /// </summary>
        internal static List<string> ParseEnabledBrowserProxyExtensions(string json)
        {
            var result = new List<string>(4);
            if (string.IsNullOrEmpty(json)) return result;
            try
            {
                int rootStart = json.IndexOf('{');
                int rootClose = json.LastIndexOf('}');
                JsonMemberSpan ext, settings;
                if (rootStart < 0 || rootClose <= rootStart ||
                    !JsonTryGetObjectMember(json, rootStart, rootClose, "extensions", out ext) ||
                    !JsonTryGetObjectMember(json, ext.ValStart, ext.ValEnd - 1, "settings", out settings) ||
                    json[settings.ValStart] != '{')
                    return result;

                List<JsonMemberSpan> entries = JsonEnumerateMembers(json, settings.ValStart, settings.ValEnd - 1);
                for (int e = 0; e < entries.Count; e++)
                {
                    int es = entries[e].ValStart;
                    int ec = entries[e].ValEnd - 1;
                    if (es >= json.Length || json[es] != '{' || ec <= es) continue;
                    if (IsChromiumExtensionEntryDisabled(json, es, ec)) continue;

                    JsonMemberSpan manifest;
                    if (!JsonTryGetObjectMember(json, es, ec, "manifest", out manifest) || json[manifest.ValStart] != '{')
                        continue;
                    int ms = manifest.ValStart;
                    int mc = manifest.ValEnd - 1;

                    JsonMemberSpan perms;
                    if (!JsonTryGetObjectMember(json, ms, mc, "permissions", out perms) ||
                        !JsonArrayContainsString(json, perms.ValStart, perms.ValEnd, "proxy"))
                        continue;

                    string name = "";
                    JsonMemberSpan nameSpan;
                    if (JsonTryGetObjectMember(json, ms, mc, "name", out nameSpan) && json[nameSpan.ValStart] == '"')
                        name = JsonUnescapeString(json, nameSpan.ValStart, nameSpan.ValEnd).Trim();
                    if (name.Length == 0 || name.StartsWith("__MSG_", StringComparison.Ordinal))
                        name = entries[e].Key;
                    if (name.Length > 60) name = name.Substring(0, 59) + "…";
                    if (!result.Contains(name)) result.Add(name);
                }
            }
            catch { }
            return result;
        }

        private static readonly object _canonicalFpCacheLock = new object();
        private static string _cachedCanonicalNicBaseFp;
        private static long _cachedCanonicalNicBaseTicks;

        public static void InvalidateCanonicalFingerprintCache()
        {
            lock (_canonicalFpCacheLock)
            {
                _cachedCanonicalNicBaseFp = null;
                _cachedCanonicalNicBaseTicks = 0;
            }
        }

        /// <summary>
        /// Single unified canonical network fingerprint shared by IspFingerprinter.GetCurrentNetworkFingerprint()
        /// and DohResolver.GetActiveNetworkFingerprint().
        /// Combines active physical NIC IPv4 addresses + stable gateways (stripping volatile IPv6 %scopeId,
        /// preferring IPv4 gateways, ignoring virtual/VPN/NetPulse TUN adapters) with the internet-route-only
        /// VPN token (GetInternetRouteVpnFingerprintToken) so IspStrategyCore never flaps or wipes learned strategies.
        /// </summary>
        public static string BuildCanonicalNetworkFingerprint()
        {
            string baseFp = null;
            long nowTicks = Stopwatch.GetTimestamp();
            lock (_canonicalFpCacheLock)
            {
                if (!string.IsNullOrEmpty(_cachedCanonicalNicBaseFp) &&
                    _cachedCanonicalNicBaseTicks != 0 &&
                    (nowTicks - _cachedCanonicalNicBaseTicks) >= 0 &&
                    (nowTicks - _cachedCanonicalNicBaseTicks) < (2L * Stopwatch.Frequency))
                {
                    baseFp = _cachedCanonicalNicBaseFp;
                }
            }

            if (baseFp == null)
            {
                try
                {
                    var entries = new List<string>(4);
                    foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                    {
                        if (ni.OperationalStatus != OperationalStatus.Up) continue;
                        if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                            ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                        if (IsIgnoredVirtualAdapter(ni.Name, ni.Description)) continue;

                        IPInterfaceProperties props = ni.GetIPProperties();
                        if (props == null || props.GatewayAddresses == null || props.GatewayAddresses.Count == 0) continue;

                        var ips = new List<string>(4);
                        foreach (UnicastIPAddressInformation ua in props.UnicastAddresses)
                        {
                            if (ua.Address != null && ua.Address.AddressFamily == AddressFamily.InterNetwork &&
                                !IPAddress.IsLoopback(ua.Address))
                            {
                                ips.Add(ua.Address.ToString());
                            }
                        }

                        var gwsV4 = new List<string>(4);
                        var gwsV6 = new List<string>(4);
                        foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                        {
                            if (gw.Address != null && !IPAddress.IsLoopback(gw.Address) &&
                                !gw.Address.Equals(IPAddress.Any) && !gw.Address.Equals(IPAddress.IPv6Any))
                            {
                                if (gw.Address.AddressFamily == AddressFamily.InterNetwork)
                                {
                                    gwsV4.Add(gw.Address.ToString());
                                }
                                else if (gw.Address.AddressFamily == AddressFamily.InterNetworkV6)
                                {
                                    // Strip volatile Windows %scopeId (e.g. %17 vs %18 on virtual NIC churn)
                                    string gwStr = gw.Address.ToString();
                                    int pct = gwStr.IndexOf('%');
                                    if (pct > 0) gwStr = gwStr.Substring(0, pct);
                                    gwsV6.Add(gwStr);
                                }
                            }
                        }

                        // Prefer stable IPv4 gateway(s); only include IPv6 gateways if the adapter has no IPv4 gateway
                        // so link-local IPv6 RA / scope churn never invalidates ISP caches or resets pools.
                        var gws = gwsV4.Count > 0 ? gwsV4 : gwsV6;
                        if (ips.Count == 0 && gws.Count == 0) continue;
                        ips.Sort(StringComparer.Ordinal);
                        gws.Sort(StringComparer.Ordinal);
                        entries.Add(ni.Id + "|" + string.Join(",", ips) + "|" + string.Join(",", gws));
                    }

                    if (entries.Count == 0)
                    {
                        baseFp = "none";
                    }
                    else
                    {
                        entries.Sort(StringComparer.Ordinal);
                        baseFp = string.Join(";", entries);
                    }

                    lock (_canonicalFpCacheLock)
                    {
                        _cachedCanonicalNicBaseFp = baseFp;
                        _cachedCanonicalNicBaseTicks = Stopwatch.GetTimestamp();
                    }
                }
                catch
                {
                    return "none";
                }
            }

            if (string.Equals(baseFp, "none", StringComparison.Ordinal))
                return "none";

            return baseFp + "|vpn=" + GetInternetRouteVpnFingerprintToken();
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
            Interlocked.Exchange(ref _lastMtuDetectedUtcTicks, DateTime.UtcNow.Ticks);
            return minMtu;
        }

        public static int GetCachedOrRefreshActiveMtu(int maxAgeMs = 5000)
        {
            long lastTicks = Interlocked.Read(ref _lastMtuDetectedUtcTicks);
            int cached = Volatile.Read(ref _lastDetectedMtu);
            if (lastTicks > 0 && cached >= 576 && cached <= 9000 &&
                (DateTime.UtcNow.Ticks - lastTicks) <= (long)Math.Max(0, maxAgeMs) * TimeSpan.TicksPerMillisecond)
            {
                return cached;
            }
            return RefreshActiveMtu();
        }

        public static int RefreshActiveMtu()
        {
            List<string> ids;
            int mtu = DetectActiveInterfaceMtu(out ids);
            PacketDesyncCodec.SetActiveInterfaceMtu(mtu);
            return mtu;
        }

        /// <summary>
        /// Applies safe low-latency network &amp; game optimizations (1ms timer, Path-MTU sync, and when Admin:
        /// MMCSS NetworkThrottlingIndex=0xFFFFFFFF + SystemResponsiveness=0, AFD FastSendDatagramThreshold/FastCopyReceiveThreshold=65536,
        /// and per-NIC TcpAckFrequency=1 + TCPNoDelay=1 — all backed up for 100% clean restore on Stop/Exit).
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
                    _timerBoostAllowedByPolicy = false;
                    if (_applyOwnsTimer)
                    {
                        _applyOwnsTimer = false;
                        ReleaseTimerResolution();
                    }
                    else
                    {
                        ReleaseAllTimerResolution();
                    }
                    // Keep process EcoQoS / MemoryPriority / Interactive GC locked while bypass runs
                    // so disabling registry tweaks never exposes NetPulse to Win11 tray throttling or LOH bloat.
                    DisableProcessEcoQoSLocked();
                    ApplyProcessMemoryPriorityLocked();
                    ApplyInteractiveGcPolicyLocked();
                    EnsureAntiThrottleGuardTimerLocked();
                    _lastSummary = "MTU " + mtu;
                    return _lastSummary;
                }

                // Gate global timeBeginPeriod(1) strictly on active game or dedicated voice app (ref-counted, OS-friendly idle).
                _timerBoostAllowedByPolicy = true;
                bool activeForTimer = IsGameOrVoiceActiveForTimerBoost();
                if (activeForTimer && !_applyOwnsTimer)
                {
                    _applyOwnsTimer = true;
                    AcquireTimerResolution();
                }
                else if (!activeForTimer && _applyOwnsTimer)
                {
                    _applyOwnsTimer = false;
                    ReleaseTimerResolution();
                }

                DisableProcessEcoQoSLocked();
                ApplyProcessMemoryPriorityLocked();
                ApplyInteractiveGcPolicyLocked();
                EnsureAntiThrottleGuardTimerLocked();

                bool isAdmin = WinDivertNative.IsAdministrator();
                int tunedNics = 0;
                bool mmcssOk = false;
                bool afdOk = false;

                if (isAdmin)
                {
                    mmcssOk = ApplyMmcssLowLatency();
                    afdOk = ApplyAfdLowLatency();
                    tunedNics = ApplyNicLowLatency(activeNics);
                    _kernelTweaksApplied = mmcssOk || afdOk || tunedNics > 0;
                }

                if (_kernelTweaksApplied)
                {
                    _lastSummary = (activeForTimer ? "1ms · " : "") + "AFD 64KB · MMCSS · NoDelay (" + Math.Max(1, tunedNics) + " NIC) · MTU " + mtu;
                }
                else
                {
                    _lastSummary = (activeForTimer ? "1ms таймер · " : "") + "MTU " + mtu;
                }
                return _lastSummary;
            }
        }

        public static void StopRuntimeBoostOnly()
        {
            lock (SyncLock)
            {
                _timerBoostAllowedByPolicy = false;
                _applyOwnsTimer = false;
                ReleaseAllTimerResolution();
                DisposeTrayReassertTimersLocked();
                DisposeAntiThrottleGuardTimerLocked();
                RestoreProcessEcoQoSLocked();
                _memoryPriorityLocked = false;
                RestoreGcLatencyModeLocked();
            }
            if (!WinDivertEngine.IsAnyInstanceRunning && !WintunHybridEngine.IsAnyInstanceRunning)
            {
                RestoreProcessPriorityNormalSafe();
            }
        }

        /// <summary>
        /// Startup crash recovery: if a previous NetPulse run died while HKLM MMCSS/AFD/NIC tweaks
        /// were backed up under HKCU\Software\NetPulse\NetAccelBackup, restore original values now.
        /// Call only after acquiring the single-instance mutex.
        /// </summary>
        public static bool RecoverOrphanedSystemTweaksIfAny()
        {
            if (!WinDivertNative.IsAdministrator()) return false;
            bool recovered = false;
            lock (SyncLock)
            {
                string[] backupPaths = new string[] { BackupRootPath, LegacyBackupRootPath };
                for (int i = 0; i < backupPaths.Length; i++)
                {
                    string bp = backupPaths[i];
                    try
                    {
                        bool exists = false;
                        using (RegistryKey backup = Registry.CurrentUser.OpenSubKey(bp, false))
                        {
                            if (backup != null)
                            {
                                exists = true;
                                using (RegistryKey mmcss = Registry.LocalMachine.OpenSubKey(MmcssKeyPath, true))
                                using (RegistryKey afd = Registry.LocalMachine.OpenSubKey(AfdParametersKeyPath, true))
                                {
                                    RestoreFromBackupKeys(
                                        mmcss,
                                        afd,
                                        nicId => Registry.LocalMachine.OpenSubKey(TcpInterfacesKeyPath + "\\" + nicId, true),
                                        backup);
                                }
                            }
                        }
                        if (exists)
                        {
                            try { Registry.CurrentUser.DeleteSubKeyTree(bp, false); } catch { }
                            Program.AppendStartupLog("Recovered orphaned NetAccelBackup from " + bp);
                            recovered = true;
                        }
                    }
                    catch (Exception ex)
                    {
                        Program.AppendStartupLog("RecoverOrphanedSystemTweaksIfAny(" + bp + ") error: " + ex.Message);
                    }
                }
                _kernelTweaksApplied = false;
                _nicHardwareTweaksApplied = false;
            }
            return recovered;
        }

        /// <summary>
        /// Restores any backed-up Windows MMCSS, AFD, and per-NIC registry values cleanly on Stop/Exit or when disabled.
        /// </summary>
        public static void RestoreSystemTweaks()
        {
            lock (SyncLock)
            {
                _timerBoostAllowedByPolicy = false;
                _applyOwnsTimer = false;
                ReleaseAllTimerResolution();
                DisposeTrayReassertTimersLocked();
                DisposeAntiThrottleGuardTimerLocked();
                RestoreProcessEcoQoSLocked();
                _memoryPriorityLocked = false;
                RestoreGcLatencyModeLocked();
                if (!WinDivertNative.IsAdministrator())
                {
                    _kernelTweaksApplied = false;
                }
                else
                {
                    try
                    {
                        using (RegistryKey backup = Registry.CurrentUser.OpenSubKey(BackupRootPath, false))
                        {
                            if (backup != null)
                            {
                                using (RegistryKey mmcss = Registry.LocalMachine.OpenSubKey(MmcssKeyPath, true))
                                using (RegistryKey afd = Registry.LocalMachine.OpenSubKey(AfdParametersKeyPath, true))
                                {
                                    RestoreFromBackupKeys(
                                        mmcss,
                                        afd,
                                        nicId => Registry.LocalMachine.OpenSubKey(TcpInterfacesKeyPath + "\\" + nicId, true),
                                        backup);
                                }
                            }
                        }
                        try { Registry.CurrentUser.DeleteSubKeyTree(BackupRootPath, false); } catch { }
                    }
                    catch { }
                    _kernelTweaksApplied = false;
                    _nicHardwareTweaksApplied = false;
                }
            }
            if (!WinDivertEngine.IsAnyInstanceRunning && !WintunHybridEngine.IsAnyInstanceRunning)
            {
                RestoreProcessPriorityNormalSafe();
            }
        }

        private static void RestoreFromBackupKeys(
            RegistryKey mmcss,
            RegistryKey afd,
            Func<string, RegistryKey> openNicKey,
            RegistryKey backup)
        {
            if (backup == null) return;

            if (mmcss != null)
            {
                RestoreDwordValue(mmcss, backup, "NetworkThrottlingIndex");
                RestoreDwordValue(mmcss, backup, "SystemResponsiveness");
            }

            if (afd != null)
            {
                using (RegistryKey afdBackup = backup.OpenSubKey("Afd", false))
                {
                    if (afdBackup != null)
                    {
                        RestoreDwordValue(afd, afdBackup, "FastSendDatagramThreshold");
                        RestoreDwordValue(afd, afdBackup, "FastCopyReceiveThreshold");
                    }
                }
            }

            if (openNicKey != null)
            {
                using (RegistryKey nicBackup = backup.OpenSubKey("Nics", false))
                {
                    if (nicBackup != null)
                    {
                        foreach (string nicId in nicBackup.GetSubKeyNames())
                        {
                            using (RegistryKey nb = nicBackup.OpenSubKey(nicId, false))
                            using (RegistryKey nicKey = openNicKey(nicId))
                            {
                                if (nb != null && nicKey != null)
                                {
                                    RestoreDwordValue(nicKey, nb, "TcpAckFrequency");
                                    RestoreDwordValue(nicKey, nb, "TCPNoDelay");
                                    RestoreDwordValue(nicKey, nb, "TcpDelAckTicks");
                                }
                            }
                        }
                    }
                }
            }

            RestoreNicClassHardwareValues(
                backup,
                subKeyName => Registry.LocalMachine.OpenSubKey(NicClassRootKeyPath + "\\" + subKeyName, true));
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

        private static void ApplyMmcssValuesToKey(RegistryKey mmcss, RegistryKey backup)
        {
            BackupIfUnset(backup, mmcss, "NetworkThrottlingIndex");
            BackupIfUnset(backup, mmcss, "SystemResponsiveness");
            // 0xFFFFFFFF disables Windows multimedia audio network throttling; SystemResponsiveness=0 removes background cap
            mmcss.SetValue("NetworkThrottlingIndex", unchecked((int)0xFFFFFFFF), RegistryValueKind.DWord);
            mmcss.SetValue("SystemResponsiveness", MmcssSystemResponsivenessTarget, RegistryValueKind.DWord);
        }

        private static void ApplyAfdValuesToKey(RegistryKey afd, RegistryKey afdBackup)
        {
            BackupIfUnset(afdBackup, afd, "FastSendDatagramThreshold");
            BackupIfUnset(afdBackup, afd, "FastCopyReceiveThreshold");
            afd.SetValue("FastSendDatagramThreshold", AfdFastThresholdBytes, RegistryValueKind.DWord);
            afd.SetValue("FastCopyReceiveThreshold", AfdFastThresholdBytes, RegistryValueKind.DWord);
        }

        private static void ApplyNicValuesToKey(RegistryKey nicKey, RegistryKey nicBackup)
        {
            BackupIfUnset(nicBackup, nicKey, "TcpAckFrequency");
            BackupIfUnset(nicBackup, nicKey, "TCPNoDelay");
            BackupIfUnset(nicBackup, nicKey, "TcpDelAckTicks");
            nicKey.SetValue("TcpAckFrequency", 1, RegistryValueKind.DWord);
            nicKey.SetValue("TCPNoDelay", 1, RegistryValueKind.DWord);
            nicKey.SetValue("TcpDelAckTicks", 0, RegistryValueKind.DWord);
        }

        private static bool ApplyMmcssLowLatency()
        {
            try
            {
                using (RegistryKey mmcss = Registry.LocalMachine.OpenSubKey(MmcssKeyPath, true))
                using (RegistryKey backup = Registry.CurrentUser.CreateSubKey(BackupRootPath))
                {
                    if (mmcss == null || backup == null) return false;
                    ApplyMmcssValuesToKey(mmcss, backup);
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool ApplyAfdLowLatency()
        {
            try
            {
                using (RegistryKey afd = Registry.LocalMachine.CreateSubKey(AfdParametersKeyPath))
                using (RegistryKey afdBackup = Registry.CurrentUser.CreateSubKey(BackupRootPath + @"\Afd"))
                {
                    if (afd == null || afdBackup == null) return false;
                    ApplyAfdValuesToKey(afd, afdBackup);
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
                                        ApplyNicValuesToKey(nicKey, nb);
                                        count++;
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return count;
        }

        /// <summary>
        /// Verifies the full MMCSS + AFD + per-NIC TCP backup &amp; restore contract in an isolated HKCU sandbox key
        /// without modifying real HKLM system keys during automated self-tests.
        /// </summary>
        internal static bool VerifyRegistryBackupRestoreContractForTest(out string error)
        {
            error = null;
            string testRoot = @"Software\NetPulse\SelfTest_NetAccel_" + Process.GetCurrentProcess().Id + "_" + Guid.NewGuid().ToString("N").Substring(0, 6);
            try
            {
                using (RegistryKey root = Registry.CurrentUser.CreateSubKey(testRoot))
                using (RegistryKey mmcss = root.CreateSubKey("Mmcss"))
                using (RegistryKey afd = root.CreateSubKey("Afd"))
                using (RegistryKey nics = root.CreateSubKey("Nics"))
                using (RegistryKey nic1 = nics.CreateSubKey("{TEST-NIC-0001}"))
                using (RegistryKey backup = root.CreateSubKey("Backup"))
                using (RegistryKey afdBackup = backup.CreateSubKey("Afd"))
                using (RegistryKey nicBackupRoot = backup.CreateSubKey("Nics"))
                using (RegistryKey nic1Backup = nicBackupRoot.CreateSubKey("{TEST-NIC-0001}"))
                {
                    // Seed mixed pre-existing & absent values to verify BOTH restore-original and delete-added!
                    mmcss.SetValue("NetworkThrottlingIndex", 10, RegistryValueKind.DWord);
                    mmcss.SetValue("SystemResponsiveness", 20, RegistryValueKind.DWord);
                    afd.SetValue("FastSendDatagramThreshold", 1024, RegistryValueKind.DWord);
                    // FastCopyReceiveThreshold intentionally absent
                    nic1.SetValue("TcpAckFrequency", 2, RegistryValueKind.DWord);
                    // TCPNoDelay intentionally absent

                    ApplyMmcssValuesToKey(mmcss, backup);
                    ApplyAfdValuesToKey(afd, afdBackup);
                    ApplyNicValuesToKey(nic1, nic1Backup);

                    // Second idempotent apply must NOT overwrite saved original backup!
                    ApplyMmcssValuesToKey(mmcss, backup);
                    ApplyAfdValuesToKey(afd, afdBackup);
                    ApplyNicValuesToKey(nic1, nic1Backup);

                    if (Convert.ToInt32(mmcss.GetValue("NetworkThrottlingIndex")) != unchecked((int)0xFFFFFFFF) ||
                        Convert.ToInt32(mmcss.GetValue("SystemResponsiveness")) != 0)
                    {
                        error = "MMCSS values not applied (expected 0xFFFFFFFF and 0)";
                        return false;
                    }
                    if (Convert.ToInt32(afd.GetValue("FastSendDatagramThreshold")) != 65536 ||
                        Convert.ToInt32(afd.GetValue("FastCopyReceiveThreshold")) != 65536)
                    {
                        error = "AFD 65536 thresholds not applied";
                        return false;
                    }
                    if (Convert.ToInt32(nic1.GetValue("TcpAckFrequency")) != 1 ||
                        Convert.ToInt32(nic1.GetValue("TCPNoDelay")) != 1 ||
                        Convert.ToInt32(nic1.GetValue("TcpDelAckTicks")) != 0)
                    {
                        error = "Per-NIC TcpAckFrequency=1 / TCPNoDelay=1 / TcpDelAckTicks=0 not applied";
                        return false;
                    }

                    RestoreFromBackupKeys(mmcss, afd, id => nics.OpenSubKey(id, true), backup);

                    if (Convert.ToInt32(mmcss.GetValue("NetworkThrottlingIndex")) != 10 ||
                        Convert.ToInt32(mmcss.GetValue("SystemResponsiveness")) != 20)
                    {
                        error = "MMCSS original values not restored";
                        return false;
                    }
                    if (Convert.ToInt32(afd.GetValue("FastSendDatagramThreshold")) != 1024 ||
                        afd.GetValue("FastCopyReceiveThreshold") != null)
                    {
                        error = "AFD original/absent values not restored cleanly";
                        return false;
                    }
                    if (Convert.ToInt32(nic1.GetValue("TcpAckFrequency")) != 2 ||
                        nic1.GetValue("TCPNoDelay") != null ||
                        nic1.GetValue("TcpDelAckTicks") != null)
                    {
                        error = "Per-NIC original/absent values not restored cleanly";
                        return false;
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
            finally
            {
                try { Registry.CurrentUser.DeleteSubKeyTree(testRoot, false); } catch { }
            }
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
            object svc = null;
            object root = null;
            object task = null;
            try
            {
                Type schedType = Type.GetTypeFromProgID("Schedule.Service");
                if (schedType == null) return false;
                svc = Activator.CreateInstance(schedType);
                schedType.InvokeMember("Connect", System.Reflection.BindingFlags.InvokeMethod, null, svc, null);
                root = schedType.InvokeMember("GetFolder", System.Reflection.BindingFlags.InvokeMethod, null, svc, new object[] { "\\" });
                if (root == null) return false;
                task = root.GetType().InvokeMember("GetTask", System.Reflection.BindingFlags.InvokeMethod, null, root, new object[] { taskName });
                return task != null;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (task != null) { try { Marshal.FinalReleaseComObject(task); } catch { } }
                if (root != null) { try { Marshal.FinalReleaseComObject(root); } catch { } }
                if (svc != null) { try { Marshal.FinalReleaseComObject(svc); } catch { } }
            }
        }

        private static bool TryRegisterScheduledTaskCom(string taskName, string xml)
        {
            if (string.IsNullOrEmpty(taskName) || string.IsNullOrEmpty(xml)) return false;
            object svc = null;
            object root = null;
            object task = null;
            try
            {
                Type schedType = Type.GetTypeFromProgID("Schedule.Service");
                if (schedType == null) return false;
                svc = Activator.CreateInstance(schedType);
                schedType.InvokeMember("Connect", System.Reflection.BindingFlags.InvokeMethod, null, svc, null);
                root = schedType.InvokeMember("GetFolder", System.Reflection.BindingFlags.InvokeMethod, null, svc, new object[] { "\\" });
                if (root == null) return false;
                // TASK_CREATE_OR_UPDATE = 6, TASK_LOGON_INTERACTIVE_TOKEN = 3
                task = root.GetType().InvokeMember("RegisterTask", System.Reflection.BindingFlags.InvokeMethod, null, root,
                    new object[] { taskName, xml, 6, null, null, 3, null });
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (task != null) { try { Marshal.FinalReleaseComObject(task); } catch { } }
                if (root != null) { try { Marshal.FinalReleaseComObject(root); } catch { } }
                if (svc != null) { try { Marshal.FinalReleaseComObject(svc); } catch { } }
            }
        }

        private static void TryDeleteScheduledTaskCom(string taskName)
        {
            if (string.IsNullOrEmpty(taskName)) return;
            object svc = null;
            object root = null;
            try
            {
                Type schedType = Type.GetTypeFromProgID("Schedule.Service");
                if (schedType == null) return;
                svc = Activator.CreateInstance(schedType);
                schedType.InvokeMember("Connect", System.Reflection.BindingFlags.InvokeMethod, null, svc, null);
                root = schedType.InvokeMember("GetFolder", System.Reflection.BindingFlags.InvokeMethod, null, svc, new object[] { "\\" });
                if (root != null)
                {
                    root.GetType().InvokeMember("DeleteTask", System.Reflection.BindingFlags.InvokeMethod, null, root, new object[] { taskName, 0 });
                }
            }
            catch { }
            finally
            {
                if (root != null) { try { Marshal.FinalReleaseComObject(root); } catch { } }
                if (svc != null) { try { Marshal.FinalReleaseComObject(svc); } catch { } }
            }
        }

        // --- GearUp-style optional, fully reversible physical NIC hardware tuning (Registry only, zero netsh breakage) ---

        public static bool AreNicHardwareTweaksApplied => _nicHardwareTweaksApplied;

        /// <summary>
        /// Safely tunes active physical NIC NDIS advanced properties (*EEE=0, EEELinkAdvertisement=0,
        /// ULPMode=0, *InterruptModeration=0, *FlowControl=0, *RSS=1)
        /// via Registry (Admin required). Properties unsupported by the driver are silently skipped.
        /// Original values are backed up under HKCU\Software\NetPulse\NetAccelBackup\NicClass and automatically
        /// restored on Exit / RestoreSystemTweaks() / startup crash recovery. Does NOT bounce live NICs.
        /// </summary>
        public static int ApplyOptionalNicHardwareTweaks(
            bool disableEee = true,
            bool disableInterruptModeration = true,
            bool enableRss = true)
        {
            if (!WinDivertNative.IsAdministrator()) return 0;
            if (!disableEee && !disableInterruptModeration && !enableRss) return 0;

            int tunedCount = 0;
            lock (SyncLock)
            {
                try
                {
                    List<string> activeAdapterIds;
                    DetectActiveInterfaceMtu(out activeAdapterIds);
                    if (activeAdapterIds == null || activeAdapterIds.Count == 0) return 0;

                    var activeSet = new HashSet<string>(activeAdapterIds, StringComparer.OrdinalIgnoreCase);
                    using (RegistryKey classRoot = Registry.LocalMachine.OpenSubKey(NicClassRootKeyPath, false))
                    using (RegistryKey backupRoot = Registry.CurrentUser.CreateSubKey(BackupRootPath + @"\NicClass"))
                    {
                        if (classRoot == null || backupRoot == null) return 0;
                        foreach (string subName in classRoot.GetSubKeyNames())
                        {
                            if (subName.Length != 4) continue;
                            bool allDigits = true;
                            for (int i = 0; i < subName.Length; i++)
                            {
                                if (subName[i] < '0' || subName[i] > '9') { allDigits = false; break; }
                            }
                            if (!allDigits) continue;

                            try
                            {
                                using (RegistryKey nicKey = classRoot.OpenSubKey(subName, true))
                                {
                                    if (nicKey == null) continue;
                                    string cfgId = nicKey.GetValue("NetCfgInstanceId") as string;
                                    if (string.IsNullOrWhiteSpace(cfgId) || !activeSet.Contains(cfgId))
                                        continue;

                                    bool anyOnNic = false;
                                    string[] nicProps = new string[] { "*EEE", "EEELinkAdvertisement", "ULPMode", "*InterruptModeration", "*FlowControl", "*RSS" };
                                    string[] nicTargets = new string[] { "0", "0", "0", "0", "0", "1" };
                                    bool[] nicFlags = new bool[] { disableEee, disableEee, disableEee, disableInterruptModeration, disableInterruptModeration, enableRss };
                                    RegistryKey nicBackup = null;
                                    try
                                    {
                                        for (int pi = 0; pi < nicProps.Length; pi++)
                                        {
                                            if (!nicFlags[pi]) continue;
                                            if (TryApplySupportedNicStringProp(nicKey, () => nicBackup ?? (nicBackup = backupRoot.CreateSubKey(subName)), nicProps[pi], nicTargets[pi]))
                                                anyOnNic = true;
                                        }
                                    }
                                    finally
                                    {
                                        if (nicBackup != null) nicBackup.Dispose();
                                    }
                                    if (anyOnNic) tunedCount++;
                                }
                            }
                            catch { }
                        }
                    }
                    if (tunedCount > 0) _nicHardwareTweaksApplied = true;
                }
                catch { }
            }
            return tunedCount;
        }

        public static void RestoreOptionalNicHardwareTweaks()
        {
            if (!WinDivertNative.IsAdministrator())
            {
                _nicHardwareTweaksApplied = false;
                return;
            }
            lock (SyncLock)
            {
                try
                {
                    using (RegistryKey backup = Registry.CurrentUser.OpenSubKey(BackupRootPath, false))
                    {
                        if (backup != null)
                        {
                            RestoreNicClassHardwareValues(
                                backup,
                                subKeyName => Registry.LocalMachine.OpenSubKey(NicClassRootKeyPath + "\\" + subKeyName, true));
                        }
                    }
                    try { Registry.CurrentUser.DeleteSubKeyTree(BackupRootPath + @"\NicClass", false); } catch { }
                }
                catch { }
                _nicHardwareTweaksApplied = false;
            }
        }

        private static bool TryApplySupportedNicStringProp(RegistryKey nicKey, Func<RegistryKey> getNicBackup, string propName, string targetValue)
        {
            try
            {
                object existing = nicKey.GetValue(propName);
                bool hasEnumParam = false;
                bool targetAllowed = false;
                using (RegistryKey enumKey = nicKey.OpenSubKey(@"Ndi\params\" + propName + @"\enum", false))
                {
                    if (enumKey != null)
                    {
                        hasEnumParam = true;
                        targetAllowed = enumKey.GetValue(targetValue) != null;
                    }
                }

                if (hasEnumParam)
                {
                    if (!targetAllowed) return false;
                }
                else
                {
                    if (existing == null) return false;
                }

                RegistryKey nicBackup = getNicBackup();
                if (nicBackup == null) return false;

                string savedFlag = propName + "_Saved";
                if (nicBackup.GetValue(savedFlag) == null)
                {
                    if (existing == null)
                    {
                        nicBackup.SetValue(savedFlag, 0, RegistryValueKind.DWord);
                    }
                    else
                    {
                        RegistryValueKind kind = nicKey.GetValueKind(propName);
                        nicBackup.SetValue(savedFlag, 1, RegistryValueKind.DWord);
                        nicBackup.SetValue(propName + "_Kind", (int)kind, RegistryValueKind.DWord);
                        if (kind == RegistryValueKind.DWord)
                        {
                            nicBackup.SetValue(propName + "_Orig", Convert.ToInt32(existing), RegistryValueKind.DWord);
                        }
                        else
                        {
                            nicBackup.SetValue(propName + "_Orig", Convert.ToString(existing) ?? "", RegistryValueKind.String);
                        }
                    }
                }

                RegistryValueKind writeKind = existing != null ? nicKey.GetValueKind(propName) : RegistryValueKind.String;
                if (writeKind == RegistryValueKind.DWord)
                {
                    int targetDw;
                    if (!int.TryParse(targetValue, out targetDw)) return false;
                    nicKey.SetValue(propName, targetDw, RegistryValueKind.DWord);
                }
                else
                {
                    nicKey.SetValue(propName, targetValue, RegistryValueKind.String);
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static void RestoreNicClassHardwareValues(RegistryKey backup, Func<string, RegistryKey> openNicClassKey)
        {
            if (backup == null || openNicClassKey == null) return;
            try
            {
                using (RegistryKey nicClassBackup = backup.OpenSubKey("NicClass", false))
                {
                    if (nicClassBackup == null) return;
                    string[] props = new string[] { "*EEE", "EEELinkAdvertisement", "ULPMode", "*InterruptModeration", "*FlowControl", "*RSS" };
                    foreach (string subName in nicClassBackup.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey nb = nicClassBackup.OpenSubKey(subName, false))
                            using (RegistryKey nicKey = openNicClassKey(subName))
                            {
                                if (nb == null || nicKey == null) continue;
                                for (int i = 0; i < props.Length; i++)
                                {
                                    string prop = props[i];
                                    object saved = nb.GetValue(prop + "_Saved");
                                    if (saved == null) continue;
                                    if (Convert.ToInt32(saved) == 1)
                                    {
                                        object orig = nb.GetValue(prop + "_Orig");
                                        if (orig != null)
                                        {
                                            object kindObj = nb.GetValue(prop + "_Kind");
                                            RegistryValueKind restoreKind = kindObj != null
                                                ? (RegistryValueKind)Convert.ToInt32(kindObj)
                                                : RegistryValueKind.String;
                                            if (restoreKind == RegistryValueKind.DWord)
                                            {
                                                nicKey.SetValue(prop, Convert.ToInt32(orig), RegistryValueKind.DWord);
                                            }
                                            else
                                            {
                                                nicKey.SetValue(prop, Convert.ToString(orig) ?? "", RegistryValueKind.String);
                                            }
                                        }
                                    }
                                    else
                                    {
                                        try { nicKey.DeleteValue(prop, false); } catch { }
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // --- Lightweight Game Process Detector (Toolhelp32 snapshot — zero Process/SafeHandle leaks) ---

        private const uint TH32CS_SNAPPROCESS = 0x00000002u;
        private static readonly IntPtr InvalidSnapshotHandle = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public UIntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static readonly Dictionary<string, string> KnownGameExes =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "cs2", "CS2" },
                { "valorant-win64-shipping", "Valorant" },
                { "valorant", "Valorant" },
                { "deadbydaylight-win64-shipping", "Dead by Daylight" },
                { "deadbydaylight-egs-shipping", "Dead by Daylight" },
                { "deadbydaylight-wingdk-shipping", "Dead by Daylight" },
                { "deadbydaylight", "Dead by Daylight" },
                { "fortniteclient-win64-shipping", "Fortnite" },
                { "fortnite", "Fortnite" },
                { "robloxplayerbeta", "Roblox" },
                { "robloxplayerlauncher", "Roblox" },
                { "dota2", "Dota 2" },
                { "r5apex", "Apex Legends" },
                { "r5apex_dx12", "Apex Legends" },
                { "tslgame", "PUBG" },
                { "tslgame_be", "PUBG" },
                { "escapefromtarkov", "Escape from Tarkov" },
                { "escapefromtarkov_be", "Escape from Tarkov" },
                { "rustclient", "Rust" },
                { "overwatch", "Overwatch" },
                { "warframe.x64", "Warframe" },
                { "warframe", "Warframe" },
                { "genshinimpact", "Genshin Impact" },
                { "yuanshen", "Genshin Impact" },
                { "minecraft.windows", "Minecraft" },
                { "league of legends", "League of Legends" },
                { "leagueclientux", "League of Legends" },
                { "leagueclient", "League of Legends" }
            };

        private static readonly HashSet<string> KnownDedicatedVoiceExes =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "ts3client_win64",
                "ts3client_win32",
                "ts5client",
                "mumble",
                "ventrilo"
            };

        private static bool IsGameOrVoiceActiveForTimerBoost()
        {
            Func<bool> testHook = ActiveGameOrVoiceOverrideForTest;
            if (testHook != null) return testHook();

            string found = DetectRunningGameOrVoiceProcess();
            return !string.IsNullOrEmpty(found);
        }

        public static void SyncTimerResolutionForActiveGameOrVoice()
        {
            bool shouldHold;
            lock (SyncLock)
            {
                if (!_timerBoostAllowedByPolicy)
                {
                    if (_applyOwnsTimer)
                    {
                        _applyOwnsTimer = false;
                        ReleaseTimerResolution();
                    }
                    return;
                }
                shouldHold = IsGameOrVoiceActiveForTimerBoost();
                if (shouldHold && !_applyOwnsTimer)
                {
                    _applyOwnsTimer = true;
                    AcquireTimerResolution();
                }
                else if (!shouldHold && _applyOwnsTimer)
                {
                    _applyOwnsTimer = false;
                    ReleaseTimerResolution();
                }
            }
        }

        internal static bool TryMatchGameProcessName(string exeFile, out string displayName)
        {
            displayName = null;
            if (string.IsNullOrEmpty(exeFile)) return false;
            string stem = exeFile.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? exeFile.Substring(0, exeFile.Length - 4)
                : exeFile;
            return KnownGameExes.TryGetValue(stem, out displayName);
        }

        private static string DetectRunningGameOrVoiceProcess()
        {
            string game = DetectRunningGameProcess();
            if (!string.IsNullOrEmpty(game)) return game;

            IntPtr hSnap = IntPtr.Zero;
            try
            {
                hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (hSnap != IntPtr.Zero && hSnap != InvalidSnapshotHandle)
                {
                    var pe = new PROCESSENTRY32W();
                    pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                    if (Process32FirstW(hSnap, ref pe))
                    {
                        do
                        {
                            string exe = pe.szExeFile;
                            if (string.IsNullOrEmpty(exe)) continue;
                            string stem = exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                                ? exe.Substring(0, exe.Length - 4)
                                : exe;
                            if (KnownDedicatedVoiceExes.Contains(stem))
                                return stem;
                        } while (Process32NextW(hSnap, ref pe));
                    }
                }
            }
            catch { }
            finally
            {
                if (hSnap != IntPtr.Zero && hSnap != InvalidSnapshotHandle)
                {
                    try { CloseHandle(hSnap); } catch { }
                }
            }
            return null;
        }

        /// <summary>
        /// Lightweight Toolhelp32 scan returning the display name of any running popular game
        /// (cached for 2s to avoid per-tick overhead), or null if none is detected.
        /// </summary>
        public static string DetectRunningGameProcess()
        {
            long nowTs = Stopwatch.GetTimestamp();
            long prevTs = Interlocked.Read(ref _lastGameDetectTimestamp);
            if (prevTs != 0 && nowTs >= prevTs &&
                (nowTs - prevTs) < (GameDetectCacheMs * Stopwatch.Frequency) / 1000L)
            {
                return Volatile.Read(ref _cachedRunningGameName);
            }

            string found = null;
            IntPtr hSnap = IntPtr.Zero;
            try
            {
                hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (hSnap != IntPtr.Zero && hSnap != InvalidSnapshotHandle)
                {
                    var pe = new PROCESSENTRY32W();
                    pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                    if (Process32FirstW(hSnap, ref pe))
                    {
                        do
                        {
                            string display;
                            if (TryMatchGameProcessName(pe.szExeFile, out display))
                            {
                                found = display;
                                break;
                            }
                        } while (Process32NextW(hSnap, ref pe));
                    }
                }
            }
            catch { }
            finally
            {
                if (hSnap != IntPtr.Zero && hSnap != InvalidSnapshotHandle)
                {
                    try { CloseHandle(hSnap); } catch { }
                }
            }

            Volatile.Write(ref _cachedRunningGameName, found);
            Interlocked.Exchange(ref _lastGameDetectTimestamp, nowTs);
            return found;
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

                try { NetworkAccelerator.InvalidateCanonicalFingerprintCache(); } catch { }
                try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                string resumeFp = null;
                try { resumeFp = NetworkAccelerator.BuildCanonicalNetworkFingerprint(); } catch { }
                try { DohResolver.OnPowerResume(); } catch { }
                try { IspStrategyCore.OnPowerResume(resumeFp); } catch { }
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
