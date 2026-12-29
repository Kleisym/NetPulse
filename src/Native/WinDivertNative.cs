using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32;

namespace NetPulse.Bypass
{
    public enum WinDivertLayer : int
    {
        Network = 0,
        NetworkForward = 1,
        Flow = 2,
        Socket = 3,
        Reflect = 4
    }

    public enum WinDivertShutdownHow : int
    {
        Recv = 1,
        Send = 2,
        Both = 3
    }

    public enum WinDivertParam : int
    {
        QueueLength = 0,
        QueueTime = 1,
        QueueSize = 2,
        VersionMajor = 3,
        VersionMinor = 4
    }

    /// <summary>
    /// ABI-exact 80-byte WINDIVERT_ADDRESS structure matching WinDivert 2.2.2 (windivert.h).
    /// </summary>
    [StructLayout(LayoutKind.Explicit, Size = 80)]
    public struct WinDivertAddress
    {
        [FieldOffset(0)] public long Timestamp;
        [FieldOffset(8)] public uint Flags;
        [FieldOffset(12)] public uint Reserved2;
        [FieldOffset(16)] public uint NetworkIfIdx;
        [FieldOffset(20)] public uint NetworkSubIfIdx;

        public byte Layer
        {
            get => (byte)(Flags & 0xFFu);
            set => Flags = (Flags & ~0xFFu) | value;
        }

        public byte Event
        {
            get => (byte)((Flags >> 8) & 0xFFu);
            set => Flags = (Flags & ~(0xFFu << 8)) | ((uint)value << 8);
        }

        public bool Sniffed
        {
            get => (Flags & (1u << 16)) != 0;
            set => Flags = value ? (Flags | (1u << 16)) : (Flags & ~(1u << 16));
        }

        public bool Outbound
        {
            get => (Flags & (1u << 17)) != 0;
            set => Flags = value ? (Flags | (1u << 17)) : (Flags & ~(1u << 17));
        }

        public bool Loopback
        {
            get => (Flags & (1u << 18)) != 0;
            set => Flags = value ? (Flags | (1u << 18)) : (Flags & ~(1u << 18));
        }

        public bool Impostor
        {
            get => (Flags & (1u << 19)) != 0;
            set => Flags = value ? (Flags | (1u << 19)) : (Flags & ~(1u << 19));
        }

        public bool IPv6
        {
            get => (Flags & (1u << 20)) != 0;
            set => Flags = value ? (Flags | (1u << 20)) : (Flags & ~(1u << 20));
        }

        public bool IPChecksum
        {
            get => (Flags & (1u << 21)) != 0;
            set => Flags = value ? (Flags | (1u << 21)) : (Flags & ~(1u << 21));
        }

        public bool TCPChecksum
        {
            get => (Flags & (1u << 22)) != 0;
            set => Flags = value ? (Flags | (1u << 22)) : (Flags & ~(1u << 22));
        }

        public bool UDPChecksum
        {
            get => (Flags & (1u << 23)) != 0;
            set => Flags = value ? (Flags | (1u << 23)) : (Flags & ~(1u << 23));
        }
    }

    /// <summary>
    /// Official signed WinDivert 2.2.2 native loader, embedded resource extractor, P/Invoke wrapper, and UAC helper.
    /// </summary>
    public static class WinDivertNative
    {
        public static readonly IntPtr InvalidHandleValue = new IntPtr(-1);
        public const int AddressSizeBytes = 80;

        public const ulong HelperNoIpChecksum = 1;
        public const ulong HelperNoIcmpChecksum = 2;
        public const ulong HelperNoIcmpv6Checksum = 4;
        public const ulong HelperNoTcpChecksum = 8;
        public const ulong HelperNoUdpChecksum = 16;

        public const int FwpErrorInUse = unchecked((int)0x8032000A);

        private const uint SC_MANAGER_CONNECT = 0x0001;
        private const uint SERVICE_QUERY_STATUS = 0x0004;
        private const uint SERVICE_STOP = 0x0020;
        private const uint SERVICE_DELETE = 0x00010000;
        private const uint SERVICE_CONTROL_STOP = 0x00000001;
        private const uint SERVICE_RUNNING = 0x00000004;

        private const uint TH32CS_SNAPPROCESS = 0x00000002u;
        private static readonly int CurrentPid = Process.GetCurrentProcess().Id;

        private static readonly string[] BlockingAntiCheatServices = new string[]
        {
            "EasyAntiCheat_EOSSys",
            "EasyAntiCheatSys",
            "BEDaisy",
            "vgk",
            "EAAntiCheat",
            "atvi-randgrid_sr",
            "npggsvc",
            "xhunter1",
            "ACE-BASE",
            "AntiCheatExpert"
        };

        private static readonly string[] TransientGameAntiCheatServices = new string[]
        {
            "EasyAntiCheat_EOSSys",
            "EasyAntiCheatSys",
            "BEDaisy",
            "EAAntiCheat",
            "atvi-randgrid_sr",
            "npggsvc",
            "xhunter1",
            "ACE-BASE",
            "AntiCheatExpert"
        };

        private static readonly HashSet<string> KnownGameProcessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "DeadByDaylight-Win64-Shipping",
            "DeadByDaylight-EGS-Shipping",
            "DeadByDaylight",
            "cs2",
            "csgo",
            "VALORANT-Win64-Shipping",
            "RobloxPlayerBeta",
            "dota2",
            "FortniteClient-Win64-Shipping",
            "r5apex",
            "r5apex_dx12",
            "TslGame",
            "EscapeFromTarkov",
            "RustClient",
            "Overwatch",
            "League of Legends",
            "RainbowSix",
            "Warframe.x64",
            "helldivers2",
            "GTA5",
            "bf2042",
            "bfv",
            "cod",
            "ModernWarfare",
            "Minecraft.Windows",
            "Destiny2",
            "RocketLeague",
            "PathOfExileSteam",
            "PathOfExile_x64",
            "Wow",
            "ffxiv_dx11"
        };

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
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

        private static readonly string[] CompetingWinDivertProcessNames = new string[]
        {
            "winws",
            "winws2",
            "goodbyedpi",
            "goodbyedpi64"
        };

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

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManagerW(string machineName, string databaseName, uint dwAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryServiceStatus(IntPtr hService, out SERVICE_STATUS lpServiceStatus);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseServiceHandle(IntPtr hSCObject);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ControlService(IntPtr hService, uint dwControl, out SERVICE_STATUS lpServiceStatus);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeleteService(IntPtr hService);

        private static readonly object LoadLock = new object();
        private static bool _loaded;
        private static string _loadedDir;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibraryW(string lpLibFileName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetDllDirectoryW(string lpPathName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsWow64Process2(IntPtr hProcess, out ushort pProcessMachine, out ushort pNativeMachine);

        private static int _arm64OsCache = -1;

        public static bool IsWindowsArm64()
        {
            int cached = _arm64OsCache;
            if (cached >= 0) return cached == 1;

            bool isArm64 = false;
            try
            {
                ushort procMachine, nativeMachine;
                if (IsWow64Process2(Process.GetCurrentProcess().Handle, out procMachine, out nativeMachine))
                {
                    // IMAGE_FILE_MACHINE_ARM64 = 0xAA64
                    if (nativeMachine == 0xAA64) isArm64 = true;
                }
            }
            catch
            {
                // Pre-Win10-1709 (Win7/Win8/Win8.1) has no IsWow64Process2 — check environment vars
                try
                {
                    string arch = Environment.GetEnvironmentVariable("PROCESSOR_ARCHITECTURE") ?? "";
                    string archW64 = Environment.GetEnvironmentVariable("PROCESSOR_ARCHITEW6432") ?? "";
                    if (arch.IndexOf("ARM64", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        archW64.IndexOf("ARM64", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        isArm64 = true;
                    }
                }
                catch { }
            }

            _arm64OsCache = isArm64 ? 1 : 0;
            return isArm64;
        }

        public static bool IsPathPureAscii(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            for (int i = 0; i < path.Length; i++)
            {
                char c = path[i];
                if (c < 0x20 || c > 0x7E) return false;
            }
            return true;
        }

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertRecv(IntPtr handle, byte[] pPacket, uint packetLen, out uint pRecvLen, ref WinDivertAddress pAddr);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertSend(IntPtr handle, byte[] pPacket, uint packetLen, out uint pSendLen, ref WinDivertAddress pAddr);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertRecvEx(
            IntPtr handle,
            byte[] pPacket,
            uint packetLen,
            out uint pRecvLen,
            ulong flags,
            [In, Out] WinDivertAddress[] pAddr,
            ref uint pAddrLen,
            IntPtr lpOverlapped);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertSendEx(
            IntPtr handle,
            byte[] pPacket,
            uint packetLen,
            out uint pSendLen,
            ulong flags,
            [In] WinDivertAddress[] pAddr,
            uint addrLen,
            IntPtr lpOverlapped);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertShutdown(IntPtr handle, int how);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertClose(IntPtr handle);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertSetParam(IntPtr handle, int param, ulong value);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertHelperCalcChecksums(byte[] pPacket, uint packetLen, ref WinDivertAddress pAddr, ulong flags);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true, CharSet = CharSet.Ansi)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertHelperCompileFilter(string filter, int layer, IntPtr obj, uint objLen, out IntPtr errorStr, out uint errorPos);

        [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true, CharSet = CharSet.Ansi)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WinDivertHelperEvalFilter(string filter, byte[] pPacket, uint packetLen, ref WinDivertAddress pAddr);

        public static bool IsAdministrator()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    var principal = new WindowsPrincipal(id);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool TryRestartElevated(string arguments, out bool userCancelled, out string error)
        {
            userCancelled = false;
            error = null;
            try
            {
                string exePath = Process.GetCurrentProcess().MainModule?.FileName;
                if (string.IsNullOrEmpty(exePath))
                {
                    exePath = Assembly.GetExecutingAssembly().Location;
                }

                var psi = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = arguments ?? "",
                    UseShellExecute = true,
                    Verb = "runas",
                    WorkingDirectory = Path.GetDirectoryName(exePath) ?? Environment.CurrentDirectory
                };

                Process.Start(psi);
                return true;
            }
            catch (Win32Exception ex)
            {
                if (ex.NativeErrorCode == 1223) // ERROR_CANCELLED
                {
                    userCancelled = true;
                }
                error = ex.Message;
                return false;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public const string NativeCacheVersion = "v6.0.0";
        public const string DriverBinaryCacheDirName = "windivert-2.2.2";

        public static string ActiveNativeDir
        {
            get { lock (LoadLock) { return _loadedDir; } }
        }

        public static string GetPrimaryNativeCacheDir()
        {
            string[] dirs = GetOrderedNativeCacheDirs();
            if (dirs.Length > 0) return dirs[0];
            string commonAppData = "";
            try { commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData); } catch { }
            return !string.IsNullOrWhiteSpace(commonAppData)
                ? Path.Combine(commonAppData, "NetPulse", "drivers", DriverBinaryCacheDirName)
                : Path.Combine(AppDomain.CurrentDomain.BaseDirectory ?? ".", "drivers", DriverBinaryCacheDirName);
        }

        public static string[] BuildOrderedNativeCacheDirs(
            string localAppData, string commonAppData, string tempPath, bool proc64, bool os64)
        {
            string archSub = proc64 ? "x64" : "x86";
            bool sameArch = (proc64 == os64);

            var list = new System.Collections.Generic.List<string>(2);
            string localDir = !string.IsNullOrWhiteSpace(localAppData)
                ? (sameArch
                    ? Path.Combine(localAppData, "NetPulse", "drivers", DriverBinaryCacheDirName)
                    : Path.Combine(localAppData, "NetPulse", "drivers", DriverBinaryCacheDirName, archSub))
                : null;
            string commonDir = !string.IsNullOrWhiteSpace(commonAppData)
                ? (sameArch
                    ? Path.Combine(commonAppData, "NetPulse", "drivers", DriverBinaryCacheDirName)
                    : Path.Combine(commonAppData, "NetPulse", "drivers", DriverBinaryCacheDirName, archSub))
                : null;

            // On PCs with Cyrillic/Unicode usernames (e.g. C:\Users\Максим\AppData\Local), Windows SCM / SYSTEM
            // can fail to load WinDivert64.sys with Win32 Error 2/5/123. Prefer pure-ASCII C:\ProgramData first!
            // v6.3 AV cleanliness: zero %TEMP% driver cache fallback.
            bool localIsAscii = IsPathPureAscii(localDir);
            if (!localIsAscii && !string.IsNullOrWhiteSpace(commonDir))
            {
                list.Add(commonDir);
                if (!string.IsNullOrWhiteSpace(localDir)) list.Add(localDir);
            }
            else
            {
                if (!string.IsNullOrWhiteSpace(localDir)) list.Add(localDir);
                if (!string.IsNullOrWhiteSpace(commonDir)) list.Add(commonDir);
            }
            return list.ToArray();
        }

        private static string[] GetOrderedNativeCacheDirs()
        {
            bool proc64 = (IntPtr.Size == 8);
            bool os64 = Environment.Is64BitOperatingSystem;
            string localAppData = "";
            string commonAppData = "";
            try { localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData); } catch { }
            try { commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData); } catch { }
            return BuildOrderedNativeCacheDirs(localAppData, commonAppData, "", proc64, os64);
        }

        /// <summary>
        /// Silently extracts embedded signed WinDivert 2.2.2 native binaries (WinDivert.dll, WinDivert64.sys,
        /// WinDivert32.sys) into version-stable %LOCALAPPDATA%\NetPulse\drivers\windivert-2.2.2\ (or pure-ASCII %ProgramData% on
        /// Cyrillic/Unicode user profiles so SYSTEM/SCM can always load the kernel driver without err=1072 churn), verifies SHA-256 +
        /// file size before reusing existing files, and loads WinDivert.dll by full path via SetDllDirectoryW + LoadLibraryW.
        /// </summary>
        public static bool EnsureNativeLoaded(out string activeDir, out string error)
        {
            lock (LoadLock)
            {
                if (_loaded)
                {
                    activeDir = _loadedDir;
                    error = null;
                    return true;
                }

                bool proc64 = (IntPtr.Size == 8);
                bool os64 = Environment.Is64BitOperatingSystem;
                string[] candidateDirs = GetOrderedNativeCacheDirs();
                string dllRes = proc64 ? "WinDivert.x64.dll" : "WinDivert.x86.dll";
                string activeSysRes = os64 ? "WinDivert.WinDivert64.sys" : "WinDivert.WinDivert32.sys";
                string activeSysName = os64 ? "WinDivert64.sys" : "WinDivert32.sys";

                string lastErr = "WinDivert embedded resources not found";
                foreach (string dir in candidateDirs)
                {
                    try
                    {
                        Directory.CreateDirectory(dir);
                        string dllPath = Path.Combine(dir, "WinDivert.dll");
                        string sys64Path = Path.Combine(dir, "WinDivert64.sys");
                        string sys32Path = Path.Combine(dir, "WinDivert32.sys");
                        string activeSysPath = Path.Combine(dir, activeSysName);

                        string extractErr;
                        if (!ExtractAndVerifyResource(dllRes, dllPath, out extractErr))
                        {
                            lastErr = extractErr;
                            continue;
                        }
                        if (!ExtractAndVerifyResource(activeSysRes, activeSysPath, out extractErr))
                        {
                            lastErr = extractErr;
                            continue;
                        }

                        // Best-effort also materialize the sibling arch driver so the cache directory is complete
                        string secondarySysRes = os64 ? "WinDivert.WinDivert32.sys" : "WinDivert.WinDivert64.sys";
                        string secondarySysPath = os64 ? sys32Path : sys64Path;
                        string ignoredErr;
                        ExtractAndVerifyResource(secondarySysRes, secondarySysPath, out ignoredErr);

                        if (!MatchesPeArchitecture(dllPath, proc64))
                        {
                            lastErr = "Extracted WinDivert.dll architecture mismatch at " + dllPath;
                            continue;
                        }

                        if (TryLoadDllFromDir(dir, dllPath, out lastErr))
                        {
                            _loaded = true;
                            _loadedDir = dir;
                            activeDir = _loadedDir;
                            error = null;
                            return true;
                        }
                    }
                    catch (Exception ex)
                    {
                        lastErr = ex.Message;
                    }
                }

                activeDir = null;
                error = lastErr;
                return false;
            }
        }

        private static bool TryLoadDllFromDir(string dir, string dllPath, out string error)
        {
            error = null;
            try { SetDllDirectoryW(dir); } catch { }
            IntPtr hMod = LoadLibraryW(dllPath);
            if (hMod != IntPtr.Zero)
            {
                return true;
            }
            int code = Marshal.GetLastWin32Error();
            error = "LoadLibrary(" + dllPath + ") failed with Win32 error " + code;
            return false;
        }

        private static bool ExtractAndVerifyResource(string resourceName, string targetPath, out string error)
        {
            error = null;
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream src = asm.GetManifestResourceStream(resourceName))
            {
                if (src == null)
                {
                    error = "Embedded resource missing: " + resourceName;
                    return false;
                }

                byte[] expectedBytes = ReadAllBytes(src);
                byte[] expectedHash = ComputeSha256(expectedBytes);

                if (File.Exists(targetPath) && FileMatchesSizeAndHash(targetPath, expectedBytes.Length, expectedHash))
                {
                    return true;
                }

                string tmp = targetPath + "." + Process.GetCurrentProcess().Id + "." + Guid.NewGuid().ToString("N").Substring(0, 6) + ".tmp";
                try
                {
                    using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.Read))
                    {
                        fs.Write(expectedBytes, 0, expectedBytes.Length);
                        fs.Flush(true);
                    }

                    if (File.Exists(targetPath))
                    {
                        try { File.Delete(targetPath); } catch { }
                    }

                    if (!File.Exists(targetPath))
                    {
                        File.Move(tmp, targetPath);
                    }
                    else
                    {
                        try { File.Delete(tmp); } catch { }
                    }
                }
                catch (Exception ex)
                {
                    try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                    error = "Failed to extract " + resourceName + " -> " + targetPath + ": " + ex.Message;
                    return false;
                }

                if (!File.Exists(targetPath) || !FileMatchesSizeAndHash(targetPath, expectedBytes.Length, expectedHash))
                {
                    error = "SHA-256 verification failed after extracting " + targetPath;
                    return false;
                }

                return true;
            }
        }

        private static byte[] ReadAllBytes(Stream stream)
        {
            using (var ms = new MemoryStream((int)Math.Max(0, stream.Length)))
            {
                stream.CopyTo(ms);
                return ms.ToArray();
            }
        }

        private static byte[] ComputeSha256(byte[] data)
        {
            using (var sha = SHA256.Create())
            {
                return sha.ComputeHash(data);
            }
        }

        private static bool FileMatchesSizeAndHash(string path, int expectedLength, byte[] expectedSha256)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (fs.Length != expectedLength) return false;
                    using (var sha = SHA256.Create())
                    {
                        byte[] actual = sha.ComputeHash(fs);
                        if (actual == null || actual.Length != expectedSha256.Length) return false;
                        for (int i = 0; i < actual.Length; i++)
                        {
                            if (actual[i] != expectedSha256[i]) return false;
                        }
                        return true;
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool MatchesPeArchitecture(string dllPath, bool expect64Bit)
        {
            try
            {
                using (var fs = new FileStream(dllPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var br = new BinaryReader(fs))
                {
                    if (fs.Length < 64) return false;
                    if (br.ReadUInt16() != 0x5A4D) return false; // MZ
                    fs.Position = 60;
                    int peOffset = br.ReadInt32();
                    if (peOffset < 0 || peOffset + 6 > fs.Length) return false;
                    fs.Position = peOffset;
                    if (br.ReadUInt32() != 0x00004550) return false; // PE\0\0
                    ushort machine = br.ReadUInt16();
                    return expect64Bit ? (machine == 0x8664) : (machine == 0x014C);
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool IsNetPulseProcessName(string processName)
        {
            return !string.IsNullOrEmpty(processName) &&
                processName.StartsWith("NetPulse", StringComparison.OrdinalIgnoreCase);
        }

        public static string DetectBlockingAntiCheats()
        {
            return DetectAntiCheatsCore(false);
        }

        public static string DetectDiagnosticAntiCheats()
        {
            return DetectAntiCheatsCore(true);
        }

        public static string DetectTransientGameAntiCheats()
        {
            IntPtr scm = IntPtr.Zero;
            try
            {
                scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
                if (scm == IntPtr.Zero) return "";
                for (int i = 0; i < TransientGameAntiCheatServices.Length; i++)
                {
                    if (IsServiceRunningOnScm(scm, TransientGameAntiCheatServices[i]))
                        return TransientGameAntiCheatServices[i];
                }
                return "";
            }
            catch
            {
                return "";
            }
            finally
            {
                if (scm != IntPtr.Zero) { try { CloseServiceHandle(scm); } catch { } }
            }
        }

        public static bool IsKnownGameProcessName(string processName)
        {
            if (string.IsNullOrEmpty(processName)) return false;
            string name = processName;
            if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                name = name.Substring(0, name.Length - 4);
            return KnownGameProcessNames.Contains(name);
        }

        public static void ScanProcessesToolhelp32(out int otherNetPulseCount, out string runningGameName)
        {
            otherNetPulseCount = 0;
            runningGameName = "";
            IntPtr snap = IntPtr.Zero;
            try
            {
                snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (snap == IntPtr.Zero || snap == InvalidHandleValue) return;
                var pe = new PROCESSENTRY32W();
                pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (!Process32FirstW(snap, ref pe)) return;
                DateTime nowUtc = DateTime.UtcNow;
                do
                {
                    int pid = unchecked((int)pe.th32ProcessID);
                    if (pid == 0 || pid == CurrentPid) continue;
                    string exe = pe.szExeFile ?? "";
                    if (exe.Length == 0) continue;
                    string baseName = exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        ? exe.Substring(0, exe.Length - 4)
                        : exe;
                    if (IsNetPulseProcessName(baseName))
                    {
                        bool isShortLived = false;
                        bool exited = false;
                        Process p = null;
                        try
                        {
                            p = Process.GetProcessById(pid);
                            try
                            {
                                if ((nowUtc - p.StartTime.ToUniversalTime()).TotalMilliseconds < 1500.0)
                                    isShortLived = true;
                            }
                            catch { }
                        }
                        catch (ArgumentException)
                        {
                            exited = true;
                        }
                        catch { }
                        finally
                        {
                            if (p != null) { try { p.Dispose(); } catch { } }
                        }
                        if (!exited && !isShortLived)
                            otherNetPulseCount++;
                    }
                    else if (runningGameName.Length == 0 && KnownGameProcessNames.Contains(baseName))
                    {
                        runningGameName = baseName;
                    }
                }
                while (Process32NextW(snap, ref pe));
            }
            catch { }
            finally
            {
                if (snap != IntPtr.Zero && snap != InvalidHandleValue)
                {
                    try { CloseHandle(snap); } catch { }
                }
            }
        }

        public static int CountOtherNetpulsesFast()
        {
            int others;
            string ignoredGame;
            ScanProcessesToolhelp32(out others, out ignoredGame);
            return others;
        }

        private static string DetectAntiCheatsCore(bool includeCoexistingAc)
        {
            var found = new List<string>();
            IntPtr scm = IntPtr.Zero;
            try
            {
                scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
                if (scm != IntPtr.Zero)
                {
                    for (int i = 0; i < BlockingAntiCheatServices.Length; i++)
                    {
                        if (IsServiceRunningOnScm(scm, BlockingAntiCheatServices[i]))
                            found.Add(BlockingAntiCheatServices[i]);
                    }
                    if (includeCoexistingAc && IsServiceRunningOnScm(scm, "FACEIT"))
                        found.Add("FACEIT");
                }
            }
            catch { }
            finally
            {
                if (scm != IntPtr.Zero) { try { CloseServiceHandle(scm); } catch { } }
            }
            return string.Join(", ", found.ToArray());
        }

        private static bool IsServiceRunningOnScm(IntPtr scm, string serviceName)
        {
            if (scm == IntPtr.Zero || string.IsNullOrWhiteSpace(serviceName)) return false;
            IntPtr svc = IntPtr.Zero;
            try
            {
                svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS);
                if (svc == IntPtr.Zero) return false;
                SERVICE_STATUS st;
                return QueryServiceStatus(svc, out st) && st.dwCurrentState == SERVICE_RUNNING;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (svc != IntPtr.Zero) { try { CloseServiceHandle(svc); } catch { } }
            }
        }

        public static string DetectCompetingWinDivertProcesses()
        {
            var found = new List<string>();
            int selfPid;
            using (var cur = Process.GetCurrentProcess()) selfPid = cur.Id;
            DateTime nowUtc = DateTime.UtcNow;
            Process[] all;
            try { all = Process.GetProcesses(); }
            catch { return ""; }

            foreach (var p in all)
            {
                try
                {
                    if (p.Id == selfPid) continue;
                    string n = p.ProcessName ?? "";
                    if (n.Length == 0) continue;

                    bool matched = false;
                    if (IsNetPulseProcessName(n))
                    {
                        bool isShortLived = false;
                        try
                        {
                            if ((nowUtc - p.StartTime.ToUniversalTime()).TotalMilliseconds < 1500.0)
                                isShortLived = true;
                        }
                        catch { }
                        matched = !isShortLived;
                    }
                    else
                    {
                        for (int i = 0; i < CompetingWinDivertProcessNames.Length; i++)
                        {
                            string cand = CompetingWinDivertProcessNames[i];
                            if (string.Equals(n, cand, StringComparison.OrdinalIgnoreCase) ||
                                n.StartsWith(cand, StringComparison.OrdinalIgnoreCase))
                            {
                                matched = true;
                                break;
                            }
                        }
                    }

                    if (matched)
                        found.Add(n + " (pid " + p.Id + ")");
                }
                catch { }
                finally
                {
                    try { p.Dispose(); } catch { }
                }
            }
            return string.Join(", ", found.ToArray());
        }

        public static bool IsServiceRunning(string serviceName = "WinDivert")
        {
            if (string.IsNullOrWhiteSpace(serviceName)) return false;
            IntPtr scm = IntPtr.Zero;
            IntPtr svc = IntPtr.Zero;
            try
            {
                scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
                if (scm == IntPtr.Zero) return false;
                svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS);
                if (svc == IntPtr.Zero) return false;
                SERVICE_STATUS st;
                return QueryServiceStatus(svc, out st) && st.dwCurrentState == SERVICE_RUNNING;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (svc != IntPtr.Zero) { try { CloseServiceHandle(svc); } catch { } }
                if (scm != IntPtr.Zero) { try { CloseServiceHandle(scm); } catch { } }
            }
        }

        public static bool IsServiceMarkedForDeleteInRegistry(string serviceName)
        {
            if (string.IsNullOrWhiteSpace(serviceName)) return false;
            try
            {
                string regPath = @"SYSTEM\CurrentControlSet\Services\" + serviceName;
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(regPath, false))
                {
                    if (key == null) return false;
                    object dObj = key.GetValue("DeleteFlag");
                    return dObj != null && Convert.ToInt32(dObj) == 1;
                }
            }
            catch
            {
                return false;
            }
        }

        public static void TryStopDeleteAndWaitService(string serviceName)
        {
            if (string.IsNullOrWhiteSpace(serviceName)) return;
            IntPtr scm = IntPtr.Zero;
            IntPtr svc = IntPtr.Zero;
            bool alreadyMarkedDelete = IsServiceMarkedForDeleteInRegistry(serviceName);
            try
            {
                scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
                if (scm != IntPtr.Zero)
                {
                    uint access = alreadyMarkedDelete
                        ? (SERVICE_QUERY_STATUS | SERVICE_STOP)
                        : (SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_DELETE);
                    svc = OpenServiceW(scm, serviceName, access);
                    if (svc != IntPtr.Zero)
                    {
                        SERVICE_STATUS st;
                        if (ControlService(svc, SERVICE_CONTROL_STOP, out st))
                        {
                            for (int i = 0; i < 12; i++)
                            {
                                SERVICE_STATUS cur;
                                if (!QueryServiceStatus(svc, out cur) || cur.dwCurrentState != SERVICE_RUNNING)
                                    break;
                                Thread.Sleep(50);
                            }
                        }
                        if (!alreadyMarkedDelete && !IsServiceMarkedForDeleteInRegistry(serviceName))
                        {
                            DeleteService(svc);
                        }
                    }
                }
            }
            catch { }
            finally
            {
                if (svc != IntPtr.Zero) { try { CloseServiceHandle(svc); } catch { } }
                if (scm != IntPtr.Zero) { try { CloseServiceHandle(scm); } catch { } }
            }

            for (int i = 0; i < 12 && IsServiceRunning(serviceName); i++)
            {
                Thread.Sleep(50);
            }
            Thread.Sleep(150);
        }

        public static void TryRepairStaleWinDivertService(string activeDir, Action<string> log)
        {
            TryRepairSingleWinDivertService("WinDivert", activeDir, log);
            TryRepairSingleWinDivertService("WinDivert1.4", activeDir, log);
        }

        private static void TryRepairSingleWinDivertService(string serviceName, string activeDir, Action<string> log)
        {
            try
            {
                string regPath = @"SYSTEM\CurrentControlSet\Services\" + serviceName;
                string imagePath = "";
                int startVal = -1;
                int deleteFlag = 0;
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(regPath, false))
                {
                    if (key == null) return;
                    imagePath = Convert.ToString(key.GetValue("ImagePath", "")) ?? "";
                    object sObj = key.GetValue("Start");
                    if (sObj != null) startVal = Convert.ToInt32(sObj);
                    object dObj = key.GetValue("DeleteFlag");
                    if (dObj != null) deleteFlag = Convert.ToInt32(dObj);
                }

                string fsPath = imagePath.StartsWith(@"\??\", StringComparison.Ordinal)
                    ? imagePath.Substring(4)
                    : imagePath;
                fsPath = fsPath.Trim().Trim('"');
                bool missingSys = string.IsNullOrEmpty(fsPath) || !File.Exists(fsPath);
                bool running = IsServiceRunning(serviceName);
                bool isNetPulseOwned =
                    fsPath.IndexOf(@"\NetPulse\drivers\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    fsPath.IndexOf(@"\NetPulseBypass\native\", StringComparison.OrdinalIgnoreCase) >= 0;

                bool dirMismatch = false;
                bool foreignStoppedSys = false;
                if (!missingSys && !string.IsNullOrEmpty(activeDir))
                {
                    try
                    {
                        string existingDir = Path.GetDirectoryName(fsPath) ?? "";
                        if (!string.Equals(existingDir.TrimEnd('\\', '/'), activeDir.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
                        {
                            dirMismatch = true;
                            if (!running) foreignStoppedSys = true;
                        }
                    }
                    catch { }
                }

                // Safety guard: never stop/delete a running driver while another NetPulse, DPI utility, or kernel anti-cheat is active.
                if (running)
                {
                    string procBlockers = DetectCompetingWinDivertProcesses();
                    string acBlockers = DetectBlockingAntiCheats();
                    if (!string.IsNullOrEmpty(procBlockers) || !string.IsNullOrEmpty(acBlockers))
                    {
                        if (dirMismatch && log != null)
                        {
                            string who = !string.IsNullOrEmpty(procBlockers) && !string.IsNullOrEmpty(acBlockers)
                                ? (acBlockers + "; " + procBlockers)
                                : (!string.IsNullOrEmpty(procBlockers) ? procBlockers : acBlockers);
                            log("Обнаружен активный драйвер " + serviceName + " (" + fsPath + ") — не трогаем [" + who + "].");
                        }
                        return;
                    }
                }

                // WinDivertOpen sets Start=4 + DeleteFlag=1 via DeleteService(); never call DeleteService redundantly when DeleteFlag==1.
                if (deleteFlag == 1)
                {
                    if (!running)
                    {
                        for (int w = 0; w < 10; w++)
                        {
                            Thread.Sleep(50);
                            using (RegistryKey check = Registry.LocalMachine.OpenSubKey(regPath, false))
                            {
                                if (check == null) return;
                            }
                        }
                        return;
                    }
                    if (!isNetPulseOwned || (!dirMismatch && !missingSys))
                    {
                        return;
                    }
                    if (log != null)
                        log("Обнаружена устаревшая служба " + serviceName + " (Start=" + startVal + ", DeleteFlag=1); остановка без повторного удаления...");
                    TryStopDeleteAndWaitService(serviceName);
                    return;
                }

                if (running && !isNetPulseOwned)
                {
                    if (dirMismatch && log != null)
                        log("Обнаружен активный сторонний драйвер " + serviceName + " (" + fsPath + "); оставляем нетронутым.");
                    return;
                }

                bool needsCleanup =
                    (running && isNetPulseOwned && (dirMismatch || missingSys)) ||
                    (!running && (missingSys || foreignStoppedSys || startVal == 4));
                if (!needsCleanup)
                    return;

                if (log != null)
                {
                    log("Обнаружена устаревшая служба " + serviceName + " (ImagePath=" + imagePath +
                        ", Running=" + running + ", Start=" + startVal + ", DeleteFlag=" + deleteFlag +
                        ", ActiveDir=" + activeDir + "); очистка...");
                }
                TryStopDeleteAndWaitService(serviceName);
            }
            catch (Exception ex)
            {
                if (log != null)
                    log("Repair(" + serviceName + ") warning: " + ex.Message);
            }
        }

        public static string DescribeWin32Error(int code)
        {
            switch (code)
            {
                case 2: return "Файл WinDivert64.sys не найден";
                case 5: return "Отказано в доступе — драйвер заблокирован или нет прав администратора";
                case 87: return "Некорректный параметр фильтра WinDivert";
                case 193:
                case 216: return "Несовместимая архитектура ядра Windows (например, ARM64)";
                case 577: return "Не удалось проверить цифровую подпись драйвера";
                case 1058: return "Служба WinDivert отключена (Start=Disabled); перезагрузите ПК или запустите NetPulse от администратора";
                case 1072: return "Служба WinDivert помечена к удалению (закройте удерживающий процесс или перезагрузите ПК)";
                case 1073: return "Служба WinDivert уже существует";
                case 1275: return "Драйвер заблокирован системой безопасности или античитом";
                case FwpErrorInUse: return "FWP_E_IN_USE (0x8032000A) — WFP-сессия WinDivert занята другим NetPulse/DPI-утилитой, зависшим драйвером или античитом; закройте конфликтующие процессы и выполните sc stop WinDivert (или перезагрузите ПК)";
                default: return "Системная ошибка " + code + " (0x" + code.ToString("X8") + ")";
            }
        }

        public static string DescribeWin32ErrorWithBlockers(int code)
        {
            if (code == 5 || code == 1058 || code == 1072 || code == 1275 || code == FwpErrorInUse)
            {
                string blockingAc = DetectBlockingAntiCheats();
                string diagAc = string.IsNullOrEmpty(blockingAc) ? DetectDiagnosticAntiCheats() : blockingAc;
                string procs = DetectCompetingWinDivertProcesses();
                return FormatFwpErrorWithBlockers(code, blockingAc, diagAc, procs);
            }
            return DescribeWin32Error(code);
        }

        internal static string FormatFwpErrorWithBlockers(int code, string blockingAc, string diagAc, string procs)
        {
            if ((code == FwpErrorInUse || code == 5 || code == 1275) && !string.IsNullOrEmpty(blockingAc))
            {
                string msg = "FWP_E_IN_USE (0x8032000A) — активный античит (" + blockingAc +
                    ") блокирует открытие нового фильтра WinDivert. Закройте игру с античитом (NetPulse запустится автоматически сразу после выгрузки античита) или запускайте NetPulse ДО запуска игры.";
                if (!string.IsNullOrEmpty(procs))
                    msg += " [конфликт процессов: " + procs + "]";
                return msg;
            }

            string baseMsg = DescribeWin32Error(code);
            if (code == 5 || code == 1058 || code == 1072 || code == 1275 || code == FwpErrorInUse)
            {
                var details = new List<string>(2);
                if (!string.IsNullOrEmpty(diagAc)) details.Add("активен античит: " + diagAc);
                if (!string.IsNullOrEmpty(procs)) details.Add("конфликт процессов: " + procs);
                if (details.Count > 0)
                    return baseMsg + " [" + string.Join("; ", details.ToArray()) + "]";
            }
            return baseMsg;
        }
    }
}
