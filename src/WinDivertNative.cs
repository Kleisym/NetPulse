using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;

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

        public const string NativeCacheVersion = "v" + NetPulseBuild.ShortVersion;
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
    }
}
