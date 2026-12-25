using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;

namespace NetPulse.Bypass
{
    public static class WintunNative
    {
        public const string NativeCacheVersion = "v" + NetPulseBuild.ShortVersion;
        public const int ErrorNoMoreItems = 259;
        public const int ErrorBufferOverflow = 111;
        public const int ErrorAlreadyExists = 183;
        public const int ErrorObjectAlreadyExists = unchecked((int)0x800700B7);
        public const uint WaitObject0 = 0x00000000u;
        public const uint WaitTimeout = 0x00000102u;
        public const uint InfiniteWait = 0xFFFFFFFFu;
        public const int IpUnicastIfSocketOption = 31;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void WintunLoggerDelegate(int level, ulong timestamp, [MarshalAs(UnmanagedType.LPWStr)] string message);

        private static readonly object LoadLock = new object();
        private static bool _loaded;
        private static string _loadedPath;
        private static WintunLoggerDelegate _pinnedLogger;
        public static event Action<string> OnWintunDriverLog;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibraryW(string lpLibFileName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetDllDirectoryW(string lpPathName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsWow64Process2(IntPtr hProcess, out ushort pProcessMachine, out ushort pNativeMachine);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr CreateEventW(IntPtr lpEventAttributes, [MarshalAs(UnmanagedType.Bool)] bool bManualReset, [MarshalAs(UnmanagedType.Bool)] bool bInitialState, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetEvent(IntPtr hEvent);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ResetEvent(IntPtr hEvent);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForMultipleObjects(uint nCount, IntPtr[] lpHandles, [MarshalAs(UnmanagedType.Bool)] bool bWaitAll, uint dwMilliseconds);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr WintunCreateAdapter(string name, string tunnelType, ref Guid requestedGuid);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr WintunOpenAdapter(string name);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall)]
        public static extern void WintunCloseAdapter(IntPtr adapter);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WintunDeleteDriver();

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall)]
        public static extern void WintunGetAdapterLUID(IntPtr adapter, out ulong luid);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true)]
        public static extern IntPtr WintunStartSession(IntPtr adapter, uint capacity);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall)]
        public static extern void WintunEndSession(IntPtr session);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall)]
        public static extern IntPtr WintunGetReadWaitEvent(IntPtr session);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true)]
        public static extern IntPtr WintunReceivePacket(IntPtr session, out uint packetSize);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall)]
        public static extern void WintunReleaseReceivePacket(IntPtr session, IntPtr packet);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall, SetLastError = true)]
        public static extern IntPtr WintunAllocateSendPacket(IntPtr session, uint packetSize);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall)]
        public static extern void WintunSendPacket(IntPtr session, IntPtr packet);

        [DllImport("wintun.dll", CallingConvention = CallingConvention.StdCall)]
        public static extern void WintunSetLogger(WintunLoggerDelegate newLogger);

        // ABI-exact iphlpapi.dll structs (4-byte aligned SOCKADDR_INET -> MIB_IPFORWARD_ROW2=104B, MIB_UNICASTIPADDRESS_ROW=80B, MIB_IPINTERFACE_ROW=168B)
        public const ushort AfInet = 2;
        public const ushort AfInet6 = 23;
        public const uint MibIpProtoNetMgmt = 3;
        public const int IpPrefixOriginManual = 4;
        public const int IpSuffixOriginManual = 4;
        public const int IpDadStatePreferred = 4;

        [StructLayout(LayoutKind.Explicit, Size = 28)]
        public struct SOCKADDR_INET
        {
            [FieldOffset(0)] public ushort Family;
            [FieldOffset(2)] public ushort Port;
            [FieldOffset(4)] public uint Ipv4Addr;
            [FieldOffset(4)] public uint Ipv6FlowInfo;
            [FieldOffset(8)] public uint Ipv6Addr0;
            [FieldOffset(12)] public uint Ipv6Addr1;
            [FieldOffset(16)] public uint Ipv6Addr2;
            [FieldOffset(20)] public uint Ipv6Addr3;
            [FieldOffset(24)] public uint Ipv6ScopeId;

            public void SetIPv4(uint ipv4HostOrder)
            {
                this = default(SOCKADDR_INET);
                Family = AfInet;
                Ipv4Addr = unchecked((uint)IPAddress.HostToNetworkOrder(unchecked((int)ipv4HostOrder)));
            }

            public void SetIPv6(byte[] addr16)
            {
                this = default(SOCKADDR_INET);
                Family = AfInet6;
                if (addr16 == null || addr16.Length != 16) return;
                Ipv6Addr0 = BitConverter.ToUInt32(addr16, 0);
                Ipv6Addr1 = BitConverter.ToUInt32(addr16, 4);
                Ipv6Addr2 = BitConverter.ToUInt32(addr16, 8);
                Ipv6Addr3 = BitConverter.ToUInt32(addr16, 12);
            }
        }

        [StructLayout(LayoutKind.Explicit, Size = 32)]
        public struct IP_ADDRESS_PREFIX
        {
            [FieldOffset(0)] public SOCKADDR_INET Prefix;
            [FieldOffset(28)] public byte PrefixLength;
        }

        [StructLayout(LayoutKind.Explicit, Size = 104)]
        public struct MIB_IPFORWARD_ROW2
        {
            [FieldOffset(0)] public ulong InterfaceLuid;
            [FieldOffset(8)] public uint InterfaceIndex;
            [FieldOffset(12)] public IP_ADDRESS_PREFIX DestinationPrefix;
            [FieldOffset(44)] public SOCKADDR_INET NextHop;
            [FieldOffset(72)] public byte SitePrefixLength;
            [FieldOffset(76)] public uint ValidLifetime;
            [FieldOffset(80)] public uint PreferredLifetime;
            [FieldOffset(84)] public uint Metric;
            [FieldOffset(88)] public uint Protocol;
            [FieldOffset(92)] public byte Loopback;
            [FieldOffset(93)] public byte AutoconfigureAddress;
            [FieldOffset(94)] public byte Publish;
            [FieldOffset(95)] public byte Immortal;
            [FieldOffset(96)] public uint Age;
            [FieldOffset(100)] public int Origin;
        }

        [StructLayout(LayoutKind.Explicit, Size = 80)]
        public struct MIB_UNICASTIPADDRESS_ROW
        {
            [FieldOffset(0)] public SOCKADDR_INET Address;
            [FieldOffset(32)] public ulong InterfaceLuid;
            [FieldOffset(40)] public uint InterfaceIndex;
            [FieldOffset(44)] public int PrefixOrigin;
            [FieldOffset(48)] public int SuffixOrigin;
            [FieldOffset(52)] public uint ValidLifetime;
            [FieldOffset(56)] public uint PreferredLifetime;
            [FieldOffset(60)] public byte OnLinkPrefixLength;
            [FieldOffset(61)] public byte SkipAsSource;
            [FieldOffset(64)] public int DadState;
            [FieldOffset(68)] public uint ScopeId;
            [FieldOffset(72)] public long CreationTimeStamp;
        }

        [StructLayout(LayoutKind.Explicit, Size = 168)]
        public struct MIB_IPINTERFACE_ROW
        {
            [FieldOffset(0)] public ushort Family;
            [FieldOffset(8)] public ulong InterfaceLuid;
            [FieldOffset(16)] public uint InterfaceIndex;
            [FieldOffset(40)] public byte AdvertisingEnabled;
            [FieldOffset(41)] public byte ForwardingEnabled;
            [FieldOffset(42)] public byte WeakHostSend;
            [FieldOffset(43)] public byte WeakHostReceive;
            [FieldOffset(44)] public byte UseAutomaticMetric;
            [FieldOffset(144)] public uint SitePrefixLength;
            [FieldOffset(148)] public uint Metric;
            [FieldOffset(152)] public uint NlMtu;
            [FieldOffset(156)] public byte Connected;
            [FieldOffset(166)] public byte DisableDefaultRoutes;
        }

        [DllImport("iphlpapi.dll")]
        public static extern void InitializeIpForwardEntry(out MIB_IPFORWARD_ROW2 row);

        [DllImport("iphlpapi.dll")]
        public static extern uint CreateIpForwardEntry2(ref MIB_IPFORWARD_ROW2 row);

        [DllImport("iphlpapi.dll")]
        public static extern uint DeleteIpForwardEntry2(ref MIB_IPFORWARD_ROW2 row);

        [DllImport("iphlpapi.dll")]
        public static extern void InitializeUnicastIpAddressEntry(out MIB_UNICASTIPADDRESS_ROW row);

        [DllImport("iphlpapi.dll")]
        public static extern uint CreateUnicastIpAddressEntry(ref MIB_UNICASTIPADDRESS_ROW row);

        [DllImport("iphlpapi.dll")]
        public static extern void InitializeIpInterfaceEntry(out MIB_IPINTERFACE_ROW row);

        [DllImport("iphlpapi.dll")]
        public static extern uint GetIpInterfaceEntry(ref MIB_IPINTERFACE_ROW row);

        [DllImport("iphlpapi.dll")]
        public static extern uint SetIpInterfaceEntry(ref MIB_IPINTERFACE_ROW row);

        [DllImport("iphlpapi.dll")]
        public static extern uint GetIpForwardTable2(ushort family, out IntPtr table);

        [DllImport("iphlpapi.dll")]
        public static extern void FreeMibTable(IntPtr memory);

        [DllImport("iphlpapi.dll")]
        public static extern uint GetBestInterface(uint dwDestAddr, out uint pdwBestIfIndex);

        public static string LoadedDllPath
        {
            get { lock (LoadLock) { return _loadedPath; } }
        }

        public static void DetectProcessBinaryTarget(out string archSub, out string resourceName, out ushort expectedMachine)
        {
            try
            {
                ushort procMachine, nativeMachine;
                if (IsWow64Process2(System.Diagnostics.Process.GetCurrentProcess().Handle, out procMachine, out nativeMachine))
                {
                    if (procMachine == 0)
                    {
                        if (nativeMachine == 0xAA64)
                        {
                            archSub = "arm64";
                            resourceName = "Wintun.arm64.dll";
                            expectedMachine = 0xAA64;
                            return;
                        }
                        if (nativeMachine == 0x8664)
                        {
                            archSub = "x64";
                            resourceName = "Wintun.x64.dll";
                            expectedMachine = 0x8664;
                            return;
                        }
                    }
                    else if (procMachine == 0x8664)
                    {
                        archSub = "x64";
                        resourceName = "Wintun.x64.dll";
                        expectedMachine = 0x8664;
                        return;
                    }
                    else if (procMachine == 0x014C)
                    {
                        archSub = "x86";
                        resourceName = "Wintun.x86.dll";
                        expectedMachine = 0x014C;
                        return;
                    }
                }
            }
            catch { }

            if (IntPtr.Size == 8)
            {
                archSub = "x64";
                resourceName = "Wintun.x64.dll";
                expectedMachine = 0x8664;
            }
            else
            {
                archSub = "x86";
                resourceName = "Wintun.x86.dll";
                expectedMachine = 0x014C;
            }
        }

        public static bool EnsureNativeLoaded(out string dllPath, out string error)
        {
            lock (LoadLock)
            {
                if (_loaded)
                {
                    dllPath = _loadedPath;
                    error = null;
                    return true;
                }

                string archSub, resName;
                ushort expectedMachine;
                DetectProcessBinaryTarget(out archSub, out resName, out expectedMachine);

                string localAppData = "";
                string commonAppData = "";
                try { localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData); } catch { }
                try { commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData); } catch { }

                string[] baseDirs = WinDivertNative.BuildOrderedNativeCacheDirs(
                    localAppData, commonAppData, "", IntPtr.Size == 8, Environment.Is64BitOperatingSystem);

                string lastErr = "Wintun embedded resource not found: " + resName;
                foreach (string bdir in baseDirs)
                {
                    try
                    {
                        string dir = System.IO.Path.Combine(bdir, "wintun", archSub);
                        System.IO.Directory.CreateDirectory(dir);
                        string candidate = System.IO.Path.Combine(dir, "wintun.dll");
                        if (!ExtractAndVerifyResource(resName, candidate, expectedMachine, out lastErr))
                        {
                            continue;
                        }

                        try { SetDllDirectoryW(dir); } catch { }
                        IntPtr hMod = LoadLibraryW(candidate);
                        if (hMod != IntPtr.Zero)
                        {
                            _loaded = true;
                            _loadedPath = candidate;
                            try
                            {
                                _pinnedLogger = OnWintunLoggerCallback;
                                WintunSetLogger(_pinnedLogger);
                            }
                            catch { }
                            dllPath = _loadedPath;
                            error = null;
                            return true;
                        }

                        int code = Marshal.GetLastWin32Error();
                        lastErr = "LoadLibrary(" + candidate + ") failed with Win32 error " + code;
                    }
                    catch (Exception ex)
                    {
                        lastErr = ex.Message;
                    }
                }

                dllPath = null;
                error = lastErr;
                return false;
            }
        }

        internal static bool ExtractAndVerifyResource(string resourceName, string targetPath, ushort expectedMachine, out string error)
        {
            error = null;
            Assembly asm = Assembly.GetExecutingAssembly();
            using (System.IO.Stream src = asm.GetManifestResourceStream(resourceName))
            {
                if (src == null)
                {
                    error = "Embedded resource missing: " + resourceName;
                    return false;
                }

                byte[] expectedBytes;
                using (var ms = new System.IO.MemoryStream((int)Math.Max(0, src.Length)))
                {
                    src.CopyTo(ms);
                    expectedBytes = ms.ToArray();
                }
                byte[] expectedHash;
                using (var sha = SHA256.Create())
                {
                    expectedHash = sha.ComputeHash(expectedBytes);
                }

                if (System.IO.File.Exists(targetPath) &&
                    FileMatchesSizeAndHash(targetPath, expectedBytes.Length, expectedHash) &&
                    MatchesPeMachine(targetPath, expectedMachine))
                {
                    return true;
                }

                string tmp = targetPath + "." + System.Diagnostics.Process.GetCurrentProcess().Id + "." +
                             Guid.NewGuid().ToString("N").Substring(0, 6) + ".tmp";
                try
                {
                    using (var fs = new System.IO.FileStream(tmp, System.IO.FileMode.Create, System.IO.FileAccess.Write, System.IO.FileShare.Read))
                    {
                        fs.Write(expectedBytes, 0, expectedBytes.Length);
                        fs.Flush(true);
                    }

                    if (System.IO.File.Exists(targetPath))
                    {
                        try { System.IO.File.Delete(targetPath); } catch { }
                    }
                    if (!System.IO.File.Exists(targetPath))
                    {
                        System.IO.File.Move(tmp, targetPath);
                    }
                    else
                    {
                        try { System.IO.File.Delete(tmp); } catch { }
                    }
                }
                catch (Exception ex)
                {
                    try { if (System.IO.File.Exists(tmp)) System.IO.File.Delete(tmp); } catch { }
                    error = "Failed to extract " + resourceName + ": " + ex.Message;
                    return false;
                }

                if (!FileMatchesSizeAndHash(targetPath, expectedBytes.Length, expectedHash))
                {
                    error = "SHA-256 verification failed for " + targetPath;
                    return false;
                }
                if (!MatchesPeMachine(targetPath, expectedMachine))
                {
                    error = "PE machine mismatch for " + targetPath;
                    return false;
                }
                return true;
            }
        }

        private static bool FileMatchesSizeAndHash(string path, int expectedLength, byte[] expectedSha256)
        {
            try
            {
                using (var fs = new System.IO.FileStream(path, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.ReadWrite))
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
            catch { return false; }
        }

        public static bool MatchesPeMachine(string dllPath, ushort expectedMachine)
        {
            try
            {
                using (var fs = new System.IO.FileStream(dllPath, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.ReadWrite))
                using (var br = new System.IO.BinaryReader(fs))
                {
                    if (fs.Length < 64) return false;
                    if (br.ReadUInt16() != 0x5A4D) return false;
                    fs.Position = 60;
                    int peOffset = br.ReadInt32();
                    if (peOffset < 0 || peOffset + 6 > fs.Length) return false;
                    fs.Position = peOffset;
                    if (br.ReadUInt32() != 0x00004550) return false;
                    ushort machine = br.ReadUInt16();
                    return machine == expectedMachine;
                }
            }
            catch { return false; }
        }

        public static int DeleteAllRoutesForInterface(ulong luid, uint ifIdx)
        {
            if (luid == 0 && ifIdx == 0) return 0;
            int deleted = 0;
            ushort[] families = new ushort[] { AfInet, AfInet6 };
            for (int f = 0; f < families.Length; f++)
            {
                IntPtr tbl = IntPtr.Zero;
                try
                {
                    if (GetIpForwardTable2(families[f], out tbl) != 0 || tbl == IntPtr.Zero)
                        continue;

                    uint num = (uint)Marshal.ReadInt32(tbl, 0);
                    int rowSize = Marshal.SizeOf(typeof(MIB_IPFORWARD_ROW2));
                    int maxScan = (int)Math.Min(num, 8192u);
                    var toDelete = new List<MIB_IPFORWARD_ROW2>(32);

                    for (int i = 0; i < maxScan; i++)
                    {
                        IntPtr rowPtr = new IntPtr(tbl.ToInt64() + 8 + (long)i * rowSize);
                        var row = (MIB_IPFORWARD_ROW2)Marshal.PtrToStructure(rowPtr, typeof(MIB_IPFORWARD_ROW2));
                        bool matchLuid = (luid != 0 && row.InterfaceLuid == luid);
                        bool matchIdx = (ifIdx != 0 && row.InterfaceIndex == ifIdx);
                        if (!matchLuid && !matchIdx) continue;
                        if (row.Protocol != MibIpProtoNetMgmt) continue;
                        toDelete.Add(row);
                    }

                    for (int i = 0; i < toDelete.Count; i++)
                    {
                        MIB_IPFORWARD_ROW2 row = toDelete[i];
                        if (DeleteIpForwardEntry2(ref row) == 0)
                        {
                            deleted++;
                        }
                    }
                }
                catch { }
                finally
                {
                    if (tbl != IntPtr.Zero)
                    {
                        try { FreeMibTable(tbl); } catch { }
                    }
                }
            }
            return deleted;
        }

        private static void OnWintunLoggerCallback(int level, ulong timestamp, string message)
        {
            if (level >= 1 && !string.IsNullOrEmpty(message))
            {
                try { OnWintunDriverLog?.Invoke("[Wintun] " + message); } catch { }
            }
        }
    }

    /// <summary>
    /// Tracks the active physical internet NIC when Wintun split-tunnel is active and binds outbound
    /// sockets with IP_UNICAST_IF (big-endian for IPv4, host-order for IPv6) so bypass sockets
    /// never loop back into the Wintun adapter or get hijacked by metric-1 VPNs like Radmin VPN.
    /// </summary>
    public static class PhysicalInterfaceRouter
    {
        private static int _activePhysicalIpv4IfIndex;
        private static int _activePhysicalIpv6IfIndex;
        private static string _activePhysicalInterfaceName = "";

        public static int ActivePhysicalIpv4IfIndex => Volatile.Read(ref _activePhysicalIpv4IfIndex);
        public static int ActivePhysicalIpv6IfIndex => Volatile.Read(ref _activePhysicalIpv6IfIndex);
        public static string ActivePhysicalInterfaceName => _activePhysicalInterfaceName ?? "";

        public static void SetActivePhysicalInterface(int ipv4IfIndex, int ipv6IfIndex, string name)
        {
            Volatile.Write(ref _activePhysicalIpv4IfIndex, Math.Max(0, ipv4IfIndex));
            Volatile.Write(ref _activePhysicalIpv6IfIndex, Math.Max(0, ipv6IfIndex));
            _activePhysicalInterfaceName = name ?? "";
        }

        public static void ClearActivePhysicalInterface()
        {
            Volatile.Write(ref _activePhysicalIpv4IfIndex, 0);
            Volatile.Write(ref _activePhysicalIpv6IfIndex, 0);
            _activePhysicalInterfaceName = "";
        }

        public static void ApplyOutboundBypassIfActive(Socket sock, IPAddress dstIp = null)
        {
            if (sock == null) return;
            int if4 = Volatile.Read(ref _activePhysicalIpv4IfIndex);
            if (if4 <= 0) return;

            if (dstIp != null)
            {
                if (IPAddress.IsLoopback(dstIp) || !DohResolver.IsValidPublicUnicastIp(dstIp))
                    return;
                // Keep Radmin VPN 26.0.0.0/8 mesh destinations unpinned
                if (dstIp.AddressFamily == AddressFamily.InterNetwork && dstIp.GetAddressBytes()[0] == 26)
                    return;
            }

            try
            {
                if (sock.AddressFamily == AddressFamily.InterNetwork)
                {
                    sock.SetSocketOption(SocketOptionLevel.IP,
                        (SocketOptionName)WintunNative.IpUnicastIfSocketOption,
                        IPAddress.HostToNetworkOrder(if4));
                }
                else if (sock.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    int if6 = Volatile.Read(ref _activePhysicalIpv6IfIndex);
                    if (if6 > 0)
                    {
                        sock.SetSocketOption(SocketOptionLevel.IPv6,
                            (SocketOptionName)WintunNative.IpUnicastIfSocketOption,
                            if6);
                    }
                }
            }
            catch { }
        }

        public static bool FindPhysicalInternetInterface(out int ipv4IfIndex, out int ipv6IfIndex, out string ifaceName)
        {
            ipv4IfIndex = 0;
            ipv6IfIndex = 0;
            ifaceName = "";

            try
            {
                Dictionary<uint, uint> defaultRouteMetrics = QueryDefaultIpv4RouteMetrics();
                NetworkInterface[] allNics = NetworkInterface.GetAllNetworkInterfaces();

                long bestScore = long.MaxValue;
                int bestV4 = 0;
                int bestV6 = 0;
                string bestName = "";

                foreach (NetworkInterface ni in allNics)
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (IsVirtualOrTunnelInterface(ni.Name, ni.Description)) continue;

                    IPInterfaceProperties props = ni.GetIPProperties();
                    if (props == null || props.GatewayAddresses == null || props.GatewayAddresses.Count == 0) continue;

                    bool hasV4Ip = false;
                    foreach (UnicastIPAddressInformation ua in props.UnicastAddresses)
                    {
                        if (ua.Address != null && ua.Address.AddressFamily == AddressFamily.InterNetwork &&
                            !IPAddress.IsLoopback(ua.Address))
                        {
                            if (IsSafePhysicalCandidateIpv4(ua.Address))
                            {
                                hasV4Ip = true;
                                break;
                            }
                        }
                    }
                    if (!hasV4Ip) continue;

                    bool hasV4Gw = false;
                    foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                    {
                        if (gw.Address != null && gw.Address.AddressFamily == AddressFamily.InterNetwork &&
                            !IPAddress.IsLoopback(gw.Address) && !gw.Address.Equals(IPAddress.Any))
                        {
                            byte[] gb = gw.Address.GetAddressBytes();
                            if (gb[0] != 25 && gb[0] != 26 && !(gb[0] == 10 && gb[1] == 254 && gb[2] == 254))
                            {
                                hasV4Gw = true;
                                break;
                            }
                        }
                    }
                    if (!hasV4Gw) continue;

                    int v4Idx = 0;
                    try { v4Idx = props.GetIPv4Properties().Index; } catch { }
                    if (v4Idx <= 0) continue;

                    long ifaceMetric = QueryIpv4InterfaceMetric((uint)v4Idx);
                    if (ifaceMetric >= 5000L) continue;
                    uint routeMetric;
                    long totalMetric = defaultRouteMetrics.TryGetValue((uint)v4Idx, out routeMetric)
                        ? (ifaceMetric + routeMetric)
                        : (ifaceMetric + 10000L);

                    if (totalMetric < bestScore)
                    {
                        bestScore = totalMetric;
                        bestV4 = v4Idx;
                        bestName = ni.Name ?? ni.Description ?? ("if#" + v4Idx);
                        bestV6 = TryGetIpv6IfIndex(ni, props);
                    }
                }

                if (bestV4 > 0)
                {
                    ipv4IfIndex = bestV4;
                    ipv6IfIndex = bestV6 > 0 ? bestV6 : FindFallbackIpv6IfIndex(allNics);
                    ifaceName = bestName;
                    return true;
                }

                // Fallback 1: lowest-metric default IPv4 route via GetIpForwardTable2 provided it is not virtual/tunnel
                uint bestIf = QueryLowestMetricDefaultIpv4IfIndex();
                if (bestIf > 0)
                {
                    foreach (NetworkInterface ni in allNics)
                    {
                        try
                        {
                            IPInterfaceProperties props = ni.GetIPProperties();
                            int idx = props.GetIPv4Properties().Index;
                            if (idx == (int)bestIf && !IsVirtualOrTunnelInterface(ni.Name, ni.Description))
                            {
                                ipv4IfIndex = idx;
                                ipv6IfIndex = TryGetIpv6IfIndex(ni, props);
                                ifaceName = ni.Name ?? ni.Description ?? ("if#" + idx);
                                return true;
                            }
                        }
                        catch { }
                    }

                    // Fallback 2 (Hyper-V / VM / Cloud PC hosts where the sole uplink is a guest NIC):
                    // accept lowest-metric default route when it is UP with an IPv4 gateway and NOT a VPN/TUN adapter.
                    foreach (NetworkInterface ni in allNics)
                    {
                        try
                        {
                            if (ni.OperationalStatus != OperationalStatus.Up) continue;
                            if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                                ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                            if (IsVpnOrOwnTunnelInterface(ni.Name, ni.Description)) continue;
                            IPInterfaceProperties props = ni.GetIPProperties();
                            int idx = props.GetIPv4Properties().Index;
                            if (idx == (int)bestIf)
                            {
                                ipv4IfIndex = idx;
                                ipv6IfIndex = TryGetIpv6IfIndex(ni, props);
                                ifaceName = ni.Name ?? ni.Description ?? ("if#" + idx);
                                return true;
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }

            return false;
        }

        internal static bool IsSafePhysicalCandidateIpv4(IPAddress addr)
        {
            if (addr == null || addr.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(addr))
                return false;
            byte[] b = addr.GetAddressBytes();
            if (b[0] == 0 || b[0] == 127 || b[0] >= 224) return false;
            if (b[0] == 169 && b[1] == 254) return false;             // APIPA link-local
            if (b[0] == 25 || b[0] == 26) return false;               // Hamachi / Radmin VPN
            if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) return false; // Clash / sing-box Fake-IP
            if (b[0] == 10 && b[1] == 254 && b[2] == 254) return false;  // NetPulse Wintun subnet
            return true;
        }

        internal static bool IsSafePhysicalAdapterCandidate(string name, string description, IPAddress ipv4, uint defaultRouteMetric, long ifaceMetric)
        {
            if (IsVirtualOrTunnelInterface(name, description)) return false;
            if (IsVpnOrOwnTunnelInterface(name, description)) return false;
            if (!IsSafePhysicalCandidateIpv4(ipv4)) return false;
            if (defaultRouteMetric >= 5000u || ifaceMetric >= 5000L) return false;
            return true;
        }

        public static IPAddress FindPhysicalIpv4DnsServer()
        {
            try
            {
                int activeIf = Volatile.Read(ref _activePhysicalIpv4IfIndex);
                NetworkInterface[] allNics = NetworkInterface.GetAllNetworkInterfaces();
                IPAddress fallbackDns = null;

                foreach (NetworkInterface ni in allNics)
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (IsVirtualOrTunnelInterface(ni.Name, ni.Description)) continue;

                    IPInterfaceProperties props = ni.GetIPProperties();
                    if (props == null || props.DnsAddresses == null || props.DnsAddresses.Count == 0) continue;

                    int v4Idx = 0;
                    try { v4Idx = props.GetIPv4Properties().Index; } catch { }
                    if (v4Idx <= 0) continue;

                    foreach (IPAddress dns in props.DnsAddresses)
                    {
                        if (dns == null || dns.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(dns))
                            continue;
                        byte[] b = dns.GetAddressBytes();
                        if (b[0] == 0 || b[0] == 127 || b[0] >= 224) continue;
                        if (b[0] == 10 && b[1] == 254 && b[2] == 254) continue; // Never point back to NetPulse Wintun DNS

                        if (activeIf > 0 && v4Idx == activeIf)
                            return dns;
                        if (fallbackDns == null)
                            fallbackDns = dns;
                    }
                }
                if (fallbackDns != null)
                    return fallbackDns;

                // Fallback 2 (Hyper-V / VM / Cloud PC where the sole internet NIC is a guest adapter):
                // accept activeIf or any non-VPN/non-NetPulse UP interface's IPv4 DNS server.
                foreach (NetworkInterface ni in allNics)
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (IsVpnOrOwnTunnelInterface(ni.Name, ni.Description)) continue;

                    IPInterfaceProperties props = ni.GetIPProperties();
                    if (props == null || props.DnsAddresses == null || props.DnsAddresses.Count == 0) continue;

                    int v4Idx = 0;
                    try { v4Idx = props.GetIPv4Properties().Index; } catch { }
                    if (v4Idx <= 0) continue;

                    foreach (IPAddress dns in props.DnsAddresses)
                    {
                        if (dns == null || dns.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(dns))
                            continue;
                        byte[] b = dns.GetAddressBytes();
                        if (b[0] == 0 || b[0] == 127 || b[0] >= 224) continue;
                        if (b[0] == 10 && b[1] == 254 && b[2] == 254) continue;

                        if (activeIf > 0 && v4Idx == activeIf)
                            return dns;
                        if (fallbackDns == null)
                            fallbackDns = dns;
                    }
                }
                return fallbackDns;
            }
            catch
            {
                return null;
            }
        }

        private static bool IsVpnOrOwnTunnelInterface(string name, string description)
        {
            if (NetworkAccelerator.IsExcludedTunnelOrVpnAdapter(name, description)) return true;
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            return combined.Contains("teredo") ||
                   combined.Contains("isatap") ||
                   combined.Contains("6to4") ||
                   combined.Contains("wsl") ||
                   combined.Contains("docker");
        }

        private static bool IsVirtualOrTunnelInterface(string name, string description)
        {
            if (NetworkAccelerator.IsIgnoredVirtualAdapter(name, description)) return true;
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            return combined.Contains("netpulse");
        }

        private static int TryGetIpv6IfIndex(NetworkInterface ni, IPInterfaceProperties props)
        {
            try
            {
                if (!ni.Supports(NetworkInterfaceComponent.IPv6)) return 0;
                bool hasGlobalV6 = false;
                foreach (UnicastIPAddressInformation ua in props.UnicastAddresses)
                {
                    if (ua.Address != null && ua.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
                        !IPAddress.IsLoopback(ua.Address) && !ua.Address.IsIPv6LinkLocal && !ua.Address.IsIPv6SiteLocal)
                    {
                        hasGlobalV6 = true;
                        break;
                    }
                }
                if (!hasGlobalV6) return 0;
                return props.GetIPv6Properties().Index;
            }
            catch { return 0; }
        }

        private static int FindFallbackIpv6IfIndex(NetworkInterface[] allNics)
        {
            foreach (NetworkInterface ni in allNics)
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (IsVirtualOrTunnelInterface(ni.Name, ni.Description)) continue;
                try
                {
                    IPInterfaceProperties props = ni.GetIPProperties();
                    int idx = TryGetIpv6IfIndex(ni, props);
                    if (idx > 0) return idx;
                }
                catch { }
            }
            return 0;
        }

        private static long QueryIpv4InterfaceMetric(uint ifIndex)
        {
            try
            {
                WintunNative.MIB_IPINTERFACE_ROW row;
                WintunNative.InitializeIpInterfaceEntry(out row);
                row.Family = WintunNative.AfInet;
                row.InterfaceIndex = ifIndex;
                if (WintunNative.GetIpInterfaceEntry(ref row) == 0)
                {
                    return row.Metric;
                }
            }
            catch { }
            return 500;
        }

        private static Dictionary<uint, uint> QueryDefaultIpv4RouteMetrics()
        {
            var map = new Dictionary<uint, uint>();
            IntPtr tbl = IntPtr.Zero;
            try
            {
                if (WintunNative.GetIpForwardTable2(WintunNative.AfInet, out tbl) != 0 || tbl == IntPtr.Zero)
                    return map;

                uint num = (uint)Marshal.ReadInt32(tbl, 0);
                int rowSize = Marshal.SizeOf(typeof(WintunNative.MIB_IPFORWARD_ROW2));
                int maxScan = (int)Math.Min(num, 2048u);
                for (int i = 0; i < maxScan; i++)
                {
                    IntPtr rowPtr = new IntPtr(tbl.ToInt64() + 8 + (long)i * rowSize);
                    var row = (WintunNative.MIB_IPFORWARD_ROW2)Marshal.PtrToStructure(rowPtr, typeof(WintunNative.MIB_IPFORWARD_ROW2));
                    if (row.DestinationPrefix.Prefix.Family == WintunNative.AfInet &&
                        row.DestinationPrefix.PrefixLength == 0 &&
                        row.DestinationPrefix.Prefix.Ipv4Addr == 0)
                    {
                        if (row.Metric >= 5000u) continue;
                        uint existing;
                        if (!map.TryGetValue(row.InterfaceIndex, out existing) || row.Metric < existing)
                        {
                            map[row.InterfaceIndex] = row.Metric;
                        }
                    }
                }
            }
            catch { }
            finally
            {
                if (tbl != IntPtr.Zero)
                {
                    try { WintunNative.FreeMibTable(tbl); } catch { }
                }
            }
            return map;
        }

        /// <summary>
        /// Returns the IPv4 interface index holding the winning lowest-metric default route
        /// (recognizing both 0.0.0.0/0 and full-cover split-default 0.0.0.0/1 + 128.0.0.0/1 used by OpenVPN/Hiddify/sing-box).
        /// </summary>
        public static uint QueryLowestMetricDefaultIpv4IfIndex()
        {
            IntPtr tbl = IntPtr.Zero;
            try
            {
                if (WintunNative.GetIpForwardTable2(WintunNative.AfInet, out tbl) != 0 || tbl == IntPtr.Zero)
                    return 0;

                var zeroRoutes = new Dictionary<uint, uint>();
                var halfLowRoutes = new Dictionary<uint, uint>();
                var halfHighRoutes = new Dictionary<uint, uint>();
                uint halfHighNetOrder = unchecked((uint)IPAddress.HostToNetworkOrder(unchecked((int)0x80000000u)));

                uint num = (uint)Marshal.ReadInt32(tbl, 0);
                int rowSize = Marshal.SizeOf(typeof(WintunNative.MIB_IPFORWARD_ROW2));
                int maxScan = (int)Math.Min(num, 4096u);
                for (int i = 0; i < maxScan; i++)
                {
                    IntPtr rowPtr = new IntPtr(tbl.ToInt64() + 8 + (long)i * rowSize);
                    var row = (WintunNative.MIB_IPFORWARD_ROW2)Marshal.PtrToStructure(rowPtr, typeof(WintunNative.MIB_IPFORWARD_ROW2));
                    if (row.DestinationPrefix.Prefix.Family != WintunNative.AfInet || row.InterfaceIndex == 0)
                        continue;

                    if (row.DestinationPrefix.PrefixLength == 0 && row.DestinationPrefix.Prefix.Ipv4Addr == 0)
                    {
                        // Ignore dummy sentinel fallback default routes (e.g. Radmin VPN's 0.0.0.0/0 metric 9256)
                        // so transient physical NIC hiccups never falsely crown a LAN overlay as the default internet route.
                        if (row.Metric >= 5000u)
                            continue;
                        uint cur;
                        if (!zeroRoutes.TryGetValue(row.InterfaceIndex, out cur) || row.Metric < cur)
                            zeroRoutes[row.InterfaceIndex] = row.Metric;
                    }
                    else if (row.DestinationPrefix.PrefixLength == 1)
                    {
                        if (row.DestinationPrefix.Prefix.Ipv4Addr == 0)
                        {
                            uint cur;
                            if (!halfLowRoutes.TryGetValue(row.InterfaceIndex, out cur) || row.Metric < cur)
                                halfLowRoutes[row.InterfaceIndex] = row.Metric;
                        }
                        else if (row.DestinationPrefix.Prefix.Ipv4Addr == halfHighNetOrder)
                        {
                            uint cur;
                            if (!halfHighRoutes.TryGetValue(row.InterfaceIndex, out cur) || row.Metric < cur)
                                halfHighRoutes[row.InterfaceIndex] = row.Metric;
                        }
                    }
                }

                // Longest-prefix-match: a /1 pair (0.0.0.0/1 + 128.0.0.0/1) overrides 0.0.0.0/0 on Windows!
                uint bestSplitIf = 0;
                long bestSplitScore = long.MaxValue;
                foreach (var kv in halfLowRoutes)
                {
                    uint hiMetric;
                    if (!halfHighRoutes.TryGetValue(kv.Key, out hiMetric)) continue;
                    long total = QueryIpv4InterfaceMetric(kv.Key) + Math.Max(kv.Value, hiMetric);
                    if (total < bestSplitScore)
                    {
                        bestSplitScore = total;
                        bestSplitIf = kv.Key;
                    }
                }
                if (bestSplitIf > 0) return bestSplitIf;

                uint bestZeroIf = 0;
                long bestZeroScore = long.MaxValue;
                foreach (var kv in zeroRoutes)
                {
                    long total = QueryIpv4InterfaceMetric(kv.Key) + kv.Value;
                    if (total < bestZeroScore)
                    {
                        bestZeroScore = total;
                        bestZeroIf = kv.Key;
                    }
                }
                return bestZeroIf;
            }
            catch { return 0; }
            finally
            {
                if (tbl != IntPtr.Zero)
                {
                    try { WintunNative.FreeMibTable(tbl); } catch { }
                }
            }
        }
    }
}
