using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

namespace NetPulse.Bypass
{
    /// <summary>
    /// EAC / Vanguard / ARM64-safe L3 Split-Tunnel Engine powered by official signed Wintun 0.14.1:
    /// - Routes ONLY Discord Voice UDP CIDRs (66.22.192.0/18, 35.216.0.0/14, dynamic *.discord.media /32s)
    ///   and Telegram DC IPv4/IPv6 CIDRs. NEVER adds 0.0.0.0/0 or ::/0 default routes (0.000ms game overhead!).
    /// - Discord Voice UDP: Full-Cone Endpoint-Independent NAT pinned to the physical NIC via IP_UNICAST_IF
    ///   with 6-8 benign non-RTP low-TTL decoys on initial packets; 0 decoys on steady SRTP or game ports.
    /// - Telegram Desktop TCP: Pure-C# RFC 793 userspace TCP endpoint bridging Obfuscated2 straight into
    ///   TelegramWssFront + HTTPS TLS desync + instant RST on stale pre-launch & IPv6 Telegram DC sockets.
    /// </summary>
    public sealed class WintunHybridEngine : IDisposable
    {
        public const string AdapterName = "NetPulse Tunnel";
        public const string TunnelType = "NetPulse";
        public const uint TunnelIpv4HostOrder = (10u << 24) | (254u << 16) | (254u << 8) | 2u; // 10.254.254.2
        public const byte TunnelIpv4PrefixLength = 30;
        public const uint WintunRingCapacity = 0x400000; // 4 MiB

        private static readonly Guid AdapterGuid = new Guid("7E4A9D12-5B3C-4F18-9A2E-6D8B0C1E4100");
        private static readonly byte[] TunnelIpv6Ula = new byte[] { 0xFD, 0x00, 0x02, 0x54, 0x02, 0x54, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

        public struct SplitRoutePrefix
        {
            public readonly uint NetworkHostOrder;
            public readonly byte PrefixLength;
            public readonly bool IsDiscordVoice;

            public SplitRoutePrefix(byte a, byte b, byte c, byte d, byte prefixLen, bool isDiscordVoice)
            {
                NetworkHostOrder = ((uint)a << 24) | ((uint)b << 16) | ((uint)c << 8) | d;
                PrefixLength = prefixLen;
                IsDiscordVoice = isDiscordVoice;
            }
        }

        public static readonly SplitRoutePrefix[] StaticSplitRoutesV4 = new SplitRoutePrefix[]
        {
            // Discord Voice AS49544 range (dynamic *.discord.media /32s added with bounded 30m TTL)
            new SplitRoutePrefix(66, 22, 192, 0, 18, true),

            // Telegram DC IPv4 ranges (matches PacketDesyncCodec.IsTelegramDcIPv4)
            new SplitRoutePrefix(149, 154, 160, 0, 20, false),
            new SplitRoutePrefix(91, 108, 4, 0, 22, false),
            new SplitRoutePrefix(91, 108, 8, 0, 22, false),
            new SplitRoutePrefix(91, 108, 12, 0, 22, false),
            new SplitRoutePrefix(91, 108, 16, 0, 22, false),
            new SplitRoutePrefix(91, 108, 20, 0, 22, false),
            new SplitRoutePrefix(91, 108, 56, 0, 22, false),
            new SplitRoutePrefix(91, 105, 192, 0, 23, false),
            new SplitRoutePrefix(185, 76, 151, 0, 24, false),
            new SplitRoutePrefix(95, 161, 64, 0, 20, false),
            new SplitRoutePrefix(194, 221, 250, 0, 24, false)
        };

        public static readonly KeyValuePair<byte[], byte>[] TelegramIpv6Prefixes = new KeyValuePair<byte[], byte>[]
        {
            new KeyValuePair<byte[], byte>(new byte[] { 0x20,0x01,0x0B,0x28,0xF2,0x3C,0,0,0,0,0,0,0,0,0,0 }, 48),
            new KeyValuePair<byte[], byte>(new byte[] { 0x20,0x01,0x0B,0x28,0xF2,0x3D,0,0,0,0,0,0,0,0,0,0 }, 48),
            new KeyValuePair<byte[], byte>(new byte[] { 0x20,0x01,0x0B,0x28,0xF2,0x3F,0,0,0,0,0,0,0,0,0,0 }, 48),
            new KeyValuePair<byte[], byte>(new byte[] { 0x20,0x01,0x06,0x7C,0x04,0xE8,0,0,0,0,0,0,0,0,0,0 }, 48),
            new KeyValuePair<byte[], byte>(new byte[] { 0x2A,0x0A,0xF2,0x80,0,0,0,0,0,0,0,0,0,0,0,0 }, 32)
        };

        private const int SioUdpConnReset = -1744830452;
        private const int MaxUdpSessions = 512;
        private const int UdpSessionIdleSeconds = 180;
        public const int MaxDynamicDiscordRoutes = 64;
        private static readonly long DynamicDiscordRouteTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        public const uint PoliteRouteMetric = 35;
        private static readonly byte[] VoiceDecoyTtls = new byte[] { 3, 4, 5, 6 };
        private static readonly byte[] GameUdpDecoyTtls = new byte[] { 2, 3, 4, 4 };
        private int _discordVoiceActive;
        private volatile int _tunMtu = 1400;

        public static uint ComputeAdaptiveTunMtu(int physMtu)
        {
            int m = (physMtu >= 576 && physMtu <= 9000) ? physMtu : 1500;
            int tun = Math.Min(1400, m - 80);
            if (tun < 1200) tun = 1200;
            return (uint)tun;
        }

        public static bool IsDeferredGcpVoicePrefix(SplitRoutePrefix r)
        {
            return r.IsDiscordVoice && r.NetworkHostOrder == 0x23D80000u && r.PrefixLength == 14;
        }

        public static bool ShouldInstallStaticRouteOnBoot(SplitRoutePrefix r, bool discordVoiceActive)
        {
            // Blanket 35.216.0.0/14 is NEVER installed in v6.2; dynamic /32 *.discord.media routes are added instead
            if (IsDeferredGcpVoicePrefix(r)) return false;
            return true;
        }

        private sealed class GameUdpFlowState
        {
            public int HandshakeCount;
            public bool BurstSent;
            public long LastSeenTicks;
        }

        private sealed class VoiceFlowState
        {
            public int TotalVoicePackets;
            public int HandshakeCount;
            public bool SawHandshake;
            public bool SetupSent;
            public long FirstSeenTicks;
            public long FirstHandshakeAttemptTicks;
            public long WindowStartTicks;
            public long LastSeenTicks;
            public long LastInboundReplyTicks;
            public long LastRepunchTicks;
        }

        private long _voiceSilentRepunchCount;
        private long _quicFastFallbacksCount;
        public long VoiceSilentRepunchCount => Interlocked.Read(ref _voiceSilentRepunchCount);
        public long QuicFastFallbacksCount => Interlocked.Read(ref _quicFastFallbacksCount);

        private struct UdpNatKey : IEquatable<UdpNatKey>
        {
            public readonly uint OrigSrcIp;
            public readonly ushort SrcPort;

            public UdpNatKey(uint origSrcIp, ushort srcPort)
            {
                OrigSrcIp = origSrcIp;
                SrcPort = srcPort;
            }

            public bool Equals(UdpNatKey other) => OrigSrcIp == other.OrigSrcIp && SrcPort == other.SrcPort;
            public override bool Equals(object obj) => obj is UdpNatKey other && Equals(other);
            public override int GetHashCode() => unchecked((int)(OrigSrcIp ^ ((uint)SrcPort << 16)));
        }

        private sealed class UdpRelaySession : IDisposable
        {
            private readonly WintunHybridEngine _owner;
            public readonly UdpNatKey Key;
            public readonly Socket OutSocket;
            public readonly object SendLock = new object();
            public long LastActivityTicks;
            private readonly byte[] _rxBuf = new byte[4096];
            private int _rxErrors;
            private int _disposed;

            public UdpRelaySession(WintunHybridEngine owner, UdpNatKey key)
            {
                _owner = owner;
                Key = key;
                LastActivityTicks = DateTime.UtcNow.Ticks;
                OutSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try { OutSocket.IOControl((IOControlCode)SioUdpConnReset, new byte[] { 0, 0, 0, 0 }, null); } catch { }
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(OutSocket);
                OutSocket.Bind(new IPEndPoint(IPAddress.Any, 0));
            }

            public void StartReceive()
            {
                BeginRecv();
            }

            private void BeginRecv()
            {
                if (Volatile.Read(ref _disposed) != 0 || !_owner._running) return;
                byte[] buf = _rxBuf;
                EndPoint remoteEp = new IPEndPoint(IPAddress.Any, 0);
                try
                {
                    OutSocket.BeginReceiveFrom(buf, 28, buf.Length - 28, SocketFlags.None, ref remoteEp, ar =>
                    {
                        bool fatalError = false;
                        try
                        {
                            if (Volatile.Read(ref _disposed) != 0 || !_owner._running) return;
                            EndPoint srcEp = new IPEndPoint(IPAddress.Any, 0);
                            int n = OutSocket.EndReceiveFrom(ar, ref srcEp);
                            _rxErrors = 0;
                            var peer = srcEp as IPEndPoint;
                            if (n > 0 && peer != null && peer.AddressFamily == AddressFamily.InterNetwork)
                            {
                                long nowTicks = DateTime.UtcNow.Ticks;
                                Interlocked.Exchange(ref LastActivityTicks, nowTicks);
                                byte[] sb = peer.Address.GetAddressBytes();
                                uint remoteIp = ((uint)sb[0] << 24) | ((uint)sb[1] << 16) | ((uint)sb[2] << 8) | sb[3];
                                if ((buf[28] & 0xFF) < 0x80 && n <= 160)
                                {
                                    _owner.ObserveInboundTunUdpReply(Key.SrcPort, (ushort)peer.Port, remoteIp, nowTicks);
                                }
                                int totalLen = 28 + n;
                                if (totalLen <= 65535)
                                {
                                    buf[0] = 0x45;
                                    buf[1] = 0x00;
                                    PacketDesyncCodec.WriteUInt16Be(buf, 2, (ushort)totalLen);
                                    PacketDesyncCodec.WriteUInt16Be(buf, 4, (ushort)(peer.Port ^ Key.SrcPort));
                                    buf[6] = 0x40; buf[7] = 0x00;
                                    buf[8] = 64;
                                    buf[9] = 17;
                                    buf[10] = 0; buf[11] = 0;
                                    PacketDesyncCodec.WriteUInt32Be(buf, 12, remoteIp);
                                    PacketDesyncCodec.WriteUInt32Be(buf, 16, Key.OrigSrcIp);
                                    PacketDesyncCodec.WriteUInt16Be(buf, 20, (ushort)peer.Port);
                                    PacketDesyncCodec.WriteUInt16Be(buf, 22, Key.SrcPort);
                                    PacketDesyncCodec.WriteUInt16Be(buf, 24, (ushort)(8 + n));
                                    buf[26] = 0; buf[27] = 0;
                                    PacketDesyncCodec.UpdateChecksums(buf, totalLen);
                                    _owner.WritePacketToTun(buf, totalLen);
                                }
                            }
                        }
                        catch (ObjectDisposedException)
                        {
                            fatalError = true;
                        }
                        catch (SocketException se)
                        {
                            if (se.SocketErrorCode == SocketError.NotSocket ||
                                se.SocketErrorCode == SocketError.Shutdown ||
                                se.SocketErrorCode == SocketError.OperationAborted ||
                                se.SocketErrorCode == SocketError.Interrupted ||
                                Interlocked.Increment(ref _rxErrors) >= 8)
                            {
                                fatalError = true;
                            }
                        }
                        catch
                        {
                            if (Interlocked.Increment(ref _rxErrors) >= 8)
                                fatalError = true;
                        }
                        finally
                        {
                            if (fatalError)
                            {
                                Dispose();
                            }
                            else if (Volatile.Read(ref _disposed) == 0 && _owner._running)
                            {
                                BeginRecv();
                            }
                        }
                    }, null);
                }
                catch
                {
                    Dispose();
                }
            }

            public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
                try
                {
                    UdpRelaySession cur;
                    if (_owner._udpSessions.TryGetValue(Key, out cur) && ReferenceEquals(cur, this))
                    {
                        _owner._udpSessions.TryRemove(Key, out cur);
                    }
                }
                catch { }
                try { OutSocket.Close(); } catch { }
            }
        }

        private IntPtr _adapter = IntPtr.Zero;
        private IntPtr _session = IntPtr.Zero;
        private IntPtr _stopEvent = IntPtr.Zero;
        private ulong _adapterLuid;
        private uint _adapterIfIndex;
        private Thread _rxThread;
        private Timer _cleanupTimer;
        private int _cleanupInFlight;
        private Timer _networkChangeTimer;
        private UserspaceTcpStack _tcpStack;
        private volatile bool _running;
        private bool _poolOwned;
        private int _networkEventsSubscribed;
        private string _lastNetworkFingerprint;
        private readonly object _lifecycleLock = new object();
        private readonly object _tunSendLock = new object();
        private readonly object _networkChangeLock = new object();
        private readonly byte[] _rstScratch = new byte[128];
        private readonly byte[] _quicVnScratch = new byte[256];

        private readonly ConcurrentDictionary<UdpNatKey, UdpRelaySession> _udpSessions =
            new ConcurrentDictionary<UdpNatKey, UdpRelaySession>();
        private readonly ConcurrentDictionary<ulong, VoiceFlowState> _voiceFlows =
            new ConcurrentDictionary<ulong, VoiceFlowState>();
        private readonly ConcurrentDictionary<ulong, GameUdpFlowState> _gameUdpFlows =
            new ConcurrentDictionary<ulong, GameUdpFlowState>();
        private readonly ConcurrentDictionary<uint, long> _dynamicDiscordVoiceIps =
            new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, byte> _dynamicRescuedGameIps =
            new ConcurrentDictionary<uint, byte>();
        private readonly ConcurrentDictionary<string, long> _addedDynamicRouteIps =
            new ConcurrentDictionary<string, long>(StringComparer.Ordinal);

        public bool IsRunning => _running;
        public string ActivePhysicalInterfaceName => PhysicalInterfaceRouter.ActivePhysicalInterfaceName;
        public int ActiveUdpSessions => _udpSessions.Count;
        public int ActiveTcpFlows => _tcpStack != null ? _tcpStack.ActiveFlowCount : 0;
        public int DynamicVoiceRouteCount => _addedDynamicRouteIps.Count;

        public event Action<string> OnLogEvent;

        public static void CleanupStaleAdapterIfPresent()
        {
            string ignoredPath, ignoredErr;
            if (!WintunNative.EnsureNativeLoaded(out ignoredPath, out ignoredErr)) return;
            try
            {
                IntPtr stale = WintunNative.WintunOpenAdapter(AdapterName);
                if (stale != IntPtr.Zero)
                {
                    WintunNative.WintunCloseAdapter(stale);
                    Thread.Sleep(50);
                }
            }
            catch { }
        }

        public static bool ShouldEmitVoiceDecoyOnPacket(byte[] buf, int off, int plen, uint dstIpHostOrder, ushort dstPort, bool isLearnedDiscordIp)
        {
            if (buf == null || off < 0 || plen <= 0 || off + plen > buf.Length) return false;
            if (dstPort < 1024 || WinDivertEngine.IsStandardNonDiscordGameUdpPort(dstPort)) return false;

            bool isDiscordCidr = PacketDesyncCodec.IsDiscordVoiceRangeIPv4(dstIpHostOrder, dstPort);
            if (!isDiscordCidr && !isLearnedDiscordIp) return false;

            bool isRtpMedia = (buf[off] & 0xFF) >= 0x80;
            if (isRtpMedia) return false;

            bool isDiscordDisc = PacketDesyncCodec.IsDiscordIpDiscovery(buf, off, plen, dstPort);
            bool isStunOrDtls = !isDiscordDisc &&
                (PacketDesyncCodec.IsStunPacket(buf, off, plen) || PacketDesyncCodec.IsDtlsHandshake(buf, off, plen));

            return isDiscordDisc || isStunOrDtls;
        }

        public static bool ShouldEmitGameUdpAntiThrottle(
            byte[] buf, int off, int plen, uint dstIpHostOrder, ushort dstPort,
            int handshakeCount, bool burstAlreadySent, bool ispThrottlingDetected,
            bool vpnSymbiosisActive = false)
        {
            if (buf == null || off < 0 || plen <= 0 || off + plen > buf.Length) return false;
            if (dstPort < 1024 || dstPort == 5353) return false;
            if (!IsPublicUnicastHostOrderIPv4(dstIpHostOrder)) return false;
            if (PacketDesyncCodec.IsDiscordVoiceRangeIPv4(dstIpHostOrder, dstPort)) return false;
            if (vpnSymbiosisActive || !ispThrottlingDetected) return false;

            bool isGameHandshake =
                PacketDesyncCodec.IsRakNetGameHandshake(buf, off, plen) ||
                PacketDesyncCodec.IsStunPacket(buf, off, plen) ||
                PacketDesyncCodec.IsDtlsHandshake(buf, off, plen);
            if (!isGameHandshake) return false;
            if (burstAlreadySent || handshakeCount < 1 || handshakeCount > 3) return false;

            return true;
        }

        private static bool IsPublicUnicastHostOrderIPv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFF;
            uint b1 = (ip >> 16) & 0xFF;
            if (b0 == 0 || b0 == 10 || b0 == 127) return false;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return false;
            if (b0 == 169 && b1 == 254) return false;
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return false;
            if (b0 == 192 && b1 == 168) return false;
            if (b0 >= 224) return false;
            return true;
        }

        public bool Start(out string error)
        {
            error = null;
            lock (_lifecycleLock)
            {
                if (_running) return true;

                if (!WinDivertNative.IsAdministrator())
                {
                    error = "Требуются права администратора для создания адаптера Wintun.";
                    return false;
                }

                string dllPath;
                if (!WintunNative.EnsureNativeLoaded(out dllPath, out error))
                {
                    return false;
                }

                // Pillar D: check VPN symbiosis (including split-tunnel adapters) BEFORE creating TUN routes
                NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow();
                var vpnSnap = NetworkAccelerator.GetVpnSymbiosisSnapshot();
                if (vpnSnap.FullTunnelVpnActive || vpnSnap.HasAnyThirdPartyVpn)
                {
                    error = "Обнаружен активный VPN-адаптер (" + vpnSnap.ActiveVpnName + ") — Wintun Split-Tunnel пропущен для чистого симбиоза.";
                    return false;
                }

                int physV4, physV6;
                string physName;
                if (!PhysicalInterfaceRouter.FindPhysicalInternetInterface(out physV4, out physV6, out physName))
                {
                    error = "Не найден активный физический сетевой адаптер с шлюзом интернета.";
                    return false;
                }
                PhysicalInterfaceRouter.SetActivePhysicalInterface(physV4, physV6, physName);

                CleanupStaleAdapterIfPresent();

                Guid g = AdapterGuid;
                IntPtr adapter = WintunNative.WintunCreateAdapter(AdapterName, TunnelType, ref g);
                if (adapter == IntPtr.Zero)
                {
                    Thread.Sleep(150);
                    CleanupStaleAdapterIfPresent();
                    g = AdapterGuid;
                    adapter = WintunNative.WintunCreateAdapter(AdapterName, TunnelType, ref g);
                }
                if (adapter == IntPtr.Zero)
                {
                    int winErr = Marshal.GetLastWin32Error();
                    PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                    error = "WintunCreateAdapter error " + winErr;
                    return false;
                }

                ulong luid;
                WintunNative.WintunGetAdapterLUID(adapter, out luid);
                uint ifIdx = 0;

                try
                {
                    if (!ConfigureAdapterIpAndRoutes(luid, out ifIdx, out error))
                    {
                        WintunNative.WintunCloseAdapter(adapter);
                        PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                        return false;
                    }

                    IntPtr session = WintunNative.WintunStartSession(adapter, WintunRingCapacity);
                    if (session == IntPtr.Zero)
                    {
                        int sErr = Marshal.GetLastWin32Error();
                        WintunNative.WintunCloseAdapter(adapter);
                        PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                        error = "WintunStartSession error " + sErr;
                        return false;
                    }

                    IntPtr stopEvt = WintunNative.CreateEventW(IntPtr.Zero, true, false, null);
                    if (stopEvt == IntPtr.Zero)
                    {
                        WintunNative.WintunEndSession(session);
                        WintunNative.WintunCloseAdapter(adapter);
                        PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                        error = "CreateEventW failed";
                        return false;
                    }

                    _adapter = adapter;
                    _adapterLuid = luid;
                    _adapterIfIndex = ifIdx;
                    _session = session;
                    _stopEvent = stopEvt;

                    _tcpStack = new UserspaceTcpStack(
                        TunnelIpv4HostOrder,
                        WritePacketToTun,
                        HandleAcceptedTcpStream,
                        Log);

                    TelegramWssFront.PrewarmedWsPool.AcquireOwner();
                    _poolOwned = true;
                    DohResolver.StartBackgroundPreWarm();

                    _lastNetworkFingerprint = DohResolver.GetActiveNetworkFingerprint();
                    _running = true;

                    SyncExistingDiscordMediaRoutes();
                    DohResolver.OnDiscordAddressesResolved += OnDiscordDomainResolved;
                    DohResolver.OnBlockedGameAddressesResolved += OnBlockedGameDomainResolved;
                    WinDivertEngine.OnIspGameThrottlingDetected += SyncExistingBlockedGameRoutes;
                    if (WinDivertEngine.IspGameThrottlingDetected)
                    {
                        SyncExistingBlockedGameRoutes();
                    }
                    WinDivertEngine.StartBackgroundGameIspProbe(Log);
                    SubscribeNetworkEvents();

                    _cleanupTimer = new Timer(_ => { try { SweepUdpAndVoiceState(); } catch { } }, null, 30000, 30000);
                    _rxThread = new Thread(RxLoop)
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.AboveNormal,
                        Name = "NetPulse-Wintun-Rx"
                    };
                    _rxThread.Start();

                    Log("Wintun Split-Tunnel активен (" + physName + " if=" + physV4 + " · Discord Voice + TG Auto · Игры 0ms DIRECT)");
                    return true;
                }
                catch (Exception ex)
                {
                    try { WintunNative.WintunCloseAdapter(adapter); } catch { }
                    PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                    error = ex.Message;
                    return false;
                }
            }
        }

        public void Stop()
        {
            lock (_lifecycleLock)
            {
                DohResolver.OnDiscordAddressesResolved -= OnDiscordDomainResolved;
                DohResolver.OnBlockedGameAddressesResolved -= OnBlockedGameDomainResolved;
                WinDivertEngine.OnIspGameThrottlingDetected -= SyncExistingBlockedGameRoutes;
                UnsubscribeNetworkEvents();

                if (!_running && _adapter == IntPtr.Zero && _session == IntPtr.Zero)
                    return;

                _running = false;
                PhysicalInterfaceRouter.ClearActivePhysicalInterface();

                if (_stopEvent != IntPtr.Zero)
                {
                    try { WintunNative.SetEvent(_stopEvent); } catch { }
                }

                if (_rxThread != null)
                {
                    try { _rxThread.Join(1500); } catch { }
                    _rxThread = null;
                }

                try { _cleanupTimer?.Dispose(); } catch { }
                _cleanupTimer = null;

                if (_tcpStack != null)
                {
                    try { _tcpStack.Dispose(); } catch { }
                    _tcpStack = null;
                }

                foreach (var kv in _udpSessions)
                {
                    try { kv.Value.Dispose(); } catch { }
                }
                _udpSessions.Clear();
                _voiceFlows.Clear();
                _gameUdpFlows.Clear();
                _dynamicDiscordVoiceIps.Clear();
                _dynamicRescuedGameIps.Clear();
                _addedDynamicRouteIps.Clear();

                if (_session != IntPtr.Zero)
                {
                    try { WintunNative.WintunEndSession(_session); } catch { }
                    _session = IntPtr.Zero;
                }
                if (_adapter != IntPtr.Zero)
                {
                    try { WintunNative.WintunCloseAdapter(_adapter); } catch { }
                    _adapter = IntPtr.Zero;
                }
                if (_stopEvent != IntPtr.Zero)
                {
                    try { WintunNative.CloseHandle(_stopEvent); } catch { }
                    _stopEvent = IntPtr.Zero;
                }

                if (_poolOwned)
                {
                    _poolOwned = false;
                    TelegramWssFront.PrewarmedWsPool.ReleaseOwner();
                }
                _adapterLuid = 0;
                _adapterIfIndex = 0;
                Log("Wintun Split-Tunnel остановлен, виртуальный адаптер и маршруты удалены.");
            }
        }

        private bool ConfigureAdapterIpAndRoutes(ulong luid, out uint ifIdx, out string error)
        {
            ifIdx = 0;
            error = null;

            WintunNative.MIB_UNICASTIPADDRESS_ROW ipRow;
            WintunNative.InitializeUnicastIpAddressEntry(out ipRow);
            ipRow.InterfaceLuid = luid;
            ipRow.Address.SetIPv4(TunnelIpv4HostOrder);
            ipRow.OnLinkPrefixLength = TunnelIpv4PrefixLength;
            ipRow.PrefixOrigin = WintunNative.IpPrefixOriginManual;
            ipRow.SuffixOrigin = WintunNative.IpSuffixOriginManual;
            ipRow.DadState = WintunNative.IpDadStatePreferred;

            uint rc = WintunNative.CreateUnicastIpAddressEntry(ref ipRow);
            if (rc != 0 && rc != (uint)WintunNative.ErrorAlreadyExists && rc != unchecked((uint)WintunNative.ErrorObjectAlreadyExists))
            {
                error = "CreateUnicastIpAddressEntry(IPv4) error " + rc;
                return false;
            }

            WintunNative.MIB_IPINTERFACE_ROW ifRow;
            WintunNative.InitializeIpInterfaceEntry(out ifRow);
            ifRow.Family = WintunNative.AfInet;
            ifRow.InterfaceLuid = luid;
            rc = WintunNative.GetIpInterfaceEntry(ref ifRow);
            if (rc != 0)
            {
                error = "GetIpInterfaceEntry(IPv4) error " + rc;
                return false;
            }

            uint tunMtu = ComputeAdaptiveTunMtu(NetworkAccelerator.RefreshActiveMtu());
            _tunMtu = (int)tunMtu;
            bool discordActiveNow = Volatile.Read(ref _discordVoiceActive) != 0 || !DohResolver.DiscordAddressCache.IsEmpty;

            ifIdx = ifRow.InterfaceIndex;
            ifRow.SitePrefixLength = 0; // Required on IPv4 before SetIpInterfaceEntry
            ifRow.UseAutomaticMetric = 0;
            ifRow.Metric = PoliteRouteMetric;
            ifRow.NlMtu = tunMtu;
            ifRow.WeakHostReceive = 1; // Allow receiving RST/UDP replies addressed to pre-launch NIC IP
            rc = WintunNative.SetIpInterfaceEntry(ref ifRow);
            if (rc != 0)
            {
                error = "SetIpInterfaceEntry(IPv4) error " + rc;
                return false;
            }

            for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
            {
                SplitRoutePrefix r = StaticSplitRoutesV4[i];
                if (!ShouldInstallStaticRouteOnBoot(r, discordActiveNow))
                    continue;
                if (!AddSplitRouteV4(luid, ifIdx, r.NetworkHostOrder, r.PrefixLength, PoliteRouteMetric, out rc))
                {
                    error = "CreateIpForwardEntry2(IPv4) error " + rc + " for " + PacketDesyncCodec.FormatIPv4(r.NetworkHostOrder) + "/" + r.PrefixLength;
                    return false;
                }
            }

            // Optional IPv6 ULA + Telegram IPv6 fail-fast routes (best-effort if IPv6 enabled on host)
            try
            {
                WintunNative.MIB_UNICASTIPADDRESS_ROW ip6Row;
                WintunNative.InitializeUnicastIpAddressEntry(out ip6Row);
                ip6Row.InterfaceLuid = luid;
                ip6Row.Address.SetIPv6(TunnelIpv6Ula);
                ip6Row.OnLinkPrefixLength = 126;
                ip6Row.PrefixOrigin = WintunNative.IpPrefixOriginManual;
                ip6Row.SuffixOrigin = WintunNative.IpSuffixOriginManual;
                ip6Row.DadState = WintunNative.IpDadStatePreferred;
                uint rc6 = WintunNative.CreateUnicastIpAddressEntry(ref ip6Row);
                if (rc6 == 0 || rc6 == (uint)WintunNative.ErrorAlreadyExists || rc6 == unchecked((uint)WintunNative.ErrorObjectAlreadyExists))
                {
                    WintunNative.MIB_IPINTERFACE_ROW if6Row;
                    WintunNative.InitializeIpInterfaceEntry(out if6Row);
                    if6Row.Family = WintunNative.AfInet6;
                    if6Row.InterfaceLuid = luid;
                    if (WintunNative.GetIpInterfaceEntry(ref if6Row) == 0)
                    {
                        if6Row.UseAutomaticMetric = 0;
                        if6Row.Metric = PoliteRouteMetric;
                        if6Row.NlMtu = (uint)Math.Max(1280, Math.Min(1400, _tunMtu));
                        if6Row.WeakHostReceive = 1;
                        WintunNative.SetIpInterfaceEntry(ref if6Row);
                    }
                    for (int i = 0; i < TelegramIpv6Prefixes.Length; i++)
                    {
                        AddSplitRouteV6(luid, ifIdx, TelegramIpv6Prefixes[i].Key, TelegramIpv6Prefixes[i].Value, PoliteRouteMetric);
                    }
                }
            }
            catch { }

            return true;
        }

        private static bool AddSplitRouteV4(ulong luid, uint ifIdx, uint networkHostOrder, byte prefixLen, uint metric, out uint errCode)
        {
            WintunNative.MIB_IPFORWARD_ROW2 row;
            WintunNative.InitializeIpForwardEntry(out row);
            row.InterfaceLuid = luid;
            row.InterfaceIndex = ifIdx;
            row.DestinationPrefix.Prefix.SetIPv4(networkHostOrder);
            row.DestinationPrefix.PrefixLength = prefixLen;
            row.NextHop.SetIPv4(0); // On-link TUN route
            row.Metric = metric;
            row.Protocol = WintunNative.MibIpProtoNetMgmt;

            errCode = WintunNative.CreateIpForwardEntry2(ref row);
            return errCode == 0 || errCode == (uint)WintunNative.ErrorAlreadyExists || errCode == unchecked((uint)WintunNative.ErrorObjectAlreadyExists);
        }

        private static void DeleteSplitRouteV4(ulong luid, uint ifIdx, uint networkHostOrder, byte prefixLen)
        {
            if (luid == 0 || ifIdx == 0) return;
            try
            {
                WintunNative.MIB_IPFORWARD_ROW2 row;
                WintunNative.InitializeIpForwardEntry(out row);
                row.InterfaceLuid = luid;
                row.InterfaceIndex = ifIdx;
                row.DestinationPrefix.Prefix.SetIPv4(networkHostOrder);
                row.DestinationPrefix.PrefixLength = prefixLen;
                row.NextHop.SetIPv4(0);
                row.Metric = PoliteRouteMetric;
                row.Protocol = WintunNative.MibIpProtoNetMgmt;
                WintunNative.DeleteIpForwardEntry2(ref row);
            }
            catch { }
        }

        private static void AddSplitRouteV6(ulong luid, uint ifIdx, byte[] prefix16, byte prefixLen, uint metric)
        {
            WintunNative.MIB_IPFORWARD_ROW2 row;
            WintunNative.InitializeIpForwardEntry(out row);
            row.InterfaceLuid = luid;
            row.InterfaceIndex = ifIdx;
            row.DestinationPrefix.Prefix.SetIPv6(prefix16);
            row.DestinationPrefix.PrefixLength = prefixLen;
            row.NextHop.SetIPv6(new byte[16]);
            row.Metric = metric;
            row.Protocol = WintunNative.MibIpProtoNetMgmt;
            WintunNative.CreateIpForwardEntry2(ref row);
        }

        private void SyncExistingDiscordMediaRoutes()
        {
            try
            {
                foreach (var kv in DohResolver.DiscordAddressCache)
                {
                    if (IsDiscordMediaHost(kv.Key) && kv.Value != null)
                    {
                        AddDynamicDiscordMediaRoutes(kv.Value);
                    }
                }
            }
            catch { }
        }

        private void OnDiscordDomainResolved(string host, IPAddress[] ips)
        {
            if (!_running || ips == null || ips.Length == 0 || !IsDiscordMediaHost(host))
                return;
            AddDynamicDiscordMediaRoutes(ips);
        }

        private void SyncExistingBlockedGameRoutes()
        {
            if (!_running || !WinDivertEngine.IspGameThrottlingDetected) return;
            try
            {
                foreach (var kv in DohResolver.AddressCache)
                {
                    if (kv.Value != null && kv.Value.Length > 0 && IsEligibleBlockedGameRouteHost(kv.Key))
                    {
                        AddDynamicGameMatchmakingRoutes(kv.Value);
                    }
                }
            }
            catch { }
        }

        private void OnBlockedGameDomainResolved(string host, IPAddress[] ips)
        {
            if (!_running || !WinDivertEngine.IspGameThrottlingDetected || ips == null || ips.Length == 0)
                return;
            if (!IsEligibleBlockedGameRouteHost(host))
                return;
            AddDynamicGameMatchmakingRoutes(ips);
        }

        private static bool IsEligibleBlockedGameRouteHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            if (PacketDesyncCodec.IsPureDomesticDomain(host) ||
                PacketDesyncCodec.IsAntiCheatDomain(host) ||
                IsDiscordMediaHost(host))
                return false;
            return DohResolver.ShouldRescueGameDns(host);
        }

        private void AddDynamicGameMatchmakingRoutes(IPAddress[] ips)
        {
            if (!_running || !WinDivertEngine.IspGameThrottlingDetected || _adapterLuid == 0 || _addedDynamicRouteIps.Count >= 256)
                return;
            for (int i = 0; i < ips.Length; i++)
            {
                IPAddress ip = ips[i];
                if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork || !DohResolver.IsValidPublicUnicastIp(ip))
                    continue;
                byte[] b = ip.GetAddressBytes();
                uint hostIp = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                if (PacketDesyncCodec.IsDiscordVoiceRangeIPv4(hostIp, 50000) ||
                    PacketDesyncCodec.IsTelegramDcIPv4(hostIp))
                    continue;

                _dynamicRescuedGameIps[hostIp] = 1;
                string key = ip.ToString();
                if (_addedDynamicRouteIps.TryAdd(key, DateTime.UtcNow.Ticks + DynamicDiscordRouteTtlTicks))
                {
                    uint ignored;
                    AddSplitRouteV4(_adapterLuid, _adapterIfIndex, hostIp, 32, PoliteRouteMetric, out ignored);
                }
            }
        }

        private static bool IsDiscordMediaHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return host.Equals("discord.media", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discord.media", StringComparison.OrdinalIgnoreCase);
        }

        private void AddDynamicDiscordMediaRoutes(IPAddress[] ips)
        {
            if (!_running || _adapterLuid == 0 || ips == null) return;
            Volatile.Write(ref _discordVoiceActive, 1);
            long now = DateTime.UtcNow.Ticks;
            long expires = now + DynamicDiscordRouteTtlTicks;

            if (_addedDynamicRouteIps.Count >= MaxDynamicDiscordRoutes)
            {
                PruneExpiredDynamicDiscordRoutes(now);
            }

            for (int i = 0; i < ips.Length; i++)
            {
                IPAddress ip = ips[i];
                if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork || !DohResolver.IsValidPublicUnicastIp(ip))
                    continue;
                byte[] b = ip.GetAddressBytes();
                uint hostIp = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                _dynamicDiscordVoiceIps[hostIp] = expires;

                // Skip /32 only if already covered by 66.22.192.0/18 (blanket 35.216/14 is NOT installed in v6.2)
                if (PacketDesyncCodec.IsDiscordVoiceCidrIPv4(hostIp))
                    continue;

                if (_addedDynamicRouteIps.Count >= MaxDynamicDiscordRoutes)
                    break;

                string key = ip.ToString();
                if (_addedDynamicRouteIps.TryAdd(key, expires))
                {
                    uint ignored;
                    AddSplitRouteV4(_adapterLuid, _adapterIfIndex, hostIp, 32, PoliteRouteMetric, out ignored);
                }
                else
                {
                    _addedDynamicRouteIps[key] = expires;
                }
            }
        }

        private void PruneExpiredDynamicDiscordRoutes(long nowTicks)
        {
            foreach (var kv in _dynamicDiscordVoiceIps)
            {
                if (kv.Value <= nowTicks)
                {
                    long ignored;
                    _dynamicDiscordVoiceIps.TryRemove(kv.Key, out ignored);
                }
            }
            foreach (var kv in _addedDynamicRouteIps)
            {
                if (kv.Value <= nowTicks)
                {
                    long ignored;
                    if (_addedDynamicRouteIps.TryRemove(kv.Key, out ignored))
                    {
                        IPAddress parsed;
                        if (IPAddress.TryParse(kv.Key, out parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
                        {
                            byte[] b = parsed.GetAddressBytes();
                            uint hostIp = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                            DeleteSplitRouteV4(_adapterLuid, _adapterIfIndex, hostIp, 32);
                        }
                    }
                }
            }
        }

        private void RxLoop()
        {
            IntPtr readEvt = WintunNative.WintunGetReadWaitEvent(_session);
            IntPtr[] waitHandles = new IntPtr[] { readEvt, _stopEvent };
            byte[] rxBuf = new byte[65536];

            while (_running)
            {
                try
                {
                    bool drainedAny = false;
                    while (_running)
                    {
                        uint pktLen;
                        IntPtr pktPtr = WintunNative.WintunReceivePacket(_session, out pktLen);
                        if (pktPtr == IntPtr.Zero)
                        {
                            int err = Marshal.GetLastWin32Error();
                            if (err == WintunNative.ErrorNoMoreItems)
                                break;
                            if (!_running) return;
                            Thread.Sleep(1);
                            break;
                        }

                        drainedAny = true;
                        int len = (int)pktLen;
                        if (len > 0 && len <= rxBuf.Length)
                        {
                            Marshal.Copy(pktPtr, rxBuf, 0, len);
                        }
                        WintunNative.WintunReleaseReceivePacket(_session, pktPtr);

                        if (len < 20 || len > rxBuf.Length) continue;
                        DispatchTunPacket(rxBuf, len);
                    }

                    if (!_running) break;
                    if (!drainedAny)
                    {
                        uint w = WintunNative.WaitForMultipleObjects(2, waitHandles, false, 1000);
                        if (w == WintunNative.WaitObject0 + 1) break;
                    }
                }
                catch
                {
                    if (!_running) break;
                    try { Thread.Sleep(5); } catch { }
                }
            }
        }

        private void DispatchTunPacket(byte[] rxBuf, int len)
        {
            try
            {
                int ipVer = (rxBuf[0] >> 4) & 0x0F;
                ParsedPacket pkt;
                if (!ParsedPacket.TryParse(rxBuf, len, out pkt))
                    return;

                if (ipVer == 6)
                {
                    // Instant fail-fast RST+ACK for IPv6 Telegram DC SYNs on dual-stack ISPs
                    if (pkt.Protocol == 6 &&
                        (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                        (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0 &&
                        PacketDesyncCodec.IsTelegramDcIPv6Dst(rxBuf, len))
                    {
                        int rstLen = PacketDesyncCodec.BuildInboundTcpRstForSynInto(rxBuf, pkt, _rstScratch);
                        if (rstLen > 0)
                        {
                            WritePacketToTun(_rstScratch, rstLen);
                        }
                    }
                    return;
                }

                if (ipVer != 4) return;
                uint b0 = (pkt.IPv4DstAddr >> 24) & 0xFF;
                if (pkt.IPv4DstAddr == TunnelIpv4HostOrder || b0 == 0 || b0 == 127 || b0 >= 224)
                    return;

                if (pkt.Protocol == 17)
                {
                    HandleTunUdpPacket(rxBuf, len, pkt);
                }
                else if (pkt.Protocol == 6)
                {
                    _tcpStack?.ProcessOutboundPacket(rxBuf, len, pkt);
                }
            }
            catch { }
        }

        internal bool InspectTunUdpForQuicVnForTest(byte[] rxBuf, int len, out byte[] vnPacket)
        {
            vnPacket = null;
            ParsedPacket pkt;
            if (!ParsedPacket.TryParse(rxBuf, len, out pkt) || pkt.IsIPv6 || pkt.Protocol != 17)
                return false;
            if (pkt.DstPort != 443 ||
                (IspStrategyCore.ActiveProfile != null && !IspStrategyCore.ActiveProfile.DirectQuicBlocked) ||
                WinDivertEngine.IsExcludedDoHIpv4(pkt.IPv4DstAddr) ||
                !PacketDesyncCodec.IsQuicInitial(rxBuf, pkt.PayloadOffset, pkt.PayloadLength))
            {
                return false;
            }
            vnPacket = PacketDesyncCodec.BuildInboundQuicVersionNegotiation(rxBuf, len, pkt);
            return vnPacket != null && vnPacket.Length > 0;
        }

        private void HandleTunUdpPacket(byte[] rxBuf, int len, in ParsedPacket pkt)
        {
            if (pkt.PayloadLength <= 0 || pkt.PayloadOffset + pkt.PayloadLength > len || pkt.DstPort == 0)
                return;

            // <5ms polymorphic QUIC Version Negotiation + ICMP fallback when UDP:443 hits TUN
            if (pkt.DstPort == 443 &&
                (IspStrategyCore.ActiveProfile == null || IspStrategyCore.ActiveProfile.DirectQuicBlocked) &&
                !WinDivertEngine.IsExcludedDoHIpv4(pkt.IPv4DstAddr) &&
                PacketDesyncCodec.IsQuicInitial(rxBuf, pkt.PayloadOffset, pkt.PayloadLength))
            {
                int vnLen = PacketDesyncCodec.BuildInboundQuicVersionNegotiationInto(rxBuf, len, pkt, _quicVnScratch);
                if (vnLen > 0)
                {
                    WritePacketToTun(_quicVnScratch, vnLen);
                }
                int icmpLen = PacketDesyncCodec.BuildInboundIcmpPortUnreachableInto(rxBuf, len, pkt, _quicVnScratch);
                if (icmpLen > 0)
                {
                    WritePacketToTun(_quicVnScratch, icmpLen);
                }
                Interlocked.Increment(ref _quicFastFallbacksCount);
                return;
            }

            var natKey = new UdpNatKey(pkt.IPv4SrcAddr, pkt.SrcPort);
            UdpRelaySession session;
            if (!_udpSessions.TryGetValue(natKey, out session) || session.IsDisposed)
            {
                if (session != null && session.IsDisposed)
                {
                    UdpRelaySession stale;
                    _udpSessions.TryRemove(natKey, out stale);
                }
                if (_udpSessions.Count >= MaxUdpSessions) SweepUdpAndVoiceState();
                var created = new UdpRelaySession(this, natKey);
                if (_udpSessions.TryAdd(natKey, created))
                {
                    created.StartReceive();
                    session = created;
                }
                else
                {
                    created.Dispose();
                    if (!_udpSessions.TryGetValue(natKey, out session) || session.IsDisposed) return;
                }
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            Interlocked.Exchange(ref session.LastActivityTicks, nowTicks);

            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;
            bool isRtpMedia = (rxBuf[off] & 0xFF) >= 0x80;
            bool isDiscordDisc = !isRtpMedia && PacketDesyncCodec.IsDiscordIpDiscovery(rxBuf, off, plen, pkt.DstPort);
            long dynExp;
            bool isLearned = _dynamicDiscordVoiceIps.TryGetValue(pkt.IPv4DstAddr, out dynExp) && dynExp > nowTicks;

            if (isDiscordDisc && pkt.DstPort >= 1024 && !WinDivertEngine.IsStandardNonDiscordGameUdpPort(pkt.DstPort) &&
                (isLearned || PacketDesyncCodec.IsDiscordVoiceRangeIPv4(pkt.IPv4DstAddr, pkt.DstPort)))
            {
                _dynamicDiscordVoiceIps[pkt.IPv4DstAddr] = nowTicks + DynamicDiscordRouteTtlTicks;
                isLearned = true;
            }

            bool emitDecoy = false;
            bool isCandidate = ShouldEmitVoiceDecoyOnPacket(rxBuf, off, plen, pkt.IPv4DstAddr, pkt.DstPort, isLearned);
            bool emitGameDecoy = false;
            if (isCandidate)
            {
                ulong vKey = WinDivertEngine.BuildFlowKey(pkt);
                VoiceFlowState vState = _voiceFlows.GetOrAdd(vKey, _ => new VoiceFlowState
                {
                    FirstSeenTicks = nowTicks,
                    FirstHandshakeAttemptTicks = nowTicks,
                    WindowStartTicks = nowTicks,
                    LastSeenTicks = nowTicks
                });

                lock (vState)
                {
                    Interlocked.Exchange(ref vState.LastSeenTicks, nowTicks);
                    vState.TotalVoicePackets++;
                    vState.HandshakeCount++;
                    vState.SawHandshake = true;

                    long lastInbound = Interlocked.Read(ref vState.LastInboundReplyTicks);
                    if (!vState.SetupSent)
                    {
                        vState.SetupSent = true;
                        vState.LastRepunchTicks = nowTicks;
                        vState.FirstHandshakeAttemptTicks = nowTicks;
                        emitDecoy = true;
                    }
                    else if (WinDivertEngine.ShouldTriggerVoiceSilenceRepunch(
                        vState.FirstHandshakeAttemptTicks, lastInbound, vState.HandshakeCount, vState.LastRepunchTicks, nowTicks, true))
                    {
                        vState.LastRepunchTicks = nowTicks;
                        Interlocked.Increment(ref _voiceSilentRepunchCount);
                        emitDecoy = true;
                    }
                }
            }
            else if (!isRtpMedia && pkt.DstPort >= 1024 && !isLearned &&
                     !PacketDesyncCodec.IsDiscordVoiceRangeIPv4(pkt.IPv4DstAddr, pkt.DstPort) &&
                     (PacketDesyncCodec.IsRakNetGameHandshake(rxBuf, off, plen) ||
                      PacketDesyncCodec.IsStunPacket(rxBuf, off, plen) ||
                      PacketDesyncCodec.IsDtlsHandshake(rxBuf, off, plen)))
            {
                if (_gameUdpFlows.Count >= 1024) SweepUdpAndVoiceState();
                ulong gKey = WinDivertEngine.BuildFlowKey(pkt);
                GameUdpFlowState gState = _gameUdpFlows.GetOrAdd(gKey, _ => new GameUdpFlowState { LastSeenTicks = nowTicks });
                lock (gState)
                {
                    if (nowTicks - gState.LastSeenTicks > TimeSpan.FromMinutes(3).Ticks)
                    {
                        gState.HandshakeCount = 0;
                        gState.BurstSent = false;
                    }
                    Interlocked.Exchange(ref gState.LastSeenTicks, nowTicks);
                    int hCount = ++gState.HandshakeCount;
                    bool fullVpn;
                    uint[] ignoredVpnEx;
                    string ignoredVpnName, ignoredVpnFp;
                    NetworkAccelerator.GetVpnSymbiosisState(out fullVpn, out ignoredVpnEx, out ignoredVpnName, out ignoredVpnFp);
                    emitGameDecoy = ShouldEmitGameUdpAntiThrottle(
                        rxBuf, off, plen, pkt.IPv4DstAddr, pkt.DstPort,
                        hCount, gState.BurstSent, WinDivertEngine.IspGameThrottlingDetected, fullVpn);
                    if (emitGameDecoy)
                    {
                        gState.BurstSent = true;
                    }
                }
            }

            uint netOrderIp = ((pkt.IPv4DstAddr & 0xFFu) << 24) |
                              ((pkt.IPv4DstAddr & 0xFF00u) << 8) |
                              ((pkt.IPv4DstAddr >> 8) & 0xFF00u) |
                              (pkt.IPv4DstAddr >> 24);
            var dstEp = new IPEndPoint(new IPAddress(netOrderIp), pkt.DstPort);

            lock (session.SendLock)
            {
                if (!_running) return;
                if (emitDecoy)
                {
                    try
                    {
                        // Strictly capped 4-packet QUIC Initial burst with safe TTL <= 6 when hops unmeasured
                        byte[] calibratedTtls = IspStrategyCore.GetCalibratedVoiceDecoyTtls(0);
                        if (calibratedTtls != null && calibratedTtls.Length > 0)
                        {
                            int count = Math.Min(4, calibratedTtls.Length);
                            for (int q = 0; q < count; q++)
                            {
                                byte ttl = (byte)Math.Min((int)calibratedTtls[q], 6);
                                byte[] decoy = PolymorphicStealthCodec.BuildPolymorphicQuicInitial();
                                session.OutSocket.Ttl = ttl;
                                session.OutSocket.SendTo(decoy, 0, decoy.Length, SocketFlags.None, dstEp);
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        try { session.OutSocket.Ttl = 128; } catch { }
                    }
                }
                else if (emitGameDecoy)
                {
                    try
                    {
                        byte[] gameTtls = IspStrategyCore.GetCalibratedVoiceDecoyTtls(0);
                        if (gameTtls == null || gameTtls.Length == 0) gameTtls = GameUdpDecoyTtls;
                        for (int g = 0; g < gameTtls.Length; g++)
                        {
                            byte[] decoy = PolymorphicStealthCodec.BuildPolymorphicQuicInitial();
                            session.OutSocket.Ttl = gameTtls[g];
                            session.OutSocket.SendTo(decoy, 0, decoy.Length, SocketFlags.None, dstEp);
                        }
                    }
                    catch { }
                    finally
                    {
                        try { session.OutSocket.Ttl = 128; } catch { }
                    }
                }
                session.OutSocket.SendTo(rxBuf, off, plen, SocketFlags.None, dstEp);
            }
        }

        internal void ObserveInboundTunUdpReply(ushort localPort, ushort remotePort, uint remoteIpHostOrder, long nowTicks)
        {
            if (_voiceFlows.IsEmpty) return;
            ulong revKey = ((ulong)localPort << 48) ^ ((ulong)remotePort << 32) ^ remoteIpHostOrder;
            VoiceFlowState vState;
            if (_voiceFlows.TryGetValue(revKey, out vState))
            {
                Interlocked.Exchange(ref vState.LastInboundReplyTicks, nowTicks);
            }
        }

        private void HandleAcceptedTcpStream(TunTcpStream tunStream, uint origDstIpHostOrder, ushort origDstPort)
        {
            string dstIpStr = PacketDesyncCodec.FormatIPv4(origDstIpHostOrder);
            if (PacketDesyncCodec.IsTelegramDcIPv4(origDstIpHostOrder))
            {
                TelegramWssFront.HandleTransparentStream(tunStream, dstIpStr, origDstPort, 6000);
                return;
            }

            // Fallback transparent TCP relay for non-Telegram destinations inside split routes (e.g. 35.216.0.0/14)
            Socket remoteSock = null;
            try
            {
                IPAddress dstIp = IPAddress.Parse(dstIpStr);
                remoteSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                BypassProxyEngine.ConfigureHighSpeedSocket(remoteSock);
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(remoteSock, dstIp);

                IAsyncResult ar = remoteSock.BeginConnect(dstIp, origDstPort, null, null);
                using (WaitHandle wh = ar.AsyncWaitHandle)
                {
                    if (!wh.WaitOne(3500))
                    {
                        tunStream.Abort();
                        return;
                    }
                }
                remoteSock.EndConnect(ar);

                byte[] firstBuf = new byte[16389];
                try { tunStream.ReadTimeout = 1500; } catch { }
                int firstLen = 0;
                try { firstLen = tunStream.Read(firstBuf, 0, firstBuf.Length); } catch { }
                if (firstLen > 0 && TlsDpiSplitter.LooksLikeClientHello(firstBuf, firstLen))
                {
                    int expectedHelloLen = TlsDpiSplitter.ExpectedClientHelloLength(firstBuf, firstLen);
                    if (expectedHelloLen > firstLen && expectedHelloLen <= firstBuf.Length)
                    {
                        try
                        {
                            tunStream.ReadTimeout = 250;
                            while (firstLen < expectedHelloLen)
                            {
                                int more = tunStream.Read(firstBuf, firstLen, expectedHelloLen - firstLen);
                                if (more <= 0) break;
                                firstLen += more;
                            }
                        }
                        catch { }
                    }
                }
                try { tunStream.ReadTimeout = Timeout.Infinite; } catch { }

                if (firstLen > 0)
                {
                    if (TlsDpiSplitter.LooksLikeClientHello(firstBuf, firstLen))
                    {
                        string sni = TlsDpiSplitter.ExtractSniHostname(firstBuf, firstLen);
                        bool hardPassthrough = !string.IsNullOrEmpty(sni) &&
                            (PacketDesyncCodec.IsPureDomesticDomain(sni) || PacketDesyncCodec.IsAntiCheatDomain(sni));
                        bool isGame = !string.IsNullOrEmpty(sni) && PacketDesyncCodec.IsPassthroughGameDomain(sni);
                        bool shouldDesyncGame = isGame &&
                            (WinDivertEngine.IspGameThrottlingDetected || _dynamicRescuedGameIps.ContainsKey(origDstIpHostOrder));
                        if (hardPassthrough || (isGame && !shouldDesyncGame))
                        {
                            TlsDpiSplitter.SendAllSocket(remoteSock, firstBuf, 0, firstLen);
                        }
                        else
                        {
                            UserspaceDesyncStrategy tunStrat =
                                (!string.IsNullOrEmpty(sni) && PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(sni))
                                    ? UserspaceDesyncStrategy.OobSniSplit
                                    : UserspaceDesyncStrategy.Compact4Record;
                            BypassProxyEngine.SendUserspaceStrategyPacket(remoteSock, firstBuf, firstLen,
                                tunStrat, sni ?? dstIpStr, 0);
                        }
                    }
                    else
                    {
                        TlsDpiSplitter.SendAllSocket(remoteSock, firstBuf, 0, firstLen);
                    }
                }

                TelegramWssFront.PumpStreamToSocketBidirectional(tunStream, remoteSock, () => tunStream.Abort());
            }
            catch
            {
                try { tunStream.Abort(); } catch { }
            }
            finally
            {
                try { remoteSock?.Close(); } catch { }
                try { tunStream.Dispose(); } catch { }
            }
        }

        private void WritePacketToTun(byte[] pkt, int len)
        {
            if (!_running || _session == IntPtr.Zero || pkt == null || len <= 0) return;
            lock (_tunSendLock)
            {
                if (!_running || _session == IntPtr.Zero) return;
                IntPtr dst = WintunNative.WintunAllocateSendPacket(_session, (uint)len);
                if (dst == IntPtr.Zero) return;
                Marshal.Copy(pkt, 0, dst, len);
                WintunNative.WintunSendPacket(_session, dst);
            }
        }

        private void SweepUdpAndVoiceState()
        {
            if (!_running) return;
            if (_udpSessions.IsEmpty && _voiceFlows.IsEmpty && _gameUdpFlows.IsEmpty &&
                _dynamicDiscordVoiceIps.IsEmpty && _addedDynamicRouteIps.IsEmpty)
                return;
            if (Interlocked.CompareExchange(ref _cleanupInFlight, 1, 0) != 0) return;

            try
            {
                long now = DateTime.UtcNow.Ticks;
                if (!_udpSessions.IsEmpty)
                {
                    long udpCutoff = now - TimeSpan.FromSeconds(UdpSessionIdleSeconds).Ticks;
                    foreach (var kv in _udpSessions)
                    {
                        if (kv.Value.IsDisposed || Interlocked.Read(ref kv.Value.LastActivityTicks) < udpCutoff)
                        {
                            UdpRelaySession removed;
                            if (_udpSessions.TryRemove(kv.Key, out removed))
                            {
                                try { removed.Dispose(); } catch { }
                            }
                        }
                    }
                }

                if (_voiceFlows.Count > 512)
                {
                    long voiceCutoff = now - TimeSpan.FromMinutes(30).Ticks;
                    foreach (var kv in _voiceFlows)
                    {
                        if (Interlocked.Read(ref kv.Value.LastSeenTicks) < voiceCutoff)
                        {
                            VoiceFlowState ignored;
                            _voiceFlows.TryRemove(kv.Key, out ignored);
                        }
                    }
                }

                if (!_dynamicDiscordVoiceIps.IsEmpty || !_addedDynamicRouteIps.IsEmpty)
                {
                    PruneExpiredDynamicDiscordRoutes(now);
                }

                if (_gameUdpFlows.Count > 512)
                {
                    long gameCutoff = now - TimeSpan.FromMinutes(5).Ticks;
                    foreach (var kv in _gameUdpFlows)
                    {
                        if (Interlocked.Read(ref kv.Value.LastSeenTicks) < gameCutoff)
                        {
                            GameUdpFlowState ignored;
                            _gameUdpFlows.TryRemove(kv.Key, out ignored);
                        }
                    }
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _cleanupInFlight, 0);
            }
        }

        private void SubscribeNetworkEvents()
        {
            if (Interlocked.CompareExchange(ref _networkEventsSubscribed, 1, 0) == 0)
            {
                try
                {
                    NetworkChange.NetworkAddressChanged += OnNetworkChangeEvent;
                    NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityEvent;
                    SystemPowerCoordinator.RegisterResumeHandler(OnPowerResume);
                }
                catch { }
            }
        }

        private void UnsubscribeNetworkEvents()
        {
            if (Interlocked.Exchange(ref _networkEventsSubscribed, 0) == 1)
            {
                try { NetworkChange.NetworkAddressChanged -= OnNetworkChangeEvent; } catch { }
                try { NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityEvent; } catch { }
                SystemPowerCoordinator.UnregisterResumeHandler(OnPowerResume);
            }
            lock (_networkChangeLock)
            {
                if (_networkChangeTimer != null)
                {
                    try { _networkChangeTimer.Dispose(); } catch { }
                    _networkChangeTimer = null;
                }
            }
        }

        public void OnPowerResume()
        {
            if (!_running) return;
            try
            {
                string currentFp = DohResolver.GetActiveNetworkFingerprint();
                lock (_networkChangeLock)
                {
                    _lastNetworkFingerprint = currentFp;
                }
                _voiceFlows.Clear();
                _gameUdpFlows.Clear();
                int v4, v6;
                string name;
                if (PhysicalInterfaceRouter.FindPhysicalInternetInterface(out v4, out v6, out name))
                {
                    PhysicalInterfaceRouter.SetActivePhysicalInterface(v4, v6, name);
                    Log("Wintun (PowerResume): физический адаптер обновлён -> " + name + " (if=" + v4 + ")");
                }
                if (_adapterLuid != 0 && _adapterIfIndex != 0)
                {
                    for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
                    {
                        SplitRoutePrefix r = StaticSplitRoutesV4[i];
                        if (!ShouldInstallStaticRouteOnBoot(r, false)) continue;
                        uint ignored;
                        AddSplitRouteV4(_adapterLuid, _adapterIfIndex, r.NetworkHostOrder, r.PrefixLength, PoliteRouteMetric, out ignored);
                    }
                }
            }
            catch { }
        }

        private void OnNetworkChangeEvent(object sender, EventArgs e) => ScheduleNetworkRefresh();
        private void OnNetworkAvailabilityEvent(object sender, NetworkAvailabilityEventArgs e) => ScheduleNetworkRefresh();

        private void ScheduleNetworkRefresh()
        {
            if (!_running) return;
            lock (_networkChangeLock)
            {
                if (!_running) return;
                if (_networkChangeTimer == null)
                    _networkChangeTimer = new Timer(_ => HandleDebouncedNetworkChange(), null, 500, Timeout.Infinite);
                else
                    try { _networkChangeTimer.Change(500, Timeout.Infinite); } catch { }
            }
        }

        private void HandleDebouncedNetworkChange()
        {
            if (!_running) return;
            try
            {
                string currentFp = DohResolver.GetActiveNetworkFingerprint();
                lock (_networkChangeLock)
                {
                    if (!BypassProxyEngine.ShouldResetForNetworkFingerprint(ref _lastNetworkFingerprint, currentFp))
                        return;
                }
                IspStrategyCore.HandleNetworkChanged(currentFp);
                _voiceFlows.Clear();
                int v4, v6;
                string name;
                if (PhysicalInterfaceRouter.FindPhysicalInternetInterface(out v4, out v6, out name))
                {
                    PhysicalInterfaceRouter.SetActivePhysicalInterface(v4, v6, name);
                    Log("Wintun: активный физический адаптер обновлён -> " + name + " (if=" + v4 + ")");
                }
            }
            catch { }
        }

        private void Log(string msg)
        {
            try { OnLogEvent?.Invoke("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg); } catch { }
        }

        public void Dispose()
        {
            Stop();
        }
    }
}
