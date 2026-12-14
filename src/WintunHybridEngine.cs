using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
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
    /// Full-Parity EAC / Vanguard / ARM64-safe L3 Hybrid Engine powered by official WHQL-signed Wintun 0.14.1:
    /// - Full system-wide coverage for Google/YouTube/Shorts/GGC, Discord TCP+Voice, Telegram, Cloudflare,
    ///   Meta/Instagram, AWS EU/US GameLift/DBD, Roblox, Hetzner, DigitalOcean, OVH, Fastly, Akamai —
    ///   plus real-time dynamic /32 route injection via DohResolver.OnForeignIpsResolved (cap 512, LRU eviction).
    /// - NEVER adds 0.0.0.0/0 or ::/0 default routes, and NEVER routes RFC1918/LAN, DoH servers, VPN/Fake-IP ranges,
    ///   or domestic Russian banks/VK/Yandex/Gosuslugi through TUN.
    /// - Userspace TCP: full PQ ML-KEM ClientHello reassembly, OOB+SLD split for YouTube/Shorts/GGC,
    ///   100% RFC-safe 0-fake split for DBD/games/anti-cheat CDNs, adaptive multi-strategy failover for all foreign sites,
    ///   and Telegram Obfuscated2 -> WSS fronting.
    /// - Userspace UDP: &lt;0.5ms inbound RFC 9000 QUIC Version Negotiation on UDP:443, Full-Cone NAT Discord Voice UDP
    ///   with low-TTL handshake decoys (0 decoys on SRTP media) &amp; clean Game UDP forwarding over physical NIC.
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
        private static int _runningInstanceCount;

        public static bool IsAnyInstanceRunning => Volatile.Read(ref _runningInstanceCount) > 0;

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
            // Discord Voice AS49544 range (dynamic *.discord.media /32s added via DohResolver.OnForeignIpsResolved)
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
            new SplitRoutePrefix(194, 221, 250, 0, 24, false),

            // Google / YouTube / Shorts / GGC (strictly excludes 8.8.8.8 & 8.8.4.4 DoH!)
            new SplitRoutePrefix(142, 250, 0, 0, 15, false),
            new SplitRoutePrefix(172, 217, 0, 0, 16, false),
            new SplitRoutePrefix(216, 58, 192, 0, 19, false),
            new SplitRoutePrefix(216, 239, 32, 0, 19, false),
            new SplitRoutePrefix(74, 125, 0, 0, 16, false),
            new SplitRoutePrefix(173, 194, 0, 0, 16, false),
            new SplitRoutePrefix(208, 117, 224, 0, 19, false),
            new SplitRoutePrefix(209, 85, 128, 0, 17, false),
            new SplitRoutePrefix(64, 233, 160, 0, 19, false),
            new SplitRoutePrefix(108, 177, 0, 0, 17, false),

            // Cloudflare & Discord TCP/Gateway/CDN (strictly excludes 1.1.1.1 & 1.0.0.1 DoH!)
            new SplitRoutePrefix(162, 158, 0, 0, 15, false),
            new SplitRoutePrefix(104, 16, 0, 0, 12, false),
            new SplitRoutePrefix(172, 64, 0, 0, 13, false),
            new SplitRoutePrefix(188, 114, 96, 0, 20, false),
            new SplitRoutePrefix(198, 41, 128, 0, 17, false),

            // Meta / Instagram / Facebook / WhatsApp
            new SplitRoutePrefix(157, 240, 0, 0, 16, false),
            new SplitRoutePrefix(31, 13, 64, 0, 18, false),
            new SplitRoutePrefix(185, 60, 216, 0, 22, false),
            new SplitRoutePrefix(57, 144, 0, 0, 14, false),

            // AWS EU / US GameLift / Dead by Daylight / CloudFront / Gaming Backends
            new SplitRoutePrefix(3, 64, 0, 0, 12, false),
            new SplitRoutePrefix(3, 120, 0, 0, 13, false),
            new SplitRoutePrefix(18, 184, 0, 0, 15, false),
            new SplitRoutePrefix(18, 192, 0, 0, 13, false),
            new SplitRoutePrefix(35, 156, 0, 0, 14, false),
            new SplitRoutePrefix(52, 28, 0, 0, 15, false),
            new SplitRoutePrefix(52, 57, 0, 0, 16, false),
            new SplitRoutePrefix(52, 58, 0, 0, 15, false),
            new SplitRoutePrefix(54, 93, 0, 0, 16, false),
            new SplitRoutePrefix(13, 32, 0, 0, 15, false),
            new SplitRoutePrefix(13, 224, 0, 0, 14, false),
            new SplitRoutePrefix(18, 64, 0, 0, 14, false),
            new SplitRoutePrefix(52, 16, 0, 0, 14, false),
            new SplitRoutePrefix(54, 72, 0, 0, 13, false),
            new SplitRoutePrefix(3, 208, 0, 0, 12, false),
            new SplitRoutePrefix(52, 0, 0, 0, 13, false),

            // Roblox / Fastly / Akamai (Steam, EAC CDN, Riot, Twitch, Reddit, GitHub)
            new SplitRoutePrefix(128, 116, 0, 0, 17, false),
            new SplitRoutePrefix(151, 101, 0, 0, 16, false),
            new SplitRoutePrefix(199, 232, 0, 0, 16, false),
            new SplitRoutePrefix(23, 32, 0, 0, 11, false),
            new SplitRoutePrefix(104, 64, 0, 0, 10, false),

            // Hetzner
            new SplitRoutePrefix(5, 9, 0, 0, 16, false),
            new SplitRoutePrefix(65, 21, 0, 0, 16, false),
            new SplitRoutePrefix(88, 99, 0, 0, 16, false),
            new SplitRoutePrefix(95, 216, 0, 0, 15, false),
            new SplitRoutePrefix(135, 181, 0, 0, 16, false),
            new SplitRoutePrefix(138, 201, 0, 0, 16, false),

            // DigitalOcean
            new SplitRoutePrefix(104, 248, 0, 0, 16, false),
            new SplitRoutePrefix(134, 209, 0, 0, 16, false),
            new SplitRoutePrefix(138, 68, 0, 0, 16, false),
            new SplitRoutePrefix(159, 65, 0, 0, 16, false),
            new SplitRoutePrefix(165, 22, 0, 0, 16, false),
            new SplitRoutePrefix(167, 99, 0, 0, 16, false),

            // OVH
            new SplitRoutePrefix(51, 38, 0, 0, 16, false),
            new SplitRoutePrefix(51, 68, 0, 0, 16, false),
            new SplitRoutePrefix(51, 75, 0, 0, 16, false),
            new SplitRoutePrefix(51, 77, 0, 0, 16, false),
            new SplitRoutePrefix(51, 83, 0, 0, 16, false),
            new SplitRoutePrefix(51, 89, 0, 0, 16, false),
            new SplitRoutePrefix(51, 91, 0, 0, 16, false),
            new SplitRoutePrefix(54, 36, 0, 0, 14, false)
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
        private const int UdpSessionIdleSeconds = 300;
        public const int MaxDynamicDiscordRoutes = 64;
        public const int MaxDynamicForeignRoutes = 512;
        private static readonly long DynamicDiscordRouteTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        private static readonly long DynamicForeignRouteTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        public const uint PoliteRouteMetric = 35;
        private static readonly byte[] VoiceDecoyTtls = new byte[] { 3, 4, 5, 6 };
        private static readonly byte[] GameUdpDecoyTtls = new byte[] { 2, 3, 4, 4 };
        private int _discordVoiceActive;
        private volatile int _tunMtu = 1400;

        internal enum TunTcpHandlingMode
        {
            DirectPassthrough = 0,
            RfcSafeAntiCheatSplit = 1,
            RfcSafeGameSplit = 2,
            YoutubeShortsOobSplit = 3,
            AdaptiveForeignDesync = 4
        }

        private sealed class DynamicRouteEntry
        {
            public uint IpHostOrder;
            public long LastTouchTicks;
            public long ExpiresAtTicks;
            public bool IsDiscordVoice;
            public string HostHint;
        }

        private sealed class TunStrategyEntry
        {
            public UserspaceDesyncStrategy Strategy;
            public long UpdatedAtTicks;
        }

        private static readonly UserspaceDesyncStrategy[] TunYoutubeLadder = new UserspaceDesyncStrategy[]
        {
            UserspaceDesyncStrategy.OobSniSplit,
            UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
            UserspaceDesyncStrategy.Hdr2Sni2Bulk,
            UserspaceDesyncStrategy.Compact4Record,
            UserspaceDesyncStrategy.Micro4FullFlush,
            UserspaceDesyncStrategy.Micro6SldFlush
        };

        private static readonly UserspaceDesyncStrategy[] TunForeignLadder = new UserspaceDesyncStrategy[]
        {
            UserspaceDesyncStrategy.Compact4Record,
            UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
            UserspaceDesyncStrategy.Hdr2Sni2Bulk,
            UserspaceDesyncStrategy.OobSniSplit,
            UserspaceDesyncStrategy.Micro4FullFlush,
            UserspaceDesyncStrategy.Micro6SldFlush
        };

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

        /// <summary>
        /// v6.7 Zero-Jitter Gaming: AWS EC2/GameLift match-server CIDR blocks (Dead by Daylight EU-Central-1 / EU-West-1 / US-East-1).
        /// Deferred on boot when the ISP does NOT throttle game traffic so DBD Unreal Engine UDP (7777-7999) flows 100%
        /// through the direct Windows kernel NIC with zero TUN overhead or jitter, while bhvrdbd.com HTTPS API still gets
        /// dynamic /32 routes via OnForeignDomainResolved and full AWS CIDRs activate automatically if ISP game throttling is detected.
        /// </summary>
        public static bool IsAwsGameLiftPrefix(SplitRoutePrefix r)
        {
            if (r.IsDiscordVoice) return false;
            uint n = r.NetworkHostOrder;
            byte p = r.PrefixLength;
            if (n == ((3u << 24) | (64u << 16)) && p == 12) return true;
            if (n == ((3u << 24) | (120u << 16)) && p == 13) return true;
            if (n == ((18u << 24) | (184u << 16)) && p == 15) return true;
            if (n == ((18u << 24) | (192u << 16)) && p == 13) return true;
            if (n == ((35u << 24) | (156u << 16)) && p == 14) return true;
            if (n == ((52u << 24) | (28u << 16)) && p == 15) return true;
            if (n == ((52u << 24) | (57u << 16)) && p == 16) return true;
            if (n == ((52u << 24) | (58u << 16)) && p == 15) return true;
            if (n == ((54u << 24) | (93u << 16)) && p == 16) return true;
            if (n == ((52u << 24) | (16u << 16)) && p == 14) return true;
            if (n == ((54u << 24) | (72u << 16)) && p == 13) return true;
            if (n == ((3u << 24) | (208u << 16)) && p == 12) return true;
            if (n == ((52u << 24) | (0u << 16)) && p == 13) return true;
            return false;
        }

        public static bool ShouldInstallStaticRouteOnBoot(SplitRoutePrefix r, bool discordVoiceActive)
        {
            return ShouldInstallStaticRouteOnBoot(r, discordVoiceActive, WinDivertEngine.IspGameThrottlingDetected);
        }

        public static bool ShouldInstallStaticRouteOnBoot(SplitRoutePrefix r, bool discordVoiceActive, bool ispGameThrottlingDetected)
        {
            // Blanket 35.216.0.0/14 is NEVER installed in v6.2+; dynamic /32 *.discord.media routes are added instead
            if (IsDeferredGcpVoicePrefix(r)) return false;
            // v6.7: Keep AWS GameLift match-server CIDRs off TUN on clean game ISPs so DBD UDP runs 100% direct kernel NIC
            if (!ispGameThrottlingDetected && IsAwsGameLiftPrefix(r)) return false;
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
            public bool DiscSetupSent;
            public bool StunSetupSent;
            public bool DtlsSetupSent;
            public bool HasLastStunTxId;
            public ulong LastStunTxIdHi;
            public uint LastStunTxIdLo;
            public long LastOutboundStunTicks;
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
            private EndPoint _recvScratchEp = new IPEndPoint(IPAddress.Any, 0);
            private uint _lastDstIp;
            private ushort _lastDstPort;
            private IPEndPoint _lastDstEp;
            private int _rxErrors;
            private int _disposed;

            public IPEndPoint GetOrCreateDstEndpointLocked(uint dstIpHostOrder, ushort dstPort)
            {
                if (_lastDstEp != null && _lastDstIp == dstIpHostOrder && _lastDstPort == dstPort)
                    return _lastDstEp;
                uint netOrderIp = ((dstIpHostOrder & 0xFFu) << 24) |
                                  ((dstIpHostOrder & 0xFF00u) << 8) |
                                  ((dstIpHostOrder >> 8) & 0xFF00u) |
                                  (dstIpHostOrder >> 24);
                _lastDstIp = dstIpHostOrder;
                _lastDstPort = dstPort;
                _lastDstEp = new IPEndPoint(new IPAddress(netOrderIp), dstPort);
                return _lastDstEp;
            }

            public UdpRelaySession(WintunHybridEngine owner, UdpNatKey key)
            {
                _owner = owner;
                Key = key;
                LastActivityTicks = DateTime.UtcNow.Ticks;
                OutSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try { OutSocket.IOControl((IOControlCode)SioUdpConnReset, new byte[] { 0, 0, 0, 0 }, null); } catch { }
                try { OutSocket.ReceiveBufferSize = 524288; OutSocket.SendBufferSize = 524288; } catch { }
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
                EndPoint remoteEp = _recvScratchEp;
                try
                {
                    OutSocket.BeginReceiveFrom(buf, 28, buf.Length - 28, SocketFlags.None, ref remoteEp, ar =>
                    {
                        bool fatalError = false;
                        try
                        {
                            if (Volatile.Read(ref _disposed) != 0 || !_owner._running) return;
                            EndPoint srcEp = _recvScratchEp;
                            int n = OutSocket.EndReceiveFrom(ar, ref srcEp);
                            _rxErrors = 0;
                            var peer = srcEp as IPEndPoint;
                            if (n > 0 && peer != null && peer.AddressFamily == AddressFamily.InterNetwork)
                            {
                                long nowTicks = DateTime.UtcNow.Ticks;
                                Interlocked.Exchange(ref LastActivityTicks, nowTicks);
                                byte[] sb = peer.Address.GetAddressBytes();
                                uint remoteIp = ((uint)sb[0] << 24) | ((uint)sb[1] << 16) | ((uint)sb[2] << 8) | sb[3];
                                if ((buf[28] & 0xFF) < 0x80 && n <= 1200)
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
        private int _cleanupTimerArmed;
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
        private readonly object _dynamicRouteLock = new object();
        private readonly byte[] _rstScratch = new byte[128];
        private readonly byte[] _quicVnScratch = new byte[256];
        private ProcessPriorityClass _savedProcessPriority = ProcessPriorityClass.Normal;
        private bool _elevatedProcessPriority;
        private volatile bool _awsGameLiftRoutesInstalled;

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
        private readonly Dictionary<uint, DynamicRouteEntry> _dynamicRoutes =
            new Dictionary<uint, DynamicRouteEntry>(64);
        private readonly ConcurrentDictionary<uint, string> _hostHintByIp =
            new ConcurrentDictionary<uint, string>();
        private readonly ConcurrentDictionary<string, TunStrategyEntry> _wintunStrategyCache =
            new ConcurrentDictionary<string, TunStrategyEntry>(StringComparer.OrdinalIgnoreCase);

        internal Func<uint, bool> RouteAddOverrideForTest { get; set; }
        internal Action<uint> RouteDeleteOverrideForTest { get; set; }
        internal int MaxDynamicForeignRoutesForTest { get; set; }

        public bool IsRunning => _running;
        public string ActivePhysicalInterfaceName => PhysicalInterfaceRouter.ActivePhysicalInterfaceName;
        public int ActiveUdpSessions => _udpSessions.Count;
        public int ActiveTcpFlows => _tcpStack != null ? _tcpStack.ActiveFlowCount : 0;
        public int DynamicForeignRouteCount { get { lock (_dynamicRouteLock) return _dynamicRoutes.Count; } }
        public int DynamicVoiceRouteCount => DynamicForeignRouteCount;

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
                    try
                    {
                        ulong staleLuid;
                        WintunNative.WintunGetAdapterLUID(stale, out staleLuid);
                        if (staleLuid != 0)
                        {
                            WintunNative.MIB_IPINTERFACE_ROW ifRow;
                            WintunNative.InitializeIpInterfaceEntry(out ifRow);
                            ifRow.Family = WintunNative.AfInet;
                            ifRow.InterfaceLuid = staleLuid;
                            if (WintunNative.GetIpInterfaceEntry(ref ifRow) == 0 && ifRow.InterfaceIndex != 0)
                            {
                                DeleteAllStaticRoutes(staleLuid, ifRow.InterfaceIndex);
                            }
                        }
                    }
                    catch { }
                    WintunNative.WintunCloseAdapter(stale);
                    Thread.Sleep(50);
                }
            }
            catch { }
        }

        internal static void DeleteAllStaticRoutes(ulong luid, uint ifIdx)
        {
            if (luid == 0 || ifIdx == 0) return;
            for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
            {
                SplitRoutePrefix r = StaticSplitRoutesV4[i];
                DeleteSplitRouteV4(luid, ifIdx, r.NetworkHostOrder, r.PrefixLength);
            }
            for (int i = 0; i < TelegramIpv6Prefixes.Length; i++)
            {
                DeleteSplitRouteV6(luid, ifIdx, TelegramIpv6Prefixes[i].Key, TelegramIpv6Prefixes[i].Value);
            }
        }

        private static void DeleteSplitRouteV6(ulong luid, uint ifIdx, byte[] prefix16, byte prefixLen)
        {
            if (luid == 0 || ifIdx == 0 || prefix16 == null || prefix16.Length != 16) return;
            try
            {
                WintunNative.MIB_IPFORWARD_ROW2 row;
                WintunNative.InitializeIpForwardEntry(out row);
                row.InterfaceLuid = luid;
                row.InterfaceIndex = ifIdx;
                row.DestinationPrefix.Prefix.SetIPv6(prefix16);
                row.DestinationPrefix.PrefixLength = prefixLen;
                row.NextHop.SetIPv6(new byte[16]);
                row.Metric = PoliteRouteMetric;
                row.Protocol = WintunNative.MibIpProtoNetMgmt;
                WintunNative.DeleteIpForwardEntry2(ref row);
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

        public static bool IsDomesticRussianKnownIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFF;
            uint b1 = (ip >> 16) & 0xFF;
            uint b2 = (ip >> 8) & 0xFF;
            // Yandex
            if (b0 == 77 && b1 == 88) return true;
            if (b0 == 213 && b1 == 180 && b2 >= 192) return true;
            if (b0 == 5 && b1 == 255 && b2 >= 192) return true;
            if (b0 == 87 && b1 == 250 && b2 >= 224) return true;
            if (b0 == 93 && b1 == 158 && b2 >= 128 && b2 <= 191) return true;
            // VK / Mail.ru
            if (b0 == 87 && b1 == 240 && b2 >= 128 && b2 <= 191) return true;
            if (b0 == 95 && b1 == 142 && b2 >= 192 && b2 <= 207) return true;
            if (b0 == 93 && b1 == 186 && b2 >= 224 && b2 <= 239) return true;
            // Gosuslugi / Russian banks & domestic infrastructure
            if (b0 == 109 && b1 == 207 && b2 <= 15) return true;
            if (b0 == 194 && b1 == 186) return true;
            if (b0 == 195 && b1 == 208) return true;
            if (b0 == 185 && b1 == 157 && b2 >= 96 && b2 <= 99) return true;
            return false;
        }

        public static bool IsSafeForTunRoute(uint ipHostOrder)
        {
            if (!IsPublicUnicastHostOrderIPv4(ipHostOrder)) return false;
            uint b0 = (ipHostOrder >> 24) & 0xFF;
            uint b1 = (ipHostOrder >> 16) & 0xFF;
            if (b0 == 25 || b0 == 26) return false;                    // Hamachi / Radmin VPN
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return false;     // Clash / Sing-box Fake-IP
            if (WinDivertEngine.IsExcludedDoHIpv4(ipHostOrder)) return false;
            if (IsDomesticRussianKnownIpv4(ipHostOrder)) return false;
            if (DohResolver.IsCachedDomesticOrGameIpv4Fast(ipHostOrder, false)) return false;
            return true;
        }

        private bool IsCoveredByActiveStaticSplitRoute(uint ipHostOrder)
        {
            bool includeAwsGame = _awsGameLiftRoutesInstalled;
            for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
            {
                SplitRoutePrefix r = StaticSplitRoutesV4[i];
                if (!ShouldInstallStaticRouteOnBoot(r, true, includeAwsGame)) continue;
                if (r.PrefixLength == 0 || r.PrefixLength > 32) continue;
                uint mask = r.PrefixLength == 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - r.PrefixLength));
                if ((ipHostOrder & mask) == (r.NetworkHostOrder & mask))
                    return true;
            }
            return false;
        }

        public static bool IsCoveredByStaticSplitRoute(uint ipHostOrder)
        {
            for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
            {
                SplitRoutePrefix r = StaticSplitRoutesV4[i];
                if (r.PrefixLength == 0 || r.PrefixLength > 32) continue;
                uint mask = r.PrefixLength == 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - r.PrefixLength));
                if ((ipHostOrder & mask) == (r.NetworkHostOrder & mask))
                    return true;
            }
            return false;
        }

        internal static TunTcpHandlingMode ClassifyTunTcpMode(string sni, bool fullTunnelVpnActive)
        {
            if (fullTunnelVpnActive)
                return TunTcpHandlingMode.DirectPassthrough;
            if (!string.IsNullOrEmpty(sni))
            {
                if (PacketDesyncCodec.IsPureDomesticDomain(sni))
                    return TunTcpHandlingMode.DirectPassthrough;
                if (PacketDesyncCodec.IsAntiCheatDomain(sni))
                    return TunTcpHandlingMode.RfcSafeAntiCheatSplit;
                if (PacketDesyncCodec.IsPassthroughGameDomain(sni))
                    return TunTcpHandlingMode.RfcSafeGameSplit;
                if (PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(sni))
                    return TunTcpHandlingMode.YoutubeShortsOobSplit;
            }
            return TunTcpHandlingMode.AdaptiveForeignDesync;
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

                // v6.5 VPN Symbiosis: skip Wintun ONLY when a full-tunnel 3rd-party VPN owns the default route.
                // Split-tunnel / overlay VPNs (Radmin, Hamachi, Tailscale, ZeroTier, split WireGuard/Hiddify) coexist seamlessly!
                NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow();
                var vpnSnap = NetworkAccelerator.GetVpnSymbiosisSnapshot();
                if (vpnSnap.FullTunnelVpnActive)
                {
                    error = "Активен полнотуннельный VPN (" + vpnSnap.ActiveVpnName + ") — синхронизация в режиме пропуска без конфликтов.";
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
                        DeleteAllStaticRoutes(luid, ifIdx);
                        WintunNative.WintunCloseAdapter(adapter);
                        PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                        return false;
                    }

                    IntPtr session = WintunNative.WintunStartSession(adapter, WintunRingCapacity);
                    if (session == IntPtr.Zero)
                    {
                        int sErr = Marshal.GetLastWin32Error();
                        DeleteAllStaticRoutes(luid, ifIdx);
                        WintunNative.WintunCloseAdapter(adapter);
                        PhysicalInterfaceRouter.ClearActivePhysicalInterface();
                        error = "WintunStartSession error " + sErr;
                        return false;
                    }

                    IntPtr stopEvt = WintunNative.CreateEventW(IntPtr.Zero, true, false, null);
                    if (stopEvt == IntPtr.Zero)
                    {
                        WintunNative.WintunEndSession(session);
                        DeleteAllStaticRoutes(luid, ifIdx);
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
                    Interlocked.Increment(ref _runningInstanceCount);

                    SyncExistingDiscordMediaRoutes();
                    SyncExistingForeignRoutesFromDohCache();
                    DohResolver.OnForeignIpsResolved += OnForeignDomainResolved;
                    DohResolver.OnDiscordAddressesResolved += OnDiscordDomainResolved;
                    DohResolver.OnBlockedGameAddressesResolved += OnBlockedGameDomainResolved;
                    WinDivertEngine.OnIspGameThrottlingDetected += SyncExistingBlockedGameRoutes;
                    if (WinDivertEngine.IspGameThrottlingDetected)
                    {
                        SyncExistingBlockedGameRoutes();
                    }
                    WinDivertEngine.StartBackgroundGameIspProbe(Log);
                    SubscribeNetworkEvents();

                    Interlocked.Exchange(ref _cleanupTimerArmed, 0);
                    _cleanupTimer = new Timer(_ => { try { SweepUdpAndVoiceState(); } catch { } }, null, Timeout.Infinite, Timeout.Infinite);
                    if (DynamicForeignRouteCount > 0) EnsureCleanupTimerArmed();
                    try
                    {
                        using (var proc = Process.GetCurrentProcess())
                        {
                            ProcessPriorityClass curPrio = proc.PriorityClass;
                            if (curPrio != ProcessPriorityClass.High && curPrio != ProcessPriorityClass.RealTime)
                            {
                                _savedProcessPriority = curPrio;
                                proc.PriorityClass = ProcessPriorityClass.High;
                                _elevatedProcessPriority = true;
                            }
                        }
                    }
                    catch { }
                    NetworkAccelerator.ApplyProcessAntiThrottle();

                    _rxThread = new Thread(RxLoop)
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.Highest,
                        Name = "NetPulse-Wintun-Rx"
                    };
                    _rxThread.Start();

                    Log("Wintun Full-Parity активен (" + physName + " if=" + physV4 + " · YouTube/Shorts/Discord/Telegram/Игры/Все сайты · Античит-совместим)");
                    return true;
                }
                catch (Exception ex)
                {
                    try { DeleteAllStaticRoutes(luid, ifIdx); } catch { }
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
                DohResolver.OnForeignIpsResolved -= OnForeignDomainResolved;
                DohResolver.OnDiscordAddressesResolved -= OnDiscordDomainResolved;
                DohResolver.OnBlockedGameAddressesResolved -= OnBlockedGameDomainResolved;
                WinDivertEngine.OnIspGameThrottlingDetected -= SyncExistingBlockedGameRoutes;
                UnsubscribeNetworkEvents();

                if (!_running && _adapter == IntPtr.Zero && _session == IntPtr.Zero)
                    return;

                if (_running)
                {
                    _running = false;
                    Interlocked.Decrement(ref _runningInstanceCount);
                }
                Interlocked.Exchange(ref _cleanupTimerArmed, 0);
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

                try
                {
                    if (_elevatedProcessPriority)
                    {
                        using (var proc = Process.GetCurrentProcess())
                        {
                            if (proc.PriorityClass == ProcessPriorityClass.High)
                                proc.PriorityClass = _savedProcessPriority;
                        }
                        _elevatedProcessPriority = false;
                    }
                }
                catch { }
                if (!WinDivertEngine.IsAnyInstanceRunning)
                {
                    NetworkAccelerator.RestoreProcessAntiThrottle();
                }
                _awsGameLiftRoutesInstalled = false;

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
                _hostHintByIp.Clear();
                _wintunStrategyCache.Clear();
                ClearAllDynamicRoutes();
                try { DeleteAllStaticRoutes(_adapterLuid, _adapterIfIndex); } catch { }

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

            bool gameThrottleNow = WinDivertEngine.IspGameThrottlingDetected;
            _awsGameLiftRoutesInstalled = gameThrottleNow;
            for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
            {
                SplitRoutePrefix r = StaticSplitRoutesV4[i];
                if (!ShouldInstallStaticRouteOnBoot(r, discordActiveNow, gameThrottleNow))
                    continue;
                if (!AddSplitRouteV4(luid, ifIdx, r.NetworkHostOrder, r.PrefixLength, PoliteRouteMetric, out rc))
                {
                    // Core routes (first 12: Discord Voice + Telegram DCs) are mandatory; extended CDN CIDRs are best-effort
                    if (i < 12)
                    {
                        error = "CreateIpForwardEntry2(IPv4) error " + rc + " for " + PacketDesyncCodec.FormatIPv4(r.NetworkHostOrder) + "/" + r.PrefixLength;
                        return false;
                    }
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

        private void EnsureCleanupTimerArmed()
        {
            if (!_running) return;
            Timer t = _cleanupTimer;
            if (t == null) return;
            if (Interlocked.CompareExchange(ref _cleanupTimerArmed, 1, 0) == 0)
            {
                try { t.Change(30000, 30000); }
                catch { Interlocked.Exchange(ref _cleanupTimerArmed, 0); }
            }
        }

        private void SyncExistingDiscordMediaRoutes()
        {
            try
            {
                foreach (var kv in DohResolver.DiscordAddressCache)
                {
                    if (IsDiscordMediaHost(kv.Key) && kv.Value != null)
                    {
                        AddDynamicForeignRoutes(kv.Key, kv.Value, isDiscordMedia: true);
                    }
                }
            }
            catch { }
        }

        private void SyncExistingForeignRoutesFromDohCache()
        {
            try
            {
                foreach (var kv in DohResolver.AddressCache)
                {
                    if (kv.Value != null && kv.Value.Length > 0 && !PacketDesyncCodec.IsPureDomesticDomain(kv.Key))
                    {
                        AddDynamicForeignRoutes(kv.Key, kv.Value, isDiscordMedia: IsDiscordMediaHost(kv.Key));
                    }
                }
            }
            catch { }
        }

        private void OnForeignDomainResolved(string host, IPAddress[] ips)
        {
            if (!_running || ips == null || ips.Length == 0 || string.IsNullOrWhiteSpace(host))
                return;
            if (PacketDesyncCodec.IsPureDomesticDomain(host))
                return;
            AddDynamicForeignRoutes(host, ips, isDiscordMedia: IsDiscordMediaHost(host));
        }

        private void OnDiscordDomainResolved(string host, IPAddress[] ips)
        {
            if (!_running || ips == null || ips.Length == 0 || !IsDiscordMediaHost(host))
                return;
            AddDynamicForeignRoutes(host, ips, isDiscordMedia: true);
        }

        private void SyncExistingBlockedGameRoutes()
        {
            if (!_running) return;
            try
            {
                if (WinDivertEngine.IspGameThrottlingDetected && !_awsGameLiftRoutesInstalled && _adapterLuid != 0 && _adapterIfIndex != 0)
                {
                    _awsGameLiftRoutesInstalled = true;
                    for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
                    {
                        SplitRoutePrefix r = StaticSplitRoutesV4[i];
                        if (!IsAwsGameLiftPrefix(r)) continue;
                        uint ignoredRc;
                        AddSplitRouteV4(_adapterLuid, _adapterIfIndex, r.NetworkHostOrder, r.PrefixLength, PoliteRouteMetric, out ignoredRc);
                    }
                }
                foreach (var kv in DohResolver.AddressCache)
                {
                    if (kv.Value != null && kv.Value.Length > 0 && IsEligibleBlockedGameRouteHost(kv.Key))
                    {
                        AddDynamicForeignRoutes(kv.Key, kv.Value, isDiscordMedia: false);
                    }
                }
            }
            catch { }
        }

        private void OnBlockedGameDomainResolved(string host, IPAddress[] ips)
        {
            if (!_running || ips == null || ips.Length == 0)
                return;
            if (!IsEligibleBlockedGameRouteHost(host))
                return;
            AddDynamicForeignRoutes(host, ips, isDiscordMedia: false);
        }

        private static bool IsEligibleBlockedGameRouteHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            if (PacketDesyncCodec.IsPureDomesticDomain(host) || IsDiscordMediaHost(host))
                return false;
            return DohResolver.ShouldRescueGameDns(host) ||
                   PacketDesyncCodec.IsPassthroughGameDomain(host) ||
                   PacketDesyncCodec.IsAntiCheatDomain(host);
        }

        private static bool IsDiscordMediaHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return host.Equals("discord.media", StringComparison.OrdinalIgnoreCase) ||
                   host.EndsWith(".discord.media", StringComparison.OrdinalIgnoreCase);
        }

        internal void AddDynamicForeignRoutesForTest(string host, IPAddress[] ips)
        {
            AddDynamicForeignRoutes(host, ips, isDiscordMedia: IsDiscordMediaHost(host), bypassRunningCheck: true);
        }

        internal void ClearDynamicRoutesForTest()
        {
            ClearAllDynamicRoutes();
        }

        internal bool ContainsDynamicRouteForTest(uint ipHostOrder)
        {
            lock (_dynamicRouteLock)
            {
                return _dynamicRoutes.ContainsKey(ipHostOrder);
            }
        }

        private void AddDynamicForeignRoutes(string host, IPAddress[] ips, bool isDiscordMedia, bool bypassRunningCheck = false)
        {
            if (ips == null || ips.Length == 0) return;
            if (!bypassRunningCheck && (!_running || _adapterLuid == 0)) return;
            if (!string.IsNullOrEmpty(host) && PacketDesyncCodec.IsPureDomesticDomain(host)) return;

            if (isDiscordMedia)
            {
                Volatile.Write(ref _discordVoiceActive, 1);
            }

            long now = DateTime.UtcNow.Ticks;
            long expires = now + (isDiscordMedia ? DynamicDiscordRouteTtlTicks : DynamicForeignRouteTtlTicks);
            int maxCap = MaxDynamicForeignRoutesForTest > 0 ? MaxDynamicForeignRoutesForTest : MaxDynamicForeignRoutes;
            bool isGameOrAc = !string.IsNullOrEmpty(host) &&
                (PacketDesyncCodec.IsPassthroughGameDomain(host) || PacketDesyncCodec.IsAntiCheatDomain(host));

            for (int i = 0; i < ips.Length; i++)
            {
                IPAddress ip = ips[i];
                if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork || !DohResolver.IsValidPublicUnicastIp(ip))
                    continue;
                byte[] b = ip.GetAddressBytes();
                uint hostIp = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                if (!IsSafeForTunRoute(hostIp))
                    continue;

                if (!string.IsNullOrEmpty(host))
                {
                    if (_hostHintByIp.Count > 2048) _hostHintByIp.Clear();
                    _hostHintByIp[hostIp] = host;
                }
                if (isDiscordMedia)
                {
                    _dynamicDiscordVoiceIps[hostIp] = expires;
                }
                if (isGameOrAc)
                {
                    _dynamicRescuedGameIps[hostIp] = 1;
                }

                // Skip installing redundant /32 route if already covered by an ACTIVE static split route
                if (IsCoveredByActiveStaticSplitRoute(hostIp))
                    continue;

                List<uint> toDelete = null;
                bool shouldAdd = false;

                lock (_dynamicRouteLock)
                {
                    DynamicRouteEntry existing;
                    if (_dynamicRoutes.TryGetValue(hostIp, out existing))
                    {
                        existing.LastTouchTicks = now;
                        existing.ExpiresAtTicks = Math.Max(existing.ExpiresAtTicks, expires);
                        if (isDiscordMedia) existing.IsDiscordVoice = true;
                        if (!string.IsNullOrEmpty(host)) existing.HostHint = host;
                    }
                    else
                    {
                        if (_dynamicRoutes.Count >= maxCap)
                        {
                            // 1. Prune expired entries first
                            foreach (var kv in _dynamicRoutes)
                            {
                                if (kv.Value.ExpiresAtTicks <= now)
                                {
                                    if (toDelete == null) toDelete = new List<uint>(8);
                                    toDelete.Add(kv.Key);
                                }
                            }
                            if (toDelete != null)
                            {
                                for (int d = 0; d < toDelete.Count; d++)
                                    _dynamicRoutes.Remove(toDelete[d]);
                            }

                            // 2. LRU eviction if still at cap (prefer evicting oldest non-DiscordVoice entry if available)
                            while (_dynamicRoutes.Count >= maxCap)
                            {
                                uint victimKey = 0;
                                long oldestTicks = long.MaxValue;
                                bool foundNonVoice = false;
                                foreach (var kv in _dynamicRoutes)
                                {
                                    bool isVoice = kv.Value.IsDiscordVoice;
                                    if (!isVoice && (!foundNonVoice || kv.Value.LastTouchTicks < oldestTicks))
                                    {
                                        foundNonVoice = true;
                                        oldestTicks = kv.Value.LastTouchTicks;
                                        victimKey = kv.Key;
                                    }
                                    else if (!foundNonVoice && kv.Value.LastTouchTicks < oldestTicks)
                                    {
                                        oldestTicks = kv.Value.LastTouchTicks;
                                        victimKey = kv.Key;
                                    }
                                }
                                if (victimKey == 0) break;
                                _dynamicRoutes.Remove(victimKey);
                                if (toDelete == null) toDelete = new List<uint>(4);
                                toDelete.Add(victimKey);
                            }
                        }

                        _dynamicRoutes[hostIp] = new DynamicRouteEntry
                        {
                            IpHostOrder = hostIp,
                            LastTouchTicks = now,
                            ExpiresAtTicks = expires,
                            IsDiscordVoice = isDiscordMedia,
                            HostHint = host ?? ""
                        };
                        shouldAdd = true;
                    }
                }

                if (toDelete != null)
                {
                    for (int d = 0; d < toDelete.Count; d++)
                    {
                        DeleteDynamicRouteOs(toDelete[d]);
                    }
                }

                if (shouldAdd)
                {
                    bool added = AddDynamicRouteOs(hostIp);
                    if (!added)
                    {
                        lock (_dynamicRouteLock) { _dynamicRoutes.Remove(hostIp); }
                    }
                    else
                    {
                        EnsureCleanupTimerArmed();
                    }
                }
            }
        }

        private bool AddDynamicRouteOs(uint hostIp)
        {
            Func<uint, bool> hook = RouteAddOverrideForTest;
            if (hook != null) return hook(hostIp);
            if (_adapterLuid == 0 || _adapterIfIndex == 0) return false;
            uint ignored;
            return AddSplitRouteV4(_adapterLuid, _adapterIfIndex, hostIp, 32, PoliteRouteMetric, out ignored);
        }

        private void DeleteDynamicRouteOs(uint hostIp)
        {
            Action<uint> hook = RouteDeleteOverrideForTest;
            if (hook != null) { hook(hostIp); return; }
            DeleteSplitRouteV4(_adapterLuid, _adapterIfIndex, hostIp, 32);
        }

        private void ClearAllDynamicRoutes()
        {
            List<uint> snapshot = null;
            lock (_dynamicRouteLock)
            {
                if (_dynamicRoutes.Count > 0)
                {
                    snapshot = new List<uint>(_dynamicRoutes.Keys);
                    _dynamicRoutes.Clear();
                }
            }
            if (snapshot != null)
            {
                for (int i = 0; i < snapshot.Count; i++)
                {
                    DeleteDynamicRouteOs(snapshot[i]);
                }
            }
        }

        private void PruneExpiredDynamicRoutes(long nowTicks)
        {
            foreach (var kv in _dynamicDiscordVoiceIps)
            {
                if (kv.Value <= nowTicks)
                {
                    long ignored;
                    _dynamicDiscordVoiceIps.TryRemove(kv.Key, out ignored);
                }
            }

            List<uint> expired = null;
            lock (_dynamicRouteLock)
            {
                foreach (var kv in _dynamicRoutes)
                {
                    if (kv.Value.ExpiresAtTicks <= nowTicks)
                    {
                        if (expired == null) expired = new List<uint>(8);
                        expired.Add(kv.Key);
                    }
                }
                if (expired != null)
                {
                    for (int i = 0; i < expired.Count; i++)
                        _dynamicRoutes.Remove(expired[i]);
                }
            }
            if (expired != null)
            {
                for (int i = 0; i < expired.Count; i++)
                {
                    DeleteDynamicRouteOs(expired[i]);
                }
            }
        }

        private void RxLoop()
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            IntPtr readEvt = WintunNative.WintunGetReadWaitEvent(_session);
            IntPtr[] waitHandles = new IntPtr[] { readEvt, _stopEvent };
            byte[] rxBuf = new byte[65536];

            while (_running)
            {
                try
                {
                    NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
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
                (IspStrategyCore.ActiveProfile != null && IspStrategyCore.ActiveProfile.IsCleanIsp && !IspStrategyCore.ActiveProfile.DirectQuicBlocked) ||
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

            bool fullVpn = NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;

            // <0.2ms polymorphic QUIC Version Negotiation + ICMP fallback when UDP:443 hits TUN (skipped ONLY on clean ISP, Full-Tunnel VPN, or domestic/DoH)
            if (!fullVpn && pkt.DstPort == 443 &&
                (IspStrategyCore.ActiveProfile == null || !IspStrategyCore.ActiveProfile.IsCleanIsp || IspStrategyCore.ActiveProfile.DirectQuicBlocked) &&
                !WinDivertEngine.IsExcludedDoHIpv4(pkt.IPv4DstAddr) &&
                !IsDomesticRussianKnownIpv4(pkt.IPv4DstAddr) &&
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
                    EnsureCleanupTimerArmed();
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

            // v6.7 Zero-Jitter Fast-Path: standard game UDP ports (DBD 7777-7999, Valve, Riot, etc.) bypass all
            // Discord/STUN/DTLS inspection and per-packet IPEndPoint allocation when ISP game throttling is not active.
            if (!WinDivertEngine.IspGameThrottlingDetected && WinDivertEngine.IsStandardNonDiscordGameUdpPort(pkt.DstPort))
            {
                lock (session.SendLock)
                {
                    if (!_running) return;
                    IPEndPoint fastEp = session.GetOrCreateDstEndpointLocked(pkt.IPv4DstAddr, pkt.DstPort);
                    session.OutSocket.SendTo(rxBuf, off, plen, SocketFlags.None, fastEp);
                }
                return;
            }

            bool isRtpMedia = (rxBuf[off] & 0xFF) >= 0x80;
            bool isDiscordDisc = !isRtpMedia && PacketDesyncCodec.IsDiscordIpDiscovery(rxBuf, off, plen, pkt.DstPort);
            long dynExp;
            bool isLearned = _dynamicDiscordVoiceIps.TryGetValue(pkt.IPv4DstAddr, out dynExp) && dynExp > nowTicks;

            // v6.5 Discord Voice fix: unambiguously learn ANY public unicast voice endpoint on 74B IP Discovery (00 01 00 46)
            // even on regional voice POPs outside 66.22.192.0/18!
            if (isDiscordDisc && pkt.DstPort >= 1024 && !WinDivertEngine.IsStandardNonDiscordGameUdpPort(pkt.DstPort) &&
                IsSafeForTunRoute(pkt.IPv4DstAddr))
            {
                _dynamicDiscordVoiceIps[pkt.IPv4DstAddr] = nowTicks + DynamicDiscordRouteTtlTicks;
                isLearned = true;
            }

            bool emitDecoy = false;
            bool isCandidate = !fullVpn && ShouldEmitVoiceDecoyOnPacket(rxBuf, off, plen, pkt.IPv4DstAddr, pkt.DstPort, isLearned);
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

                bool isStunNow = !isDiscordDisc && PacketDesyncCodec.IsStunPacket(rxBuf, off, plen);
                bool isDtlsNow = !isDiscordDisc && !isStunNow && PacketDesyncCodec.IsDtlsHandshake(rxBuf, off, plen);
                ulong stunTxHi = 0;
                uint stunTxLo = 0;
                bool hasStunTxId = isStunNow && plen >= 20;
                if (hasStunTxId)
                {
                    stunTxHi = ParsedPacket.ReadUInt64Be(rxBuf, off + 8);
                    stunTxLo = ParsedPacket.ReadUInt32Be(rxBuf, off + 16);
                }

                lock (vState)
                {
                    emitDecoy = EvaluateVoiceFlowDecoyLocked(
                        vState, isDiscordDisc, isStunNow, isDtlsNow,
                        hasStunTxId, stunTxHi, stunTxLo, nowTicks, out bool wasRepunch);
                    if (wasRepunch)
                    {
                        Interlocked.Increment(ref _voiceSilentRepunchCount);
                    }
                }
            }
            else if (!fullVpn && !isRtpMedia && pkt.DstPort >= 1024 && !isLearned &&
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
                    emitGameDecoy = ShouldEmitGameUdpAntiThrottle(
                        rxBuf, off, plen, pkt.IPv4DstAddr, pkt.DstPort,
                        hCount, gState.BurstSent, WinDivertEngine.IspGameThrottlingDetected, fullVpn);
                    if (emitGameDecoy)
                    {
                        gState.BurstSent = true;
                    }
                }
            }

            lock (session.SendLock)
            {
                if (!_running) return;
                IPEndPoint dstEp = session.GetOrCreateDstEndpointLocked(pkt.IPv4DstAddr, pkt.DstPort);
                if (emitDecoy)
                {
                    try
                    {
                        // Calibrated 4-packet mixed voice/QUIC burst with safe TTL <= 8 so decoys pass TSPU & expire before voice POPs
                        byte[] calibratedTtls = IspStrategyCore.GetCalibratedVoiceDecoyTtls(0);
                        if (calibratedTtls != null && calibratedTtls.Length > 0)
                        {
                            int count = Math.Min(4, calibratedTtls.Length);
                            for (int q = 0; q < count; q++)
                            {
                                byte ttl = (byte)Math.Min((int)calibratedTtls[q], 8);
                                byte[] decoy = (q < 2)
                                    ? PolymorphicStealthCodec.BuildPolymorphicVoiceUdpDecoy()
                                    : PolymorphicStealthCodec.BuildPolymorphicQuicInitial();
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

        private static bool EvaluateVoiceFlowDecoyLocked(
            VoiceFlowState vState,
            bool isDiscordDisc,
            bool isStunNow,
            bool isDtlsNow,
            bool hasStunTxId,
            ulong stunTxHi,
            uint stunTxLo,
            long nowTicks,
            out bool wasRepunch)
        {
            wasRepunch = false;
            Interlocked.Exchange(ref vState.LastSeenTicks, nowTicks);
            vState.TotalVoicePackets++;
            vState.HandshakeCount++;
            vState.SawHandshake = true;

            long lastInbound = Interlocked.Read(ref vState.LastInboundReplyTicks);
            bool newStage = (isDiscordDisc && !vState.DiscSetupSent) ||
                            (isStunNow && !vState.StunSetupSent) ||
                            (isDtlsNow && !vState.DtlsSetupSent);

            if (!vState.SetupSent || newStage)
            {
                vState.SetupSent = true;
                if (isDiscordDisc) vState.DiscSetupSent = true;
                else if (isStunNow)
                {
                    vState.StunSetupSent = true;
                    if (hasStunTxId)
                    {
                        vState.HasLastStunTxId = true;
                        vState.LastStunTxIdHi = stunTxHi;
                        vState.LastStunTxIdLo = stunTxLo;
                    }
                    vState.LastOutboundStunTicks = nowTicks;
                }
                else if (isDtlsNow) vState.DtlsSetupSent = true;
                vState.LastRepunchTicks = nowTicks;
                vState.FirstHandshakeAttemptTicks = nowTicks;
                return true;
            }

            if (isStunNow)
            {
                bool sameStunTxId = hasStunTxId && vState.HasLastStunTxId &&
                    vState.LastStunTxIdHi == stunTxHi && vState.LastStunTxIdLo == stunTxLo;
                long prevStunTicks = vState.LastOutboundStunTicks;
                if (hasStunTxId)
                {
                    vState.HasLastStunTxId = true;
                    vState.LastStunTxIdHi = stunTxHi;
                    vState.LastStunTxIdLo = stunTxLo;
                }
                vState.LastOutboundStunTicks = nowTicks;

                // P0 #5: On a healthy established voice call, fresh periodic 5s STUN keepalives (new TxID) MUST pass
                // immediately with ZERO decoys so we never poison router NAT / rate-limiters into a 5000ms ping spike!
                // Fire fast recovery repunch (<1.5s) ONLY on true STUN retransmit (same TxID) or unanswered STUN silence >= 900ms.
                bool stunUnanswered = prevStunTicks > 0 && lastInbound < prevStunTicks &&
                    (nowTicks - prevStunTicks) >= TimeSpan.FromMilliseconds(900).Ticks;
                bool repunchCooldownOk = (nowTicks - vState.LastRepunchTicks) >= TimeSpan.FromMilliseconds(900).Ticks;
                if ((sameStunTxId || stunUnanswered) && repunchCooldownOk)
                {
                    vState.LastRepunchTicks = nowTicks;
                    wasRepunch = true;
                    return true;
                }
                return false;
            }

            if (WinDivertEngine.ShouldTriggerVoiceSilenceRepunch(
                vState.FirstHandshakeAttemptTicks, lastInbound, vState.HandshakeCount, vState.LastRepunchTicks, nowTicks, true))
            {
                vState.LastRepunchTicks = nowTicks;
                wasRepunch = true;
                return true;
            }
            return false;
        }

        internal bool EvaluateTunVoiceStunForTest(
            ushort localPort, ushort remotePort, uint remoteIpHostOrder,
            byte[] stunPayload, long nowTicks, out bool wasRepunch)
        {
            ulong key = ((ulong)localPort << 48) ^ ((ulong)remotePort << 32) ^ remoteIpHostOrder;
            VoiceFlowState vState = _voiceFlows.GetOrAdd(key, _ => new VoiceFlowState
            {
                FirstSeenTicks = nowTicks,
                FirstHandshakeAttemptTicks = nowTicks,
                WindowStartTicks = nowTicks,
                LastSeenTicks = nowTicks
            });
            bool hasTx = stunPayload != null && stunPayload.Length >= 20;
            ulong hi = hasTx ? ParsedPacket.ReadUInt64Be(stunPayload, 8) : 0;
            uint lo = hasTx ? ParsedPacket.ReadUInt32Be(stunPayload, 16) : 0;
            lock (vState)
            {
                return EvaluateVoiceFlowDecoyLocked(vState, false, true, false, hasTx, hi, lo, nowTicks, out wasRepunch);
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

        private Socket DialPhysicalOutboundTcp(IPAddress dstIp, ushort dstPort, int timeoutMs)
        {
            Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                BypassProxyEngine.ConfigureHighSpeedSocket(s);
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, dstIp);
                IAsyncResult ar = s.BeginConnect(dstIp, dstPort, null, null);
                using (WaitHandle wh = ar.AsyncWaitHandle)
                {
                    if (!wh.WaitOne(timeoutMs))
                    {
                        try { s.Close(); } catch { }
                        return null;
                    }
                }
                s.EndConnect(ar);
                return s;
            }
            catch
            {
                try { s.Close(); } catch { }
                return null;
            }
        }

        private UserspaceDesyncStrategy GetCachedOrDefaultTunStrategy(string hostKey, bool isYoutube)
        {
            if (!string.IsNullOrEmpty(hostKey))
            {
                TunStrategyEntry entry;
                long cutoff = DateTime.UtcNow.AddMinutes(-30).Ticks;
                if (_wintunStrategyCache.TryGetValue(hostKey, out entry) && entry.UpdatedAtTicks >= cutoff)
                    return entry.Strategy;
            }
            return isYoutube ? UserspaceDesyncStrategy.OobSniSplit : UserspaceDesyncStrategy.Compact4Record;
        }

        private void RecordTunStrategySuccess(string hostKey, UserspaceDesyncStrategy strategy)
        {
            if (string.IsNullOrEmpty(hostKey)) return;
            if (_wintunStrategyCache.Count > 1024) _wintunStrategyCache.Clear();
            _wintunStrategyCache[hostKey] = new TunStrategyEntry
            {
                Strategy = strategy,
                UpdatedAtTicks = DateTime.UtcNow.Ticks
            };
        }

        private static UserspaceDesyncStrategy NextTunStrategy(UserspaceDesyncStrategy current, bool isYoutube)
        {
            UserspaceDesyncStrategy[] ladder = isYoutube ? TunYoutubeLadder : TunForeignLadder;
            int idx = Array.IndexOf(ladder, current);
            return ladder[(idx >= 0 ? idx + 1 : 1) % ladder.Length];
        }

        private void HandleAcceptedTcpStream(TunTcpStream tunStream, uint origDstIpHostOrder, ushort origDstPort)
        {
            string dstIpStr = PacketDesyncCodec.FormatIPv4(origDstIpHostOrder);
            if (PacketDesyncCodec.IsTelegramDcIPv4(origDstIpHostOrder))
            {
                TelegramWssFront.HandleTransparentStream(tunStream, dstIpStr, origDstPort, 6000);
                return;
            }

            // Full-parity transparent TCP engine for ALL blocked websites, YouTube/Shorts/GGC, Discord WSS/API,
            // DBD/GameLift/Roblox/Steam, and Anti-Cheat CDNs!
            Socket remoteSock = null;
            try
            {
                IPAddress dstIp = IPAddress.Parse(dstIpStr);
                remoteSock = DialPhysicalOutboundTcp(dstIp, origDstPort, 3500);
                if (remoteSock == null)
                {
                    tunStream.Abort();
                    return;
                }

                byte[] firstBuf = new byte[16389];
                try { tunStream.ReadTimeout = 1500; } catch { }
                int firstLen = 0;
                try { firstLen = tunStream.Read(firstBuf, 0, firstBuf.Length); } catch { }

                // Assemble fragmented TLS header (<5B) + full PQ ML-KEM ClientHello cleanly
                if (firstLen > 0 && firstLen < 5 && firstBuf[0] == 0x16)
                {
                    try
                    {
                        tunStream.ReadTimeout = 250;
                        while (firstLen < 5)
                        {
                            int more = tunStream.Read(firstBuf, firstLen, 5 - firstLen);
                            if (more <= 0) break;
                            firstLen += more;
                        }
                    }
                    catch { }
                }
                if (firstLen >= 5 && TlsDpiSplitter.LooksLikeClientHello(firstBuf, firstLen))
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
                    bool fullVpn = NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                    if (TlsDpiSplitter.LooksLikeClientHello(firstBuf, firstLen))
                    {
                        string sni = TlsDpiSplitter.ExtractSniHostname(firstBuf, firstLen);
                        string hostHint = sni;
                        if (string.IsNullOrEmpty(hostHint))
                        {
                            _hostHintByIp.TryGetValue(origDstIpHostOrder, out hostHint);
                        }
                        string strategyKey = !string.IsNullOrEmpty(hostHint) ? hostHint.ToLowerInvariant() : dstIpStr;
                        TunTcpHandlingMode mode = ClassifyTunTcpMode(hostHint, fullVpn);

                        if (mode == TunTcpHandlingMode.DirectPassthrough)
                        {
                            TlsDpiSplitter.SendAllSocket(remoteSock, firstBuf, 0, firstLen);
                        }
                        else if (mode == TunTcpHandlingMode.RfcSafeAntiCheatSplit)
                        {
                            // 100% RFC-safe, 0-fake, 0-OOB intact single-record TCP split for Anti-Cheat CDNs
                            BypassProxyEngine.SendRfcSafeGameClientHelloSplit(remoteSock, firstBuf, firstLen, preserveSingleTlsRecord: true);
                        }
                        else if (mode == TunTcpHandlingMode.RfcSafeGameSplit)
                        {
                            // 100% RFC-safe 0-fake 2-record SLD split on Attempt #1 for DBD/GameLift/Roblox/Steam,
                            // with clean transparent escalation ONLY if TSPU resets/blackholes the first reply!
                            BypassProxyEngine.SendRfcSafeGameClientHelloSplit(remoteSock, firstBuf, firstLen, preserveSingleTlsRecord: false);
                            byte[] probeBuf = new byte[4096];
                            int probeRead = TryReadFirstValidTlsReply(remoteSock, probeBuf, 1200);
                            if (probeRead > 0)
                            {
                                tunStream.Write(probeBuf, 0, probeRead);
                            }
                            else
                            {
                                // Transparent fallback: escalate through safe userspace strategies on fresh socket
                                UserspaceDesyncStrategy fallbackStrat = UserspaceDesyncStrategy.Compact4Record;
                                for (int attempt = 0; attempt < 2 && _running; attempt++)
                                {
                                    try { remoteSock.Close(); } catch { }
                                    remoteSock = DialPhysicalOutboundTcp(dstIp, origDstPort, 2500);
                                    if (remoteSock == null) { tunStream.Abort(); return; }
                                    BypassProxyEngine.SendUserspaceStrategyPacket(remoteSock, firstBuf, firstLen, fallbackStrat, strategyKey, attempt + 1);
                                    probeRead = TryReadFirstValidTlsReply(remoteSock, probeBuf, 1200);
                                    if (probeRead > 0)
                                    {
                                        tunStream.Write(probeBuf, 0, probeRead);
                                        break;
                                    }
                                    fallbackStrat = NextTunStrategy(fallbackStrat, false);
                                }
                            }
                        }
                        else
                        {
                            // Full-parity YouTube/Shorts/GGC (immediate OobSniSplit) & all other foreign sites
                            // (Discord WSS/API, Instagram, X, Cloudflare, ChatGPT) with transparent 2-retry adaptive failover!
                            bool isYt = (mode == TunTcpHandlingMode.YoutubeShortsOobSplit);
                            UserspaceDesyncStrategy curStrat = GetCachedOrDefaultTunStrategy(strategyKey, isYt);
                            byte[] probeBuf = new byte[4096];

                            for (int attempt = 0; attempt < 3 && _running; attempt++)
                            {
                                if (attempt > 0)
                                {
                                    try { remoteSock.Close(); } catch { }
                                    remoteSock = DialPhysicalOutboundTcp(dstIp, origDstPort, 2500);
                                    if (remoteSock == null) { tunStream.Abort(); return; }
                                }
                                BypassProxyEngine.SendUserspaceStrategyPacket(remoteSock, firstBuf, firstLen, curStrat, strategyKey, attempt);
                                int probeRead = TryReadFirstValidTlsReply(remoteSock, probeBuf, attempt == 0 ? 1100 : 1300);
                                if (probeRead > 0)
                                {
                                    RecordTunStrategySuccess(strategyKey, curStrat);
                                    tunStream.Write(probeBuf, 0, probeRead);
                                    break;
                                }
                                curStrat = NextTunStrategy(curStrat, isYt);
                            }
                        }
                    }
                    else if (!fullVpn && TlsDpiSplitter.FindHttpHostSplit(firstBuf, firstLen) > 0)
                    {
                        TlsDpiSplitter.SendFirstPacketUserspaceV4(remoteSock, firstBuf, firstLen, UserspaceDesyncStrategy.Compact4Record, dstIpStr);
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

        private static int TryReadFirstValidTlsReply(Socket sock, byte[] buf, int timeoutMs)
        {
            if (sock == null || buf == null || buf.Length == 0) return -1;
            try
            {
                sock.ReceiveTimeout = timeoutMs;
                int n = sock.Receive(buf, 0, buf.Length, SocketFlags.None);
                sock.ReceiveTimeout = 0;
                if (n <= 0) return -1;
                if (TlsDpiSplitter.LooksLikeFatalTlsAlert(buf, n) || TlsDpiSplitter.LooksLikeIspBlockRedirect(buf, n))
                    return -1;
                return n;
            }
            catch
            {
                try { sock.ReceiveTimeout = 0; } catch { }
                return -1;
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
                _dynamicDiscordVoiceIps.IsEmpty && DynamicForeignRouteCount == 0)
            {
                if (Interlocked.CompareExchange(ref _cleanupTimerArmed, 0, 1) == 1)
                {
                    try { _cleanupTimer?.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                    if (!_udpSessions.IsEmpty || DynamicForeignRouteCount > 0)
                        EnsureCleanupTimerArmed();
                }
                return;
            }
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

                if (!_dynamicDiscordVoiceIps.IsEmpty || DynamicForeignRouteCount > 0)
                {
                    PruneExpiredDynamicRoutes(now);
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

                if (_udpSessions.IsEmpty && _voiceFlows.IsEmpty && _gameUdpFlows.IsEmpty &&
                    _dynamicDiscordVoiceIps.IsEmpty && DynamicForeignRouteCount == 0)
                {
                    if (Interlocked.CompareExchange(ref _cleanupTimerArmed, 0, 1) == 1)
                    {
                        try { _cleanupTimer?.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                        if (!_udpSessions.IsEmpty || DynamicForeignRouteCount > 0)
                            EnsureCleanupTimerArmed();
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

        public void ForceRefreshNetworkState()
        {
            if (!_running) return;
            try
            {
                try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                int mtu = 1500;
                try { mtu = NetworkAccelerator.RefreshActiveMtu(); } catch { }
                uint newTunMtu = ComputeAdaptiveTunMtu(mtu);
                _tunMtu = (int)newTunMtu;

                string currentFp = DohResolver.GetActiveNetworkFingerprint();
                lock (_networkChangeLock)
                {
                    _lastNetworkFingerprint = currentFp;
                }

                _voiceFlows.Clear();
                _gameUdpFlows.Clear();
                _wintunStrategyCache.Clear();
                foreach (var kv in _udpSessions)
                {
                    UdpRelaySession removed;
                    if (_udpSessions.TryRemove(kv.Key, out removed))
                    {
                        try { removed.Dispose(); } catch { }
                    }
                }

                ClearAllDynamicRoutes();

                int v4, v6;
                string name;
                if (PhysicalInterfaceRouter.FindPhysicalInternetInterface(out v4, out v6, out name))
                {
                    PhysicalInterfaceRouter.SetActivePhysicalInterface(v4, v6, name);
                }

                if (_adapterLuid != 0 && _adapterIfIndex != 0)
                {
                    try
                    {
                        WintunNative.MIB_IPINTERFACE_ROW ifRow;
                        WintunNative.InitializeIpInterfaceEntry(out ifRow);
                        ifRow.Family = WintunNative.AfInet;
                        ifRow.InterfaceLuid = _adapterLuid;
                        if (WintunNative.GetIpInterfaceEntry(ref ifRow) == 0)
                        {
                            ifRow.SitePrefixLength = 0;
                            ifRow.UseAutomaticMetric = 0;
                            ifRow.Metric = PoliteRouteMetric;
                            ifRow.NlMtu = newTunMtu;
                            ifRow.WeakHostReceive = 1;
                            WintunNative.SetIpInterfaceEntry(ref ifRow);
                        }
                    }
                    catch { }

                    for (int i = 0; i < StaticSplitRoutesV4.Length; i++)
                    {
                        SplitRoutePrefix r = StaticSplitRoutesV4[i];
                        if (!ShouldInstallStaticRouteOnBoot(r, false)) continue;
                        uint ignored;
                        AddSplitRouteV4(_adapterLuid, _adapterIfIndex, r.NetworkHostOrder, r.PrefixLength, PoliteRouteMetric, out ignored);
                    }
                }

                SyncExistingDiscordMediaRoutes();
                SyncExistingForeignRoutesFromDohCache();
                Log("Wintun: сетевое состояние, адаптер (" + (string.IsNullOrEmpty(name) ? ActivePhysicalInterfaceName : name) + "), MTU " + newTunMtu + " и маршруты обновлены.");
            }
            catch { }
        }

        public void OnPowerResume()
        {
            if (!_running) return;
            ForceRefreshNetworkState();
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
                ForceRefreshNetworkState();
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
