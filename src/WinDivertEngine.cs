using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace NetPulse.Bypass
{
    public enum KernelBypassMode
    {
        Standard = 0,   // NetPulse V5.0 Phantom-Shift V5 (0ms, pure BadAck, 0 AutoTTL, 0 MD5Sig, Local Auth NS DNS, TG Auto-WSS)
        Aggressive = 1  // NetPulse V5.0 Phantom-Shift V5 (same unified zero-rotation engine)
    }

    public sealed class AutoTtlLruCache
    {
        private readonly IpLruTable<byte> _table;

        public AutoTtlLruCache(int capacity = 4096)
        {
            _table = new IpLruTable<byte>(capacity);
        }

        public int Capacity => _table.Capacity;
        public int Count => _table.Count;

        public void PutIPv4(uint addrHostOrder, byte autoTtl)
        {
            _table.Put(IpAddrKey.FromIPv4(addrHostOrder), autoTtl, 0);
        }

        public bool TryGetIPv4(uint addrHostOrder, out byte autoTtl)
        {
            long ignored;
            return _table.TryGet(IpAddrKey.FromIPv4(addrHostOrder), out autoTtl, out ignored);
        }

        public void PutIPv6(ulong hi, ulong lo, byte autoTtl)
        {
            _table.Put(IpAddrKey.FromIPv6(hi, lo), autoTtl, 0);
        }

        public bool TryGetIPv6(ulong hi, ulong lo, out byte autoTtl)
        {
            long ignored;
            return _table.TryGet(IpAddrKey.FromIPv6(hi, lo), out autoTtl, out ignored);
        }

        public void Clear() => _table.Clear();
    }

    internal struct IpAddrKey : IEquatable<IpAddrKey>
    {
        public readonly ulong Hi;
        public readonly ulong Lo;
        public readonly bool IsIPv6;

        private IpAddrKey(ulong hi, ulong lo, bool isIPv6)
        {
            Hi = hi;
            Lo = lo;
            IsIPv6 = isIPv6;
        }

        public static IpAddrKey FromIPv4(uint addr) => new IpAddrKey(0, addr, false);
        public static IpAddrKey FromIPv6(ulong hi, ulong lo) => new IpAddrKey(hi, lo, true);

        public bool Equals(IpAddrKey other) => IsIPv6 == other.IsIPv6 && Hi == other.Hi && Lo == other.Lo;

        public override bool Equals(object obj) => obj is IpAddrKey other && Equals(other);

        public override int GetHashCode()
        {
            unchecked
            {
                ulong h = Hi ^ (Lo * 0x9E3779B97F4A7C15UL) ^ (IsIPv6 ? 0x517CC1B727220A95UL : 0UL);
                return (int)(h ^ (h >> 32));
            }
        }
    }

    internal sealed class IpLruTable<TValue>
    {
        private readonly object _lock = new object();
        private readonly int _capacity;
        private readonly Dictionary<IpAddrKey, int> _index;
        private readonly IpAddrKey[] _keys;
        private readonly TValue[] _values;
        private readonly long[] _timestamps;
        private readonly int[] _prev;
        private readonly int[] _next;
        private int _head = -1;
        private int _tail = -1;
        private int _count;

        public IpLruTable(int capacity)
        {
            _capacity = Math.Max(4, capacity);
            _index = new Dictionary<IpAddrKey, int>(_capacity);
            _keys = new IpAddrKey[_capacity];
            _values = new TValue[_capacity];
            _timestamps = new long[_capacity];
            _prev = new int[_capacity];
            _next = new int[_capacity];
            for (int i = 0; i < _capacity; i++)
            {
                _prev[i] = -1;
                _next[i] = -1;
            }
        }

        public int Capacity => _capacity;
        public int Count { get { lock (_lock) { return _count; } } }

        public void Put(in IpAddrKey key, TValue value, long timestampTicks)
        {
            lock (_lock)
            {
                int slot;
                if (_index.TryGetValue(key, out slot))
                {
                    _values[slot] = value;
                    _timestamps[slot] = timestampTicks;
                    MoveToHead(slot);
                    return;
                }

                if (_count < _capacity)
                {
                    slot = _count++;
                }
                else
                {
                    slot = _tail;
                    _index.Remove(_keys[slot]);
                    Unlink(slot);
                }

                _keys[slot] = key;
                _values[slot] = value;
                _timestamps[slot] = timestampTicks;
                _index[key] = slot;
                LinkAtHead(slot);
            }
        }

        public bool TryGet(in IpAddrKey key, out TValue value, out long timestampTicks)
        {
            lock (_lock)
            {
                int slot;
                if (_index.TryGetValue(key, out slot))
                {
                    value = _values[slot];
                    timestampTicks = _timestamps[slot];
                    MoveToHead(slot);
                    return true;
                }
                value = default(TValue);
                timestampTicks = 0;
                return false;
            }
        }

        public void Clear()
        {
            lock (_lock)
            {
                _index.Clear();
                _head = -1;
                _tail = -1;
                _count = 0;
            }
        }

        private void MoveToHead(int slot)
        {
            if (slot == _head) return;
            Unlink(slot);
            LinkAtHead(slot);
        }

        private void LinkAtHead(int slot)
        {
            _prev[slot] = -1;
            _next[slot] = _head;
            if (_head != -1) _prev[_head] = slot;
            _head = slot;
            if (_tail == -1) _tail = slot;
        }

        private void Unlink(int slot)
        {
            int p = _prev[slot];
            int n = _next[slot];
            if (p != -1) _next[p] = n;
            else _head = n;
            if (n != -1) _prev[n] = p;
            else _tail = p;
            _prev[slot] = -1;
            _next[slot] = -1;
        }
    }

    /// <summary>
    /// Dual-Handle Kernel-Level Phantom-Shift L4 Engine + Dedicated Telegram Auto-WSS NAT (WinDivert 2.2.2):
    /// - Handle 1 (Main Data Plane, Priority 0): Excludes RFC1918/LAN/link-local and NetPulse own sockets;
    ///   captures IPv4+IPv6 outbound SYN (RTT calibration), inbound SYN+ACK/RST/ServerHello/FatalAlert/HTTP-on-443,
    ///   TLS ClientHello + tracked PQ continuations, plain HTTP:80, verified QUIC Initials (ver != 0),
    ///   and Discord Voice IP Discovery / STUN / DTLS.
    /// - Handle 2 (Dedicated Telegram NAT Plane, Priority 5): Isolated handle/queue/thread for Telegram DC IPv4 NAT
    ///   (port 10810) + IPv6 fail-fast RST with WinDivertSendEx zero-alloc LSOv2 segmentation.
    /// - Handle 3 (Reactive-Only Local Authoritative DNS Rescue, Priority 10): 0ms passthrough on healthy/domestic DNS;
    ///   rescues fake NXDOMAIN, sinkholes, foreign SERVFAIL/REFUSED & GeoDNS AA NODATA/bogon via IANA Root + RFC 7871 ECS (0 3rd-party DNS).
    /// </summary>
    public sealed class WinDivertEngine : IDisposable
    {
        public const string PublicIpv4DstFilter =
            "((ip.DstAddr >= 1.0.0.0 and ip.DstAddr <= 9.255.255.255) or " +
            "(ip.DstAddr >= 11.0.0.0 and ip.DstAddr <= 24.255.255.255) or " +
            "(ip.DstAddr >= 27.0.0.0 and ip.DstAddr <= 100.63.255.255) or " +
            "(ip.DstAddr >= 100.128.0.0 and ip.DstAddr <= 126.255.255.255) or " +
            "(ip.DstAddr >= 128.0.0.0 and ip.DstAddr <= 169.253.255.255) or " +
            "(ip.DstAddr >= 169.255.0.0 and ip.DstAddr <= 172.15.255.255) or " +
            "(ip.DstAddr >= 172.32.0.0 and ip.DstAddr <= 192.167.255.255) or " +
            "(ip.DstAddr >= 192.169.0.0 and ip.DstAddr <= 198.17.255.255) or " +
            "(ip.DstAddr >= 198.20.0.0 and ip.DstAddr <= 223.255.255.255))";

        public const string PublicIpv4SrcFilter =
            "((ip.SrcAddr >= 1.0.0.0 and ip.SrcAddr <= 9.255.255.255) or " +
            "(ip.SrcAddr >= 11.0.0.0 and ip.SrcAddr <= 24.255.255.255) or " +
            "(ip.SrcAddr >= 27.0.0.0 and ip.SrcAddr <= 100.63.255.255) or " +
            "(ip.SrcAddr >= 100.128.0.0 and ip.SrcAddr <= 126.255.255.255) or " +
            "(ip.SrcAddr >= 128.0.0.0 and ip.SrcAddr <= 169.253.255.255) or " +
            "(ip.SrcAddr >= 169.255.0.0 and ip.SrcAddr <= 172.15.255.255) or " +
            "(ip.SrcAddr >= 172.32.0.0 and ip.SrcAddr <= 192.167.255.255) or " +
            "(ip.SrcAddr >= 192.169.0.0 and ip.SrcAddr <= 198.17.255.255) or " +
            "(ip.SrcAddr >= 198.20.0.0 and ip.SrcAddr <= 223.255.255.255))";

        // STUN, DTLS & RakNet game/voice handshakes only (high-rate ongoing game ticks stay 100% in kernel!)
        private const string BypassTcpSrcPortFilter =
            "(tcp.SrcPort == 80 or tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or " +
            "tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443 or tcp.SrcPort == 8080 or tcp.SrcPort == 8880)";

        // Universal non-game UDP port guards (>= 1024, excluding SSDP 1900, mDNS 5353 inside 5000..5500, and ALL game UDP blocks
        // mirrored verbatim from PacketDesyncCodec.IsKnownGameUdpPort — keep both lists strictly in sync!).
        private const string NonGameUdpSrcPortFilter =
            "(udp.SrcPort >= 1024 and udp.SrcPort != 1119 and udp.SrcPort != 1900 and " +
            "(udp.SrcPort < 2302 or udp.SrcPort > 2305) and " +
            "(udp.SrcPort < 2456 or udp.SrcPort > 2458) and " +
            "udp.SrcPort != 3074 and " +
            "(udp.SrcPort < 3478 or udp.SrcPort > 3479) and " +
            "udp.SrcPort != 3659 and udp.SrcPort != 3724 and udp.SrcPort != 4380 and " +
            "(udp.SrcPort < 4950 or udp.SrcPort > 4955) and " +
            "(udp.SrcPort < 5000 or udp.SrcPort > 5500) and " +
            "udp.SrcPort != 6113 and udp.SrcPort != 6672 and " +
            "(udp.SrcPort < 7000 or udp.SrcPort > 8500) and " +
            "(udp.SrcPort < 9000 or udp.SrcPort > 9100) and " +
            "(udp.SrcPort < 14000 or udp.SrcPort > 14100) and " +
            "(udp.SrcPort < 19132 or udp.SrcPort > 19133) and " +
            "(udp.SrcPort < 20000 or udp.SrcPort > 20020) and " +
            "(udp.SrcPort < 22101 or udp.SrcPort > 22102) and " +
            "udp.SrcPort != 25565 and " +
            "(udp.SrcPort < 26503 or udp.SrcPort > 26520) and " +
            "(udp.SrcPort < 27000 or udp.SrcPort > 27200) and " +
            "(udp.SrcPort < 28015 or udp.SrcPort > 28016) and " +
            "(udp.SrcPort < 30000 or udp.SrcPort > 30009) and " +
            "udp.SrcPort != 30120 and " +
            "(udp.SrcPort < 32800 or udp.SrcPort > 32900) and " +
            "(udp.SrcPort < 37000 or udp.SrcPort > 40000))";

        private const string NonGameUdpDstPortFilter =
            "(udp.DstPort >= 1024 and udp.DstPort != 1119 and udp.DstPort != 1900 and " +
            "(udp.DstPort < 2302 or udp.DstPort > 2305) and " +
            "(udp.DstPort < 2456 or udp.DstPort > 2458) and " +
            "udp.DstPort != 3074 and " +
            "(udp.DstPort < 3478 or udp.DstPort > 3479) and " +
            "udp.DstPort != 3659 and udp.DstPort != 3724 and udp.DstPort != 4380 and " +
            "(udp.DstPort < 4950 or udp.DstPort > 4955) and " +
            "(udp.DstPort < 5000 or udp.DstPort > 5500) and " +
            "udp.DstPort != 6113 and udp.DstPort != 6672 and " +
            "(udp.DstPort < 7000 or udp.DstPort > 8500) and " +
            "(udp.DstPort < 9000 or udp.DstPort > 9100) and " +
            "(udp.DstPort < 14000 or udp.DstPort > 14100) and " +
            "(udp.DstPort < 19132 or udp.DstPort > 19133) and " +
            "(udp.DstPort < 20000 or udp.DstPort > 20020) and " +
            "(udp.DstPort < 22101 or udp.DstPort > 22102) and " +
            "udp.DstPort != 25565 and " +
            "(udp.DstPort < 26503 or udp.DstPort > 26520) and " +
            "(udp.DstPort < 27000 or udp.DstPort > 27200) and " +
            "(udp.DstPort < 28015 or udp.DstPort > 28016) and " +
            "(udp.DstPort < 30000 or udp.DstPort > 30009) and " +
            "udp.DstPort != 30120 and " +
            "(udp.DstPort < 32800 or udp.DstPort > 32900) and " +
            "(udp.DstPort < 37000 or udp.DstPort > 40000))";

        private const string PublicIpv6DstFilter =
            "(ipv6.DstAddr >= 2000:: and ipv6.DstAddr <= 3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)";

        private const string PublicIpv6SrcFilter =
            "(ipv6.SrcAddr >= 2000:: and ipv6.SrcAddr <= 3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)";

        // v5.0 Universal Zero-Scramble FIFO Kernel Capture Filter:
        // Captures ALL outbound HTTPS TCP packets with payload (>= 1B) plus SYN and FIN so 2-seg & 3-seg PQ ClientHellos
        // (including PSH=0 1400/1448/1460B Seg 2), POST /videoplayback bursts, and direct GGC OUT FIN arrive strictly in-order
        // (0% split-plane reordering, 0% pure ACKs PayloadLength==0, 0% inbound 0x17 video downloads!),
        // HTTP:80/8080/8880, QUIC Initial UDP:443, inbound SYN+ACK/RST/ServerHello/FatalAlert, and universal IPv4+IPv6 Discord Voice / WebRTC /
        // Telegram Call / TURN IP Discovery (74B) + RFC 5389 STUN (20..256B) + DTLS (17..512B) across all non-game ports >= 1024 (0% SRTP & 0% game UDP!).
        // Uses WinDivert Payload16/Payload32 (word/dword-indexed, network byte order) on UDP magic bytes to stay well under the 256-op BPF limit
        // while mirroring ALL 26 game UDP port blocks from PacketDesyncCodec.IsKnownGameUdpPort.
        public const string MainCaptureFilter =
            "!loopback and !impostor and !fragment and (" +
            "(inbound and tcp and " + BypassTcpSrcPortFilter + " and (" +
             "(tcp.Syn and tcp.Ack) or tcp.Rst or " +
             "(tcp.PayloadLength >= 11 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x02) or " +
             "(tcp.PayloadLength >= 7 and tcp.Payload[0] == 0x15 and tcp.Payload[1] == 0x03 and tcp.Payload[3] == 0x00 and tcp.Payload16[2] == 0x0202) or " +
             "(tcp.PayloadLength >= 12 and tcp.Payload32[0] == 0x48545450)))" +
            " or " +
            "(inbound and ip and udp and udp.SrcPort == 443 and udp.PayloadLength >= 64 and udp.Payload[0] >= 0xC0)" +
            " or " +
            "(inbound and udp and udp.PayloadLength >= 17 and udp.PayloadLength <= 512 and " + NonGameUdpSrcPortFilter + " and (" +
             "(udp.PayloadLength == 74 and udp.Payload32[0] == 0x00020046) or " +
             "(udp.PayloadLength >= 20 and udp.PayloadLength <= 256 and udp.Payload[0] < 0x40 and udp.Payload32[1] == 0x2112A442) or " +
             "(udp.Payload16[0] == 0x16FE and (udp.Payload[2] == 0xFD or udp.Payload[2] == 0xFF))))" +
            " or " +
            "(outbound and ((ip and ip.TTL != 117 and " + PublicIpv4DstFilter + ") or (ipv6 and ipv6.HopLimit != 117 and " + PublicIpv6DstFilter + ")) and (" +
             "(tcp and (tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443) and " +
              "((tcp.Syn and !tcp.Ack) or tcp.Fin or tcp.PayloadLength >= 1)) or " +
             "(tcp and (tcp.DstPort == 80 or tcp.DstPort == 8080 or tcp.DstPort == 8880) and (" +
              "(tcp.PayloadLength >= 16 and (tcp.Payload[0] == 0x47 or tcp.Payload[0] == 0x50 or tcp.Payload[0] == 0x48 or tcp.Payload[0] == 0x4F or tcp.Payload[0] == 0x44)) or " +
              "(tcp.DstPort != 80 and tcp.PayloadLength >= 11 and tcp.Payload16[0] == 0x1603 and tcp.Payload[5] == 0x01))) or " +
             "(udp and udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0x80) or " +
             "(udp and udp.PayloadLength >= 17 and udp.PayloadLength <= 512 and udp.Payload[0] < 0x80 and " + NonGameUdpDstPortFilter + " and (" +
              "(udp.PayloadLength == 74 and udp.Payload32[0] == 0x00010046) or " +
              "(udp.PayloadLength >= 20 and udp.PayloadLength <= 256 and udp.Payload[0] < 0x40 and udp.Payload32[1] == 0x2112A442) or " +
              "(udp.Payload16[0] == 0x16FE and (udp.Payload[2] == 0xFD or udp.Payload[2] == 0xFF))))))" +
            ")";

        public const string CaptureFilter = MainCaptureFilter;

        public const string CompactFallbackFilter =
            "!loopback and !impostor and !fragment and (" +
            "(inbound and (ip or ipv6) and tcp and ((tcp.Syn and tcp.Ack) or tcp.Rst or (tcp.PayloadLength >= 11 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x02) or (tcp.PayloadLength >= 7 and tcp.Payload[0] == 0x15 and tcp.Payload[1] == 0x03 and tcp.Payload[3] == 0x00 and tcp.Payload16[2] == 0x0202) or (tcp.PayloadLength >= 12 and tcp.Payload32[0] == 0x48545450)) and " + BypassTcpSrcPortFilter + ") or " +
            "(inbound and ip and udp and udp.SrcPort == 443 and udp.PayloadLength >= 64 and udp.Payload[0] >= 0xC0) or " +
            "(inbound and (ip or ipv6) and udp and udp.PayloadLength >= 17 and udp.PayloadLength <= 512 and " + NonGameUdpSrcPortFilter + " and (" +
             "(udp.PayloadLength == 74 and udp.Payload32[0] == 0x00020046) or " +
             "(udp.PayloadLength >= 20 and udp.PayloadLength <= 256 and udp.Payload[0] < 0x40 and udp.Payload32[1] == 0x2112A442) or " +
             "(udp.Payload16[0] == 0x16FE and (udp.Payload[2] == 0xFD or udp.Payload[2] == 0xFF)))) or " +
            "(outbound and ((ip and ip.TTL != 117 and " + PublicIpv4DstFilter + ") or (ipv6 and ipv6.HopLimit != 117 and " + PublicIpv6DstFilter + ")) and (" +
             "(tcp and (tcp.DstPort == 443 or tcp.DstPort == 8443) and ((tcp.Syn and !tcp.Ack) or tcp.Fin or tcp.PayloadLength >= 1)) or " +
             "(tcp and (tcp.DstPort == 80 or tcp.DstPort == 8080 or tcp.DstPort == 8880) and tcp.PayloadLength >= 16) or " +
             "(udp and udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0x80) or " +
             "(udp and udp.PayloadLength >= 17 and udp.PayloadLength <= 512 and udp.Payload[0] < 0x80 and " + NonGameUdpDstPortFilter + " and (" +
              "(udp.PayloadLength == 74 and udp.Payload32[0] == 0x00010046) or " +
              "(udp.PayloadLength >= 20 and udp.PayloadLength <= 256 and udp.Payload[0] < 0x40 and udp.Payload32[1] == 0x2112A442) or " +
              "(udp.Payload16[0] == 0x16FE and (udp.Payload[2] == 0xFD or udp.Payload[2] == 0xFF))))))" +
            ")";

        public const string TelegramCaptureFilter =
            "!loopback and !impostor and !fragment and (" +
            "(outbound and ip and ip.TTL != 117 and tcp and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 5222) and (" +
            "(ip.DstAddr >= 149.154.160.0 and ip.DstAddr <= 149.154.175.255) or " +
            "(ip.DstAddr >= 91.108.4.0 and ip.DstAddr <= 91.108.23.255) or " +
            "(ip.DstAddr >= 91.108.56.0 and ip.DstAddr <= 91.108.59.255) or " +
            "(ip.DstAddr >= 91.105.192.0 and ip.DstAddr <= 91.105.193.255) or " +
            "(ip.DstAddr >= 185.76.151.0 and ip.DstAddr <= 185.76.151.255) or " +
            "(ip.DstAddr >= 95.161.64.0 and ip.DstAddr <= 95.161.79.255) or " +
            "(ip.DstAddr >= 194.221.250.0 and ip.DstAddr <= 194.221.250.255)" +
            "))" +
            " or " +
            "(outbound and ip and tcp and tcp.SrcPort == 10810)" +
            " or " +
            "(outbound and ipv6 and ipv6.HopLimit != 117 and tcp and tcp.Syn and !tcp.Ack and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 5222) and (" +
            "(ipv6.DstAddr >= 2001:b28:f23c:: and ipv6.DstAddr <= 2001:b28:f23f:ffff:ffff:ffff:ffff:ffff) or " +
            "(ipv6.DstAddr >= 2001:67c:4e8:: and ipv6.DstAddr <= 2001:67c:4e8:ffff:ffff:ffff:ffff:ffff) or " +
            "(ipv6.DstAddr >= 2a0a:f280:: and ipv6.DstAddr <= 2a0a:f280:ffff:ffff:ffff:ffff:ffff:ffff)" +
            "))" +
            ")";

        public const string GgcRaceCaptureFilter =
            "!loopback and !impostor and !fragment and outbound and ip and tcp and (" +
            "(ip.TTL != 117 and tcp.DstPort == 443 and (" +
            "(ip.DstAddr >= 74.125.0.0 and ip.DstAddr <= 74.125.255.255) or " +
            "(ip.DstAddr >= 209.85.128.0 and ip.DstAddr <= 209.85.255.255) or " +
            "(ip.DstAddr >= 173.194.0.0 and ip.DstAddr <= 173.194.255.255) or " +
            "(ip.DstAddr >= 87.245.192.0 and ip.DstAddr <= 87.245.255.255)" +
            ")) or tcp.SrcPort == 10815)";

        public const string DnsRescueFilter =
            "!loopback and !impostor and !fragment and (" +
            "(inbound and udp and udp.SrcPort == 53 and udp.PayloadLength >= 17) or " +
            "(outbound and udp and udp.DstPort == 53 and udp.PayloadLength >= 17 and " +
            "((ip and ip.TTL != 117) or (ipv6 and ipv6.HopLimit != 117))))";

        public const int TelegramNatIdleEvictionMinutes = 45; // >= 30 min so idle Telegram chat sockets are NEVER evicted!
        public const int TelegramNatFinGraceSeconds = 15;     // Keep half-closed NAT entries alive 15s after FIN
        public const int GgcNatIdleEvictionMinutes = 10;
        public const int GgcNatFinGraceSeconds = 15;
        internal const int GgcHappyEyeballsMinutes = 60;
        internal const int MaxPromotedGgcSlash24Subnets = 16;
        internal const int EcmpRehashMinRtoCount = 2;
        internal const int EcmpRehashMinElapsedMs = 650;
        internal const int EcmpRehashPartialAckBlackholeMinElapsedMs = 1200;
        internal const int EcmpRehashActiveDeadlineMinMs = 2400;
        internal const int EcmpRehashActiveDeadlineUnblockedMinMs = 3500;
        internal const int EcmpRehashActiveDeadlineGgcMinMs = 500;
        internal const int EcmpRehashActiveDeadlineBackoffMs = 3000;
        internal const int EcmpRehashActiveDeadlineFastAttemptsPerIp = 8;
        internal const int EcmpRehashDefaultRttMs = 120;
        internal const int EcmpRehashDeadlineTickMs = 100;
        internal const int EcmpRehashPerIpWindowMs = 1000;
        internal const int EcmpRehashMaxPerIpPerWindow = 8;
        internal const int LocalIspGgcIpv4ExpiryMinutes = 60;
        internal const int GgcQuicAliveExpiryMinutes = 60;
        internal const int GgcQuicBlockedExpiryMinutes = 30;
        internal const int GgcQuicProbeMinAttempts = 3;
        internal const int GgcQuicProbeMinSpanMs = 700;
        internal const int GgcQuicProbeMinGapMs = 200;
        internal const int MaxKnownGgcQuicSlash24Subnets = 128;
        internal const int MaxInboundNatTcpPayload = 1460;    // Standard Ethernet MSS (zero 1448B -> 1440+8B localhost split)
        internal const int DirectGgcPostStallMinMs = 4000;
        internal const uint DirectGgcStallMaxAckAdvanceBytes = 512u; // Tolerates ~40-300B TLS 1.3 NewSessionTicket / H2 SETTINGS
        internal const int DirectGgcTrackedFlowMaxCount = 256;
        internal const int DirectGgcTrackedFlowExpiryMinutes = 10;
        internal const int SeenHealthyGgcSlash24ExpiryMinutes = 15;
        internal const int GgcDegradedFastRstMinutes = 10;
        internal const int GgcSilenceStreakWindowMinutes = 3;
        internal const int GgcSilenceStreakThreshold = 2;
        internal const ulong KernelQueueLength = 16384;       // WinDivert 2.2.2 WINDIVERT_PARAM_QUEUE_LENGTH_MAX = 16384
        internal const ulong KernelQueueTimeMs = 1500;
        internal const ulong KernelQueueSizeBytes = 8388608;  // 8 MB Main ring buffer (low kernel RAM & fast draining)
        internal const ulong DnsQueueLength = 4096;
        internal const ulong DnsQueueTimeMs = 1000;
        internal const ulong DnsQueueSizeBytes = 2097152;     // 2 MB Handle 3 Reactive DNS ring buffer
        internal const int MaxPendingDnsQueries = 256;
        internal const int PendingDnsQueryTtlMs = 5000;
        internal const int DnsSilentDropTriggerMs = 1300;
        internal const int DnsRescueBudgetMs = 2200;
        internal const int MaxInFlightDnsWaiters = 8;
        internal const int MaxInFlightDnsRescues = 256;
        internal const int MaxConcurrentDnsRescues = 16;
        internal const int DnsRescueQueueWaitTimeoutMs = 1500;
        internal const int LsoSingleRecvRecoveryPackets = 32;
        internal const ulong GgcQueueLength = KernelQueueLength;
        internal const ulong GgcQueueSizeBytes = KernelQueueSizeBytes;
        private const int MultiSegHelloExpirySeconds = 10;
        internal const int CleanSplitOnlyMinutes = 15;
        internal const int CleanSplitAlertConfirmWindowSeconds = 120;
        private const int MaxCleanSplitOnlyHosts = 512;
        private const int AutoDpiLearnMinutes = 60;
        private const int AutoDpiRstWindowMs = 2500;
        public const int FwpErrorInUse = unchecked((int)0x8032000A);

        private readonly struct TelegramNatKey : IEquatable<TelegramNatKey>
        {
            public readonly ushort ClientPort;
            public readonly uint OrigDstIp;

            public TelegramNatKey(ushort clientPort, uint origDstIp)
            {
                ClientPort = clientPort;
                OrigDstIp = origDstIp;
            }

            public bool Equals(TelegramNatKey other)
            {
                return ClientPort == other.ClientPort && OrigDstIp == other.OrigDstIp;
            }

            public override bool Equals(object obj) => obj is TelegramNatKey k && Equals(k);

            public override int GetHashCode()
            {
                unchecked
                {
                    return (ClientPort * 397) ^ (int)OrigDstIp;
                }
            }
        }

        private sealed class TelegramNatEntry
        {
            public uint OrigSrcIp;
            public uint OrigDstIp;
            public ushort OrigDstPort;
            public long LastActivityTicks;
            public long FinSeenTicks;
        }

        private struct MultiSegHelloState
        {
            public uint StartSeq;
            public uint Seg1EndSeq;
            public uint HighWaterSeq;
            public uint EndSeq;
            public long ExpiresAtTicks;
            public bool PreemptiveContSent;
            public uint PreemptiveContEndSeq;
            public uint LastContSeq;
            public string PartialSniPrefix;
            public int RemainingSniBytes;
        }

        private struct EcmpIpWindow
        {
            public long WindowStartTicks;
            public int Count;
        }

        private struct PendingUnknownHello
        {
            public string Host;
            public string HostKey;
            public IpAddrKey DstIp;
            public bool IsIPv6;
            public uint IPv4SrcAddr;
            public ulong IPv6SrcAddrHi;
            public ulong IPv6SrcAddrLo;
            public ushort SrcPort;
            public ushort DstPort;
            public uint LastSeq;
            public uint ContSeq;
            public uint Cont2Seq;
            public uint ClientNextSeq;
            public uint ServerNextSeq;
            public WinDivertAddress BaseAddr;
            public long SentTicks;
            public long FirstSentTicks;
            public long DeadlineTicks;
            public int Seg1RtoCount;
            public int Seg2RtoCount;
            public long LastSeg1RtoTicks;
            public long LastSeg2RtoTicks;
            public bool SawPartialAck;
            public uint LastPartialAckSeq;
            public int SamePartialAckCount;
            public long LastPartialAckTicks;
            public bool IsUnescalatedGame;
            public bool ActiveDeadlineEligible;
        }

        private struct EstablishedTlsFlow
        {
            public string Host;
            public IpAddrKey DstIp;
            public long EstablishedTicks;
        }

        private sealed class TrackedDirectGgcFlow
        {
            public string Host;
            public uint DstIpHostOrder;
            public long EstablishedTicks;
            public long PendingPostTicks;
            public uint PendingPostAck;
        }

        private sealed class GgcSilenceStreakState
        {
            public long WindowStartTicks;
            public int ConsecutiveCount;
        }

        private readonly struct PendingDnsKey : IEquatable<PendingDnsKey>
        {
            public readonly ushort ClientPort;
            public readonly ushort TxId;

            public PendingDnsKey(ushort clientPort, ushort txId)
            {
                ClientPort = clientPort;
                TxId = txId;
            }

            public bool Equals(PendingDnsKey other)
            {
                return ClientPort == other.ClientPort && TxId == other.TxId;
            }

            public override bool Equals(object obj) => obj is PendingDnsKey k && Equals(k);

            public override int GetHashCode()
            {
                unchecked { return (ClientPort * 397) ^ TxId; }
            }
        }

        private sealed class PendingDnsEntry
        {
            public string Qname;
            public ushort Qtype;
            public ushort TxId;
            public byte[] OrigQueryPkt;
            public ParsedPacket QueryMeta;
            public byte[] QuestionWire;
            public WinDivertAddress BaseAddr;
            public IntPtr DnsHandle;
            public long SentUtcTicks;
            public int RescuedFlag;
        }

        private readonly struct DnsRescueKey : IEquatable<DnsRescueKey>
        {
            public readonly string QnameLower;
            public readonly ushort Qtype;

            public DnsRescueKey(string qnameLower, ushort qtype)
            {
                QnameLower = qnameLower ?? "";
                Qtype = qtype;
            }

            public bool Equals(DnsRescueKey other)
            {
                return Qtype == other.Qtype && string.Equals(QnameLower, other.QnameLower, StringComparison.Ordinal);
            }

            public override bool Equals(object obj) => obj is DnsRescueKey k && Equals(k);

            public override int GetHashCode()
            {
                unchecked { return ((QnameLower != null ? QnameLower.GetHashCode() : 0) * 397) ^ Qtype; }
            }
        }

        private sealed class DnsRescueWaiter
        {
            public ushort TxId;
            public byte[] OrigQueryPkt;
            public ParsedPacket QueryMeta;
            public byte[] QuestionWire;
            public WinDivertAddress BaseAddr;
            public IntPtr DnsHandle;
            public bool SuppressOnFailure;
            public bool FallbackToNoErrorOnFailure;
            public byte[] FallbackOriginalInboundPkt;
            public string TriggerReason;
        }

        private sealed class InFlightDnsRescue
        {
            public readonly object Sync = new object();
            public readonly List<DnsRescueWaiter> Waiters = new List<DnsRescueWaiter>(4);
            public bool Completed;
            public bool HasSuppressedWaiter;
            public bool HasEmptyNoErrorWaiter;
            public int FailedRetryMinAgeMs;
            public string TriggerReason;
        }

        private IntPtr _handle = IntPtr.Zero;
        private IntPtr _tgHandle = IntPtr.Zero;
        private IntPtr _ggcHandle = IntPtr.Zero;
        private IntPtr _dnsHandle = IntPtr.Zero;
        private readonly object _mainHandleLock = new object();
        private readonly object _dnsSendLock = new object();
        private readonly object _ggcHandleSwapLock = new object();
        private short _ggcHandleNextPriority = 3;
        private int _ggcSwapInFlight;
        private int _ggcSwapDirty;
        private int _hotMapInsertTick;
        private readonly ConcurrentDictionary<IntPtr, Thread> _drainingGgcHandles = new ConcurrentDictionary<IntPtr, Thread>();
        private readonly SemaphoreSlim _dnsRescueConcurrency = new SemaphoreSlim(MaxConcurrentDnsRescues, MaxConcurrentDnsRescues);
        private CancellationTokenSource _stopCts = new CancellationTokenSource();
        private readonly ConcurrentDictionary<uint, long> _ggcPromotedSlash24s = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _ggcWatchdogOnlySlash24s = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _ggcRaceRequiredSlash24s = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _seenHealthyGgcSlash24s = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _ggcDegradedFastRstSlash24s = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, GgcSilenceStreakState> _ggcSilenceStreakBySlash24 = new ConcurrentDictionary<uint, GgcSilenceStreakState>();
        private readonly ConcurrentDictionary<ulong, TrackedDirectGgcFlow> _trackedDirectGgcFlows = new ConcurrentDictionary<ulong, TrackedDirectGgcFlow>();
        private volatile uint[] _activeOsDnsIpv4s = new uint[0];
        private volatile IpAddrKey[] _activeOsDnsIpv6s = new IpAddrKey[0];
        private Thread _workerThread;
        private Thread _tgThread;
        private Thread _ggcThread;
        private Thread _dnsThread;
        private Thread _supervisorThread;
        private volatile bool _running;
        private volatile bool _mainFatalExit;
        private volatile bool _tgFatalExit;
        private volatile bool _ggcFatalExit;
        private volatile bool _dnsFatalExit;
        private volatile bool _mainNeedsSelfHeal;
        private volatile bool _tgNeedsSelfHeal;
        private volatile bool _ggcNeedsSelfHeal;
        private volatile bool _dnsNeedsSelfHeal;
        private long _mainProcStartTicks;
        private long _tgProcStartTicks;
        private long _ggcProcStartTicks;
        private long _dnsProcStartTicks;
        private long _mainHeartbeatTicks;
        private long _tgHeartbeatTicks;
        private long _ggcHeartbeatTicks;
        private long _dnsHeartbeatTicks;
        private long _dnsRescuedCount;
        private int _dnsRescueFirstLogEmitted;
        private long _lastHttp443InterceptLogTicks;
        private long _lastTlsFatalAlertLogTicks;
        private readonly ConcurrentDictionary<PendingDnsKey, PendingDnsEntry> _pendingDnsQueries =
            new ConcurrentDictionary<PendingDnsKey, PendingDnsEntry>();
        private readonly ConcurrentDictionary<DnsRescueKey, InFlightDnsRescue> _inFlightDnsRescues =
            new ConcurrentDictionary<DnsRescueKey, InFlightDnsRescue>();
        private readonly object _dnsTimerLock = new object();
        private Timer _dnsSilentDropTimer;
        private bool _dnsSilentDropTimerArmed;
        private readonly object _ecmpDeadlineTimerLock = new object();
        private Timer _ecmpDeadlineTimer;
        private bool _ecmpDeadlineTimerArmed;
        private int _antiCheatHandoffNotified;
        internal const int WatchdogStallThresholdMs = 4500;
        public event Action<string> OnAntiCheatHandoffRequired;
        private volatile bool _weLoadedWinDivert;
        private volatile KernelBypassMode _mode = KernelBypassMode.Standard;
        private volatile bool _telegramNatEnabled = true;
        private string _activeNativeDir;
        private long _selfHealCount;
        private static long _globalSelfHealCount;
        private int _selfHealInFlight;
        private long _lastSelfHealTicks;
        private int _consecutiveSelfHealFails;

        private readonly TelegramTransparentBridge _tgBridge = new TelegramTransparentBridge();
        private readonly GgcRaceBridge _ggcBridge = new GgcRaceBridge();
        private volatile uint[] _excludedVpnIfIndices = new uint[0];
        private int _vpnSymbiosisActiveInt;
        private bool _vpnSymbiosisActive => Volatile.Read(ref _vpnSymbiosisActiveInt) != 0;
        private long _vpnResumeFlushCountForTest;
        internal const uint VpnSymbiosisRefreshIntervalMs = 350u;
        internal long VpnResumeFlushCountForTest => Interlocked.Read(ref _vpnResumeFlushCountForTest);
        private readonly ConcurrentQueue<string> _logQueue = new ConcurrentQueue<string>();
        private int _logQueueCount;
        private int _droppedLogCountForTest;
        private Timer _logFlushTimer;
        private int _logTimerArmed;
        private readonly object _logTimerLock = new object();
        private readonly byte[] _mainPassBuf = new byte[131072];
        private readonly byte[] _mainPassFallbackScratch = new byte[131072];
        private readonly WinDivertAddress[] _mainPassAddrs = new WinDivertAddress[32];
        private int _mainPassBytes;
        private int _mainPassCount;
        private int _lastReaperRunCountForTest;
        private long _ispGameThrottlingSetUtcTicks;
        private sealed class RstBurstState
        {
            public long WindowStartTicks;
            public int Count;
        }
        private readonly ConcurrentDictionary<string, RstBurstState> _recentRstHostWindows =
            new ConcurrentDictionary<string, RstBurstState>(StringComparer.OrdinalIgnoreCase);

        internal int LastReaperRunCountForTest => Volatile.Read(ref _lastReaperRunCountForTest);
        internal int DroppedLogCountForTest => Volatile.Read(ref _droppedLogCountForTest);
        internal bool HasActiveReaperTimerForTest => Volatile.Read(ref _reaperTimer) != null;
        private volatile string _vpnSymbiosisName = "";
        private long _lastVpnRefreshTicks;
        public bool VpnSymbiosisActive => _vpnSymbiosisActive;
        public string VpnSymbiosisName => _vpnSymbiosisName;

        private void RefreshVpnSymbiosisIfNeeded(bool force)
        {
            if (force)
            {
                NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow();
            }
            else
            {
                long nowTicks = Environment.TickCount & 0x7FFFFFFFL;
                long prevTicks = Volatile.Read(ref _lastVpnRefreshTicks);
                if (prevTicks != 0 && unchecked((uint)(nowTicks - prevTicks)) < VpnSymbiosisRefreshIntervalMs)
                    return;
                Volatile.Write(ref _lastVpnRefreshTicks, nowTicks == 0 ? 1 : nowTicks);
            }

            string prevName = _vpnSymbiosisName;
            bool full;
            uint[] excluded;
            string vpnName, vpnFp;
            NetworkAccelerator.GetVpnSymbiosisState(out full, out excluded, out vpnName, out vpnFp);
            _excludedVpnIfIndices = excluded ?? new uint[0];
            _vpnSymbiosisName = vpnName ?? "";
            bool prevFull = Interlocked.Exchange(ref _vpnSymbiosisActiveInt, full ? 1 : 0) != 0;

            if (prevFull != full)
            {
                if (full)
                {
                    Log("VPN симбиоз: активен (" + (string.IsNullOrEmpty(vpnName) ? "VPN" : vpnName) + ") — DPI-модификация временно переведена в режим passthrough.");
                }
                else
                {
                    OnFullTunnelVpnDisconnected(prevName);
                }
            }
        }

        internal static bool IsSplitTunnelOverlayVpnName(string vpnName)
        {
            if (string.IsNullOrWhiteSpace(vpnName)) return false;
            return vpnName.IndexOf("Radmin", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   vpnName.IndexOf("ag_dns", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   vpnName.IndexOf("AdGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   vpnName.IndexOf("Tailscale", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   vpnName.IndexOf("ZeroTier", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   vpnName.IndexOf("Hamachi", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   vpnName.IndexOf("vEthernet", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   vpnName.IndexOf("Hyper-V", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   vpnName.IndexOf("WSL", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private void OnFullTunnelVpnDisconnected(string prevName)
        {
            if (IsSplitTunnelOverlayVpnName(prevName))
            {
                return;
            }
            _autoTtlCache.Clear();
            _measuredHopsCache.Clear();
            _measuredRttMsCache.Clear();
            _synSentTicksByFlow.Clear();
            _synAckAliveIps.Clear();
            _recentUnknownHellos.Clear();
            DisarmEcmpDeadlineTimer();
            _establishedTlsFlows.Clear();
            _lastClientHelloSeqByFlow.Clear();
            _multiSegHelloEnds.Clear();
            _trueMultiSegPqFlows.Clear();
            _ecmpRehashIpWindows.Clear();
            _ecmpRehashedFlows.Clear();
            _ecmpConsecutiveDeadlineByIp.Clear();
            _cleanSplitOnlyIps.Clear();
            _cleanSplitOnlyHosts.Clear();
            _cleanSplitAlertTrack.Clear();
            _ggcHappyEyeballsIps.Clear();
            ClearAllGgcPromotionState();
            _ggcNatTable.Clear();
            CloseGgcHandleLocked();
            RefreshActiveOsDnsServersSnapshot();
            _recentRstHostWindows.Clear();
            _voiceFlowStates.Clear();
            _gameUdpHandshakeStates.Clear();
            ClearPendingDnsQueries();
            try { LocalAuthoritativeDns.ClearCaches(); } catch { }
            Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
            Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
            Interlocked.Increment(ref _vpnResumeFlushCountForTest);

            bool runningNow = _running;
            try { DohResolver.ClearCachesAndFlushOsDns(false); } catch { }
            if (runningNow)
            {
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try { DohResolver.SeedIpv6ConnectivityFast(); } catch { }
                    try { NetworkAccelerator.RefreshActiveMtu(); } catch { }
                    try { TelegramWssFront.OnNetworkChanged(); } catch { }
                });
            }

            if (!string.IsNullOrEmpty(prevName))
            {
                Log("VPN (" + prevName + ") отключён — локальные кэши и маршруты обновлены, DPI-обход возобновлён (<350мс).");
            }
            else
            {
                Log("VPN отключён — локальные кэши и маршруты обновлены, DPI-обход возобновлён (<350мс).");
            }
        }

        private void OnVpnSymbiosisChangedCallback(bool fullTunnel, string vpnName)
        {
            Volatile.Write(ref _lastVpnRefreshTicks, 0);
            try { RefreshVpnSymbiosisIfNeeded(false); } catch { }
        }

        internal bool ShouldPassthroughForVpn(uint networkIfIdx)
        {
            if (_vpnSymbiosisActive) return true;
            uint[] ex = _excludedVpnIfIndices;
            if (ex != null && networkIfIdx > 0)
            {
                for (int i = 0; i < ex.Length; i++)
                {
                    if (ex[i] == networkIfIdx) return true;
                }
            }
            return false;
        }

        internal void RefreshVpnSymbiosisForTest() => RefreshVpnSymbiosisIfNeeded(true);
        internal void RefreshVpnSymbiosisFastForTest() => RefreshVpnSymbiosisIfNeeded(false);

        internal void SetRunningForTest(bool running)
        {
            _running = running;
            if (!running)
            {
                try { _reaperTimer?.Dispose(); } catch { }
                _reaperTimer = null;
                DisposeDnsSilentDropTimerAndClearPending();
                DisposeEcmpDeadlineTimer();
                FlushPendingLogsAndStopTimer();
            }
        }

        internal void SeedPendingDnsQueryForTest(ushort clientPort, ushort txId, string qname, ushort qtype, long sentUtcTicks)
        {
            _pendingDnsQueries[new PendingDnsKey(clientPort, txId)] = new PendingDnsEntry
            {
                Qname = qname,
                Qtype = qtype,
                TxId = txId,
                SentUtcTicks = sentUtcTicks,
                RescuedFlag = 0
            };
            ArmDnsSilentDropTimerIfNeeded();
        }

        internal void SeedStaleEntriesAndVerifyReaperForTest(
            out int seqBefore, out int seqAfterEvictHalf,
            out int voiceAfter, out int gameAfter, out int segAfter, out int dnsAfter, out int helloAfter)
        {
            long staleTicks = DateTime.UtcNow.AddHours(-2).Ticks;
            long freshTicks = DateTime.UtcNow.Ticks;

            _voiceFlowStates[99001] = new VoiceFlowState { LastSeenTicks = staleTicks };
            _gameUdpHandshakeStates[99002] = new GameUdpFlowState { LastSeenTicks = staleTicks };
            _multiSegHelloEnds[99003] = new MultiSegHelloState { ExpiresAtTicks = staleTicks };
            _recentUnknownHellos[99004] = new PendingUnknownHello { SentTicks = staleTicks };
            _pendingDnsQueries[new PendingDnsKey(54321, 0x1234)] = new PendingDnsEntry
            {
                Qname = "example.com",
                Qtype = 1,
                TxId = 0x1234,
                SentUtcTicks = staleTicks
            };

            _lastClientHelloSeqByFlow.Clear();
            for (int i = 0; i < MaxLastHelloSeqEntries + 10; i++)
            {
                TrackLastClientHelloSeq((ulong)(100000 + i), (uint)(i + 1), staleTicks + i * 1000L);
            }
            seqBefore = _lastClientHelloSeqByFlow.Count;
            seqAfterEvictHalf = _lastClientHelloSeqByFlow.Count;

            _lastClientHelloSeqByFlow[888888UL] = new LastHelloSeqEntry { Seq = 777u, SeenTicks = freshTicks };
            RunBackgroundReaper();

            voiceAfter = _voiceFlowStates.Count;
            gameAfter = _gameUdpHandshakeStates.Count;
            segAfter = _multiSegHelloEnds.Count;
            dnsAfter = _pendingDnsQueries.Count;
            helloAfter = _recentUnknownHellos.Count;
        }

        internal bool InspectLastHelloSeqContainsForTest(ulong flowKey) => _lastClientHelloSeqByFlow.ContainsKey(flowKey);
        internal int LastHelloSeqCountForTest => _lastClientHelloSeqByFlow.Count;
        internal int QueueLogForTest(string line)
        {
            Log(line);
            return Volatile.Read(ref _logQueueCount);
        }
        internal enum VoiceUdpActionKind
        {
            PassthroughImmediate = 0,
            SetupBurst = 1,
            StallRecoveryRepunch = 2
        }

        private sealed class VoiceFlowState
        {
            public int HandshakeCount;
            public int NonStunCount;
            public int SetupBurstsSent;
            public int TotalVoicePackets;
            public bool SawHandshake;
            public bool SetupSent;
            public bool DiscSetupSent;
            public bool StunSetupSent;
            public bool DtlsSetupSent;
            public int StageAttempts;
            public long StageFirstSeenTicks;
            public ulong LastStunTxHi;
            public uint LastStunTxLo;
            public long LastStunSentTicks;
            public int LastStunRetries;
            public byte MeasuredServerHops;
            public long FirstSeenTicks;
            public long WindowStartTicks;
            public long LastSeenTicks;
            public long LastBurstTicks;
            public long LastSteadyBurstTicks;
            public long LastInboundReplyTicks;
            public long LastRepunchTicks;
            public UdpDesyncEscalationLevel EscalationLevel;
            public long SilenceStartTicks;
        }

        public static volatile bool IspGameThrottlingDetected;
        public static event Action OnIspGameThrottlingDetected;
        public volatile bool GameBypassAutoTriggered;

        private static int _gameIspProbeRunning;
        private static long _lastGameIspProbeTicks;
        private static int _gameProbeLogEmitted;

        private sealed class GameUdpFlowState
        {
            public int HandshakeCount;
            public bool BurstSent;
            public long FirstSeenTicks;
            public long LastSeenTicks;
        }

        private const int VoiceFlowIdleEvictionMinutes = 30;
        private const int VoiceFlowWindowResetSeconds = 15;
        private const int VoiceFlowMaxBurstsPerWindow = 32;
        private const int VoiceFlowDiscoveryCooldownMs = 30;
        private const int VoiceFlowMaxNonStunControlPackets = 12;
        private const int VoiceFlowSetupStunBursts = 8;
        private const int VoiceFlowSetupMaxAgeSeconds = 15;
        private const int VoiceFlowSteadyStateCooldownSeconds = 10;
        private const int VoiceFlowInitialPacketWindow = 8;
        private const int MaxGameUdpFlowEntries = 1024;
        private const int MaxLastHelloSeqEntries = 2048;

        private static int _activeInstanceCount;
        private static int _globalAutoLearnedDpiCount;
        public static bool IsAnyInstanceRunning => Volatile.Read(ref _activeInstanceCount) > 0;
        public static long GlobalSelfHealCount => Interlocked.Read(ref _globalSelfHealCount);
        public static int GlobalAutoLearnedDpiCount => Volatile.Read(ref _globalAutoLearnedDpiCount);
        private int _instanceCountedRunning;

        private static readonly byte[] VoiceDecoyTtls = new byte[] { 3, 4, 5, 6 };
        private static readonly byte[] DefaultGameUdpDecoyTtls = new byte[] { 4, 5, 6, 7 };

        private readonly AutoTtlLruCache _autoTtlCache = new AutoTtlLruCache(4096);
        private readonly IpLruTable<byte> _measuredHopsCache = new IpLruTable<byte>(4096);
        private readonly IpLruTable<int> _measuredRttMsCache = new IpLruTable<int>(4096);
        private readonly ConcurrentDictionary<ulong, long> _synSentTicksByFlow = new ConcurrentDictionary<ulong, long>();
        private readonly IpLruTable<long> _discordVoiceIps = new IpLruTable<long>(2048);
        private readonly IpLruTable<long> _antiCheatIps = new IpLruTable<long>(512);
        private readonly IpLruTable<long> _pureDomesticIps = new IpLruTable<long>(1024);
        private readonly IpLruTable<long> _autoLearnedBlockedIps = new IpLruTable<long>(1024);
        private readonly ConcurrentDictionary<string, long> _autoLearnedBlockedHosts = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private sealed class CleanSplitAlertState
        {
            public ulong LastFlowKey;
            public long WindowStartTicks;
            public int Count;
        }

        private readonly IpLruTable<long> _cleanSplitOnlyIps = new IpLruTable<long>(512);
        private readonly ConcurrentDictionary<string, long> _cleanSplitOnlyHosts = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, CleanSplitAlertState> _cleanSplitAlertTrack = new ConcurrentDictionary<string, CleanSplitAlertState>(StringComparer.OrdinalIgnoreCase);
        private sealed class QuicProbeFailState
        {
            public int Attempts;
            public long FirstAttemptTicks;
            public long LastAttemptTicks;
        }

        internal enum QuicGgcAction
        {
            NotGgc = 0,
            SendFakeAndReal = 1,
            BlockVnIcmp = 2
        }

        private readonly IpLruTable<long> _ggcHappyEyeballsIps = new IpLruTable<long>(256);
        private readonly IpLruTable<long> _localIspGgcIpv4s = new IpLruTable<long>(256);
        private readonly ConcurrentDictionary<uint, long> _knownGgcQuicSlash24s = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _quicAliveGgcSlash24s = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _quicBlockedGgcSlash24s = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, QuicProbeFailState> _quicProbeFailBySlash24 = new ConcurrentDictionary<uint, QuicProbeFailState>();
        private readonly ConcurrentDictionary<TelegramNatKey, TelegramNatEntry> _ggcNatTable = new ConcurrentDictionary<TelegramNatKey, TelegramNatEntry>();
        private readonly ConcurrentDictionary<ulong, PendingUnknownHello> _recentUnknownHellos = new ConcurrentDictionary<ulong, PendingUnknownHello>();
        private readonly ConcurrentDictionary<ulong, EstablishedTlsFlow> _establishedTlsFlows = new ConcurrentDictionary<ulong, EstablishedTlsFlow>();
        private readonly ConcurrentDictionary<IpAddrKey, EcmpIpWindow> _ecmpRehashIpWindows = new ConcurrentDictionary<IpAddrKey, EcmpIpWindow>();
        private readonly ConcurrentDictionary<ulong, long> _ecmpRehashedFlows = new ConcurrentDictionary<ulong, long>();
        private readonly IpLruTable<int> _ecmpConsecutiveDeadlineByIp = new IpLruTable<int>(512);
        private struct LastHelloSeqEntry
        {
            public uint Seq;
            public long SeenTicks;
        }
        private readonly ConcurrentDictionary<ulong, LastHelloSeqEntry> _lastClientHelloSeqByFlow = new ConcurrentDictionary<ulong, LastHelloSeqEntry>();
        private readonly ConcurrentDictionary<ulong, MultiSegHelloState> _multiSegHelloEnds = new ConcurrentDictionary<ulong, MultiSegHelloState>();
        private readonly ConcurrentDictionary<ulong, long> _trueMultiSegPqFlows = new ConcurrentDictionary<ulong, long>();
        private readonly ConcurrentDictionary<ulong, VoiceFlowState> _voiceFlowStates = new ConcurrentDictionary<ulong, VoiceFlowState>();
        private readonly ConcurrentDictionary<ulong, GameUdpFlowState> _gameUdpHandshakeStates = new ConcurrentDictionary<ulong, GameUdpFlowState>();

        private static readonly long EcmpRehashMinElapsedTicks = TimeSpan.FromMilliseconds(EcmpRehashMinElapsedMs).Ticks;
        private static readonly long EcmpRehashPerIpWindowTicks = TimeSpan.FromMilliseconds(EcmpRehashPerIpWindowMs).Ticks;
        private static readonly long RetransmitSegDedupTicks = TimeSpan.FromMilliseconds(150).Ticks;
        private readonly byte[] _mainScratchRst = new byte[128];
        private long _ecmpRehashFastFailsCount;
        private long _ecmpActiveDeadlineFastFailsCount;
        private long _failedInboundInjections;
        private long _lastFailedInboundLogTicks;
        private long _lsoBatchFallbackCount;
        private long _tlsFatalAlertsObserved;
        private long _cleanSplitLearnedCount;
        private long _inboundHttpOn443DroppedCount;
        private long _localGgcQuicBadSumInjectedCount;
        private long _quicFakeInitialInjectedCount;
        private long _zeroCopyBulkPassthroughPackets;
        private long _tgDeadDcFastFailsCount;
        private int _lastFastFailRstLenForTest;
        internal Func<long> UtcNowTicksOverrideForTest;
        public long EcmpRehashFastFailsCount => Interlocked.Read(ref _ecmpRehashFastFailsCount);
        internal long EcmpActiveDeadlineFastFailsCountForTest => Interlocked.Read(ref _ecmpActiveDeadlineFastFailsCount);
        public long FailedInboundInjectionsCount => Interlocked.Read(ref _failedInboundInjections);
        internal long LsoBatchFallbackCountForTest => Interlocked.Read(ref _lsoBatchFallbackCount);
        internal long TlsFatalAlertsObservedForTest => Interlocked.Read(ref _tlsFatalAlertsObserved);
        internal long CleanSplitLearnedCountForTest => Interlocked.Read(ref _cleanSplitLearnedCount);
        internal long InboundHttpOn443DroppedCountForTest => Interlocked.Read(ref _inboundHttpOn443DroppedCount);
        internal long LocalGgcQuicBadSumInjectedCountForTest => Interlocked.Read(ref _localGgcQuicBadSumInjectedCount);
        internal long QuicFakeInitialInjectedCountForTest => Interlocked.Read(ref _quicFakeInitialInjectedCount);
        internal int QuicAliveGgcSlash24CountForTest => _quicAliveGgcSlash24s.Count;
        internal int QuicBlockedGgcSlash24CountForTest => _quicBlockedGgcSlash24s.Count;
        internal int KnownGgcQuicSlash24CountForTest => _knownGgcQuicSlash24s.Count;
        internal int TrueMultiSegPqFlowCountForTest => _trueMultiSegPqFlows.Count;
        internal long ZeroCopyBulkPassthroughPacketsForTest => Interlocked.Read(ref _zeroCopyBulkPassthroughPackets);
        internal long TgDeadDcFastFailsCountForTest => Interlocked.Read(ref _tgDeadDcFastFailsCount);
        internal int LastFastFailRstLenForTest => Volatile.Read(ref _lastFastFailRstLenForTest);
        internal int TelegramNatEntryCountForTest => _telegramNatTable.Count;

        internal void SeedTelegramNatEntryForTest(ushort clientPort, uint origDstIp, ushort origDstPort, long lastActivityTicks)
        {
            _telegramNatTable[new TelegramNatKey(clientPort, origDstIp)] = new TelegramNatEntry
            {
                OrigSrcIp = 0xC0A80002u,
                OrigDstIp = origDstIp,
                OrigDstPort = origDstPort,
                LastActivityTicks = lastActivityTicks > 0 ? lastActivityTicks : CurrentUtcTicks(),
                FinSeenTicks = 0
            };
        }

        internal bool ContainsTelegramNatEntryForTest(ushort clientPort, uint origDstIp)
        {
            return _telegramNatTable.ContainsKey(new TelegramNatKey(clientPort, origDstIp));
        }

        internal void MarkSynAliveForTest(uint ipv4HostOrder, long nowTicks)
        {
            if (ipv4HostOrder == 0u) return;
            long ts = nowTicks > 0 ? nowTicks : CurrentUtcTicks();
            _synAckAliveIps.Put(IpAddrKey.FromIPv4(ipv4HostOrder), ts + TimeSpan.FromMinutes(30).Ticks, ts);
        }

        private long CurrentUtcTicks()
        {
            Func<long> hook = UtcNowTicksOverrideForTest;
            return hook != null ? hook() : DateTime.UtcNow.Ticks;
        }

        private readonly ConcurrentDictionary<TelegramNatKey, TelegramNatEntry> _telegramNatTable = new ConcurrentDictionary<TelegramNatKey, TelegramNatEntry>();
        private readonly IpLruTable<long> _synAckAliveIps = new IpLruTable<long>(4096);
        private long _lastVoiceFlowPruneTicks;
        private long _lastGameUdpPruneTicks;
        private long _lastMultiSegPruneTicks;
        private long _lastUnknownHelloPruneTicks;
        private long _lastDiscordIpSyncTicks;
        private long _lastSyncedDiscordVersion;
        private long _lastDiscordActivityTicks;
        private int _discordCacheSyncCountForTest;
        private int _gameUdpPunchedFlowCount;
        private int _autoLearnedDpiCount;
        private long _serverHelloLockedCount;
        private long _strategyRotationsCount;
        private long _quicFastFallbacksCount;
        private long _voiceSilentRepunchCount;
        private long _universalUdpEscalations;
        private int _lastEvaluatedStrategy;
        private readonly object _networkChangeLock = new object();
        private Timer _networkChangeTimer;
        private Timer _reaperTimer;
        private int _networkEventsSubscribed;
        private string _lastNetworkFingerprint;
        private string _lastStableIpv4GatewayKey = "";

        public int AutoLearnedDpiCount => Volatile.Read(ref _autoLearnedDpiCount);
        public long SelfHealCount => Interlocked.Read(ref _selfHealCount);
        public long ServerHelloLockedCount => Interlocked.Read(ref _serverHelloLockedCount);
        public long GgcRaceWins => 0;
        public long GgcSilenceAborts => 0;
        public int QuicAliveGgcSubnetCount => _quicAliveGgcSlash24s.Count;
        public long StrategyRotationsCount => Interlocked.Read(ref _strategyRotationsCount);
        public long QuicFastFallbacksCount => Interlocked.Read(ref _quicFastFallbacksCount);
        public long VoiceSilentRepunchCount => Interlocked.Read(ref _voiceSilentRepunchCount);
        public long UniversalUdpEscalations => Interlocked.Read(ref _universalUdpEscalations);

        // Exclusive per-worker-thread reusable buffers (zero cross-thread sharing, zero per-packet GC allocs)
        private readonly ThreadBufferPool _mainPool = new ThreadBufferPool(40, 2048);
        private readonly byte[] _mainBatchBuf = new byte[65536];
        private readonly WinDivertAddress[] _mainBatchAddrs = new WinDivertAddress[48];
        private readonly byte[] _mainScratchPkt = new byte[2048];
        private readonly byte[] _mainQuicIcmpScratch = new byte[512];
        private readonly byte[] _mainQuicBatchBuf = new byte[1024];
        private readonly WinDivertAddress[] _mainQuicBatchAddrs = new WinDivertAddress[2];
        private ProcessPriorityClass _savedProcessPriority = ProcessPriorityClass.Normal;
        private bool _elevatedProcessPriority;

        private readonly ThreadBufferPool _tgPool = new ThreadBufferPool(96, 2048);
        private readonly byte[] _tgBatchBuf = new byte[163840];
        private readonly WinDivertAddress[] _tgBatchAddrs = new WinDivertAddress[96];
        private readonly byte[] _tgScratchSynAck = new byte[128];
        private readonly byte[] _tgScratchRst = new byte[128];
        private readonly byte[] _tgFailFastBatchBuf = new byte[256];
        private readonly WinDivertAddress[] _tgFailFastBatchAddrs = new WinDivertAddress[2];
        private readonly byte[] _tgScratchIcmp6 = new byte[256];

        public static List<byte[]> BuildVoiceDecoyBurstForTest(byte[] origBuf, int origLen, in ParsedPacket pkt)
        {
            var list = new List<byte[]>(VoiceDecoyTtls.Length + 2);
            if (origBuf == null || origLen < pkt.IpHdrLength + 8) return list;

            for (int r = 0; r < VoiceDecoyTtls.Length; r++)
            {
                byte[] decoy = PolymorphicStealthCodec.BuildPolymorphicVoiceUdpDecoy();
                list.Add(PacketDesyncCodec.BuildUdpPacketFromOriginal(
                    origBuf, pkt, decoy, VoiceDecoyTtls[r], r + 1, false));
            }

            byte fullTtl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            for (int r = 0; r < 2; r++)
            {
                byte[] decoy = PolymorphicStealthCodec.BuildPolymorphicVoiceUdpDecoy();
                list.Add(PacketDesyncCodec.BuildUdpPacketFromOriginal(
                    origBuf, pkt, decoy, fullTtl, VoiceDecoyTtls.Length + r + 1, true));
            }
            return list;
        }

        public static AutoTtlLruCache CreateAutoTtlCacheForTest(int capacity = 4096) => new AutoTtlLruCache(capacity);

        public static byte[] GetVoiceDecoyTtlsForTest() => (byte[])VoiceDecoyTtls.Clone();

        public static byte[] GetVoiceDecoyPayloadForTest() => PolymorphicStealthCodec.BuildPolymorphicVoiceUdpDecoy();

        public static bool ShouldEmitVoiceDecoy(
            ref int handshakeCount,
            ref long windowStartTicks,
            ref long lastBurstTicks,
            bool isDiscordDisc,
            bool isKnownDiscordIp,
            long nowTicks)
        {
            if (!isDiscordDisc && !isKnownDiscordIp)
                return false;

            if (windowStartTicks == 0 ||
                nowTicks - windowStartTicks >= TimeSpan.FromSeconds(VoiceFlowWindowResetSeconds).Ticks)
            {
                windowStartTicks = nowTicks;
                handshakeCount = 0;
            }

            if (lastBurstTicks != 0 &&
                nowTicks - lastBurstTicks < TimeSpan.FromMilliseconds(VoiceFlowDiscoveryCooldownMs).Ticks)
            {
                return false;
            }

            int count = ++handshakeCount;
            if (isDiscordDisc || count <= VoiceFlowMaxBurstsPerWindow)
            {
                lastBurstTicks = nowTicks;
                return true;
            }
            return false;
        }

        public static bool IsExcludedDoHIpv4(uint ipHostOrder) => false;

        public static bool IsExcludedDoHIpv6(ulong hi, ulong lo) => false;

        public bool IsRunning => _running;
        public KernelBypassMode Mode
        {
            get => _mode;
            set => _mode = value;
        }
        public bool TelegramNatEnabled
        {
            get => _telegramNatEnabled;
            set => _telegramNatEnabled = value;
        }

        public event Action<string> OnLogEvent;

        public WinDivertEngine()
        {
            _tgBridge.OnLogEvent += delegate(string msg)
            {
                Action<string> handler = OnLogEvent;
                if (handler != null)
                {
                    try { handler(msg); } catch { }
                }
            };
            _tgBridge.LookupOrigDstPort = delegate(uint origDstIp, ushort clientPort)
            {
                TelegramNatEntry e;
                return _telegramNatTable.TryGetValue(new TelegramNatKey(clientPort, origDstIp), out e) ? e.OrigDstPort : (ushort)0;
            };
            _ggcBridge.OnLogEvent += delegate(string msg)
            {
                Action<string> handler = OnLogEvent;
                if (handler != null)
                {
                    try { handler(msg); } catch { }
                }
            };
            _ggcBridge.OnRaceWonForIpv4 = delegate(uint dstIpHostOrder)
            {
                RefreshPromotedGgcSubnetTtl(dstIpHostOrder);
            };
            _ggcBridge.IsWatchdogOnlyIpv4 = delegate(uint dstIpHostOrder)
            {
                return IsGgcWatchdogOnlyIpv4(dstIpHostOrder, CurrentUtcTicks());
            };
            _ggcBridge.IsDegradedFastRstIpv4 = delegate(uint dstIpHostOrder)
            {
                return IsGgcDegradedFastRstIpv4(dstIpHostOrder, CurrentUtcTicks());
            };
            _ggcBridge.OnSilenceAbortForIpv4 = delegate(uint dstIpHostOrder)
            {
                RecordGgcSilenceAbortForIpv4(dstIpHostOrder, CurrentUtcTicks());
            };
            _ggcBridge.OnHealthyReplyForIpv4 = delegate(uint dstIpHostOrder)
            {
                RecordGgcHealthyReplyForIpv4(dstIpHostOrder, CurrentUtcTicks());
            };
        }

        public int TelegramBridgePort => _tgBridge.Port;
        public int GgcRaceBridgePort => _ggcBridge.IsRunning ? _ggcBridge.Port : 0;

        public static string BuildTelegramCaptureFilter(int bridgePort)
        {
            if (bridgePort <= 0 || bridgePort == TelegramTransparentBridge.DefaultTransparentPort)
            {
                return TelegramCaptureFilter;
            }
            return TelegramCaptureFilter.Replace("tcp.SrcPort == 10810", "tcp.SrcPort == " + bridgePort);
        }

        public static string BuildGgcRaceCaptureFilter(int bridgePort)
        {
            if (bridgePort <= 0 || bridgePort == GgcRaceBridge.DefaultPort)
            {
                return GgcRaceCaptureFilter;
            }
            return GgcRaceCaptureFilter.Replace("tcp.SrcPort == 10815", "tcp.SrcPort == " + bridgePort);
        }

        internal static string BuildDynamicGgcRaceCaptureFilter(int bridgePort, uint[] promotedSlash24Prefixes)
        {
            int port = bridgePort > 0 ? bridgePort : GgcRaceBridge.DefaultPort;
            if (promotedSlash24Prefixes == null || promotedSlash24Prefixes.Length == 0)
            {
                return "!loopback and !impostor and !fragment and outbound and ip and tcp and tcp.SrcPort == " + port;
            }
            int count = Math.Min(promotedSlash24Prefixes.Length, MaxPromotedGgcSlash24Subnets);
            var sb = new System.Text.StringBuilder(160 + count * 64);
            sb.Append("!loopback and !impostor and !fragment and outbound and ip and tcp and ((ip.TTL != 117 and tcp.DstPort == 443 and (");
            for (int i = 0; i < count; i++)
            {
                if (i > 0) sb.Append(" or ");
                uint baseIp = promotedSlash24Prefixes[i] & 0xFFFFFF00u;
                uint endIp = baseIp | 0x000000FFu;
                sb.Append("(ip.DstAddr >= ");
                AppendIpv4Dotted(sb, baseIp);
                sb.Append(" and ip.DstAddr <= ");
                AppendIpv4Dotted(sb, endIp);
                sb.Append(")");
            }
            sb.Append(")) or tcp.SrcPort == ");
            sb.Append(port);
            sb.Append(")");
            return sb.ToString();
        }

        private static void AppendIpv4Dotted(System.Text.StringBuilder sb, uint ipHostOrder)
        {
            sb.Append((ipHostOrder >> 24) & 0xFFu);
            sb.Append('.');
            sb.Append((ipHostOrder >> 16) & 0xFFu);
            sb.Append('.');
            sb.Append((ipHostOrder >> 8) & 0xFFu);
            sb.Append('.');
            sb.Append(ipHostOrder & 0xFFu);
        }

        public static bool ValidateFilterSyntax(out string error)
        {
            error = null;
            string activeDir;
            if (!WinDivertNative.EnsureNativeLoaded(out activeDir, out error))
            {
                return false;
            }

            if (!CompileSingleFilter(MainCaptureFilter, "MainDataFilter", out error))
                return false;
            if (!CompileSingleFilter(CompactFallbackFilter, "CompactFallbackFilter", out error))
                return false;
            if (!CompileSingleFilter(TelegramCaptureFilter, "TelegramNatFilter", out error))
                return false;
            if (!CompileSingleFilter(GgcRaceCaptureFilter, "GgcRaceNatFilter", out error))
                return false;
            if (!CompileSingleFilter(DnsRescueFilter, "DnsRescueFilter", out error))
                return false;
            return true;
        }

        private static bool CompileSingleFilter(string filter, string label, out string error)
        {
            error = null;
            IntPtr errPtr;
            uint errPos;
            bool ok = WinDivertNative.WinDivertHelperCompileFilter(
                filter, (int)WinDivertLayer.Network, IntPtr.Zero, 0, out errPtr, out errPos);
            if (!ok)
            {
                string msg = errPtr != IntPtr.Zero ? Marshal.PtrToStringAnsi(errPtr) : "Invalid WinDivert filter";
                error = label + ": " + msg + " at pos " + errPos;
                return false;
            }
            return true;
        }

        public bool Start(KernelBypassMode mode, out string error)
        {
            error = null;
            if (_running)
            {
                _mode = mode;
                return true;
            }

            if (WinDivertNative.IsWindowsArm64())
            {
                error = "Windows ARM64 не поддерживает x64 драйвер WinDivert64.sys (авто-переключение на Universal PAC)";
                return false;
            }

            if (!WinDivertNative.IsAdministrator())
            {
                error = "Требуются права администратора для загрузки драйвера WinDivert64.sys.";
                return false;
            }

            // Pre-flight check: do NOT attempt WinDivertOpen when a running kernel AC driver is active.
            string activeAc;
            if (IsActiveGameAntiCheatBlockingWinDivert(out activeAc))
            {
                error = "WinDivertOpen (Data) error " + FwpErrorInUse + " (" + DescribeWin32Error(FwpErrorInUse) + " [активен: " + activeAc + "])";
                Program.AppendStartupLog(error);
                return false;
            }

            string activeDir;
            if (!WinDivertNative.EnsureNativeLoaded(out activeDir, out error))
            {
                Program.AppendStartupLog("EnsureNativeLoaded failed: " + error);
                return false;
            }
            _activeNativeDir = activeDir;

            try
            {
                int curW, curIo;
                ThreadPool.GetMinThreads(out curW, out curIo);
                int minWorkers = Math.Max(128, Environment.ProcessorCount * 12);
                ThreadPool.SetMinThreads(Math.Max(curW, minWorkers), Math.Max(curIo, minWorkers));
            }
            catch { }

            try
            {
                using (var proc = Process.GetCurrentProcess())
                {
                    ProcessPriorityClass curPrio = proc.PriorityClass;
                    if (curPrio != ProcessPriorityClass.AboveNormal && curPrio != ProcessPriorityClass.High && curPrio != ProcessPriorityClass.RealTime)
                    {
                        _savedProcessPriority = curPrio;
                        proc.PriorityClass = ProcessPriorityClass.AboveNormal;
                        _elevatedProcessPriority = true;
                    }
                }
            }
            catch { }
            NetworkAccelerator.ApplyProcessAntiThrottle();
            NetworkAccelerator.SyncTimerResolutionForActiveGameOrVoice();

            bool wasServiceRunningBefore = IsServiceRunning("WinDivert");
            TryRepairStaleWinDivertService(activeDir);
            bool runningAfterRepair = IsServiceRunning("WinDivert");
            DohResolver.SeedIpv6ConnectivityFast();

            bool tgBridgeOk = _tgBridge.Start(TelegramTransparentBridge.DefaultTransparentPort);
            int activeTgPort = _tgBridge.Port;
            if (tgBridgeOk)
            {
                EnsureTelegramBridgeFirewallRule(activeTgPort);
            }

            IntPtr hData, hTg;
            if (!TryOpenWinDivertHandles(activeTgPort, runningAfterRepair, out hData, out hTg, out error))
            {
                _tgBridge.Stop();
                return false;
            }

            ConfigureHandleQueues(hData, KernelQueueLength, KernelQueueTimeMs, KernelQueueSizeBytes);
            ConfigureHandleQueues(hTg, 4096, KernelQueueTimeMs, 4194304);

            IntPtr hDns = IntPtr.Zero;
            string dnsOpenErr;
            if (TryOpenDnsRescueHandle(out hDns, out dnsOpenErr))
            {
                ConfigureHandleQueues(hDns, DnsQueueLength, DnsQueueTimeMs, DnsQueueSizeBytes);
            }
            else
            {
                hDns = IntPtr.Zero;
                Log("Предупреждение: Handle 3 (Reactive DNS Rescue) не открыт (" + dnsOpenErr + ") — Main+TG продолжат работу.");
            }

            // v5.2.0: Pure-L4 Zero-Subnet engine — Handle 4 / GgcRaceBridge (:10815) retired completely from runtime
            // (zero /24 NAT hijacking, zero watchdog RSTs, zero background-tab eviction).
            IntPtr hGgc = IntPtr.Zero;
            Interlocked.Exchange(ref _dnsRescueFirstLogEmitted, 0);
            Interlocked.Exchange(ref _lastHttp443InterceptLogTicks, 0);
            Interlocked.Exchange(ref _lastTlsFatalAlertLogTicks, 0);
            ClearAllGgcPromotionState();
            SeedQuicAliveGgcSlash24sFromPersistence(CurrentUtcTicks());
            RefreshActiveOsDnsServersSnapshot();

            _weLoadedWinDivert = !wasServiceRunningBefore;
            _mainFatalExit = false;
            _tgFatalExit = false;
            _ggcFatalExit = false;
            _dnsFatalExit = false;
            _mainNeedsSelfHeal = false;
            _tgNeedsSelfHeal = false;
            _ggcNeedsSelfHeal = false;
            _dnsNeedsSelfHeal = false;
            _consecutiveSelfHealFails = 0;
            Interlocked.Exchange(ref _mainProcStartTicks, 0);
            Interlocked.Exchange(ref _tgProcStartTicks, 0);
            Interlocked.Exchange(ref _ggcProcStartTicks, 0);
            Interlocked.Exchange(ref _dnsProcStartTicks, 0);
            Interlocked.Exchange(ref _antiCheatHandoffNotified, 0);
            _mode = mode;
            lock (_mainHandleLock)
            {
                _handle = hData;
            }
            _tgHandle = hTg;
            _ggcHandle = hGgc;
            lock (_dnsSendLock)
            {
                _dnsHandle = hDns;
            }
            Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
            Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
            NetworkAccelerator.RefreshActiveMtu();
            NetworkAccelerator.InvalidateVpnCache();
            RefreshVpnSymbiosisIfNeeded(true);
            PolymorphicStealthCodec.WarmPrebuiltRingsAsync();
            _lastNetworkFingerprint = DohResolver.GetActiveNetworkFingerprint();
            _lastStableIpv4GatewayKey = BuildStableIpv4GatewayKey();
            GameBypassAutoTriggered = IspGameThrottlingDetected;
            CancellationTokenSource freshStopCts = new CancellationTokenSource();
            CancellationTokenSource prevStopCts = Interlocked.Exchange(ref _stopCts, freshStopCts);
            if (prevStopCts != null)
            {
                try { prevStopCts.Cancel(); } catch { }
                try { prevStopCts.Dispose(); } catch { }
            }
            _running = true;
            if (Interlocked.CompareExchange(ref _instanceCountedRunning, 1, 0) == 0)
            {
                Interlocked.Increment(ref _activeInstanceCount);
            }
            SubscribeNetworkEvents();
            try { _reaperTimer?.Dispose(); } catch { }
            _reaperTimer = new Timer(_ => RunBackgroundReaper(), null, 30000, 30000);

            StartOrRestartWorkers();

            _supervisorThread = new Thread(SupervisorLoop)
            {
                IsBackground = true,
                Priority = ThreadPriority.Normal,
                Name = "NetPulse-WinDivert-Supervisor"
            };
            _supervisorThread.Start();

            Log("NetPulse v" + NetPulseBuild.ShortVersion + " активен (Phantom-Shift V5.2.0 · Adaptive H3 [alive:" +
                _quicAliveGgcSlash24s.Count + "] · Локальный DNS · TG WSS)");
            return true;
        }

        private bool TryOpenMainDataHandle(bool runningAfterRepair, out IntPtr hData, out string error)
        {
            hData = IntPtr.Zero;
            error = null;
            int openErr = 0;
            string preDetectedBlockers = null;
            hData = WinDivertNative.WinDivertOpen(MainCaptureFilter, (int)WinDivertLayer.Network, 0, 0);
            if (hData == IntPtr.Zero || hData == WinDivertNative.InvalidHandleValue)
            {
                openErr = Marshal.GetLastWin32Error();
                Program.AppendStartupLog("WinDivertOpen(MainCaptureFilter) failed: win32=" + openErr + " (0x" + openErr.ToString("X8") + ")");

                if (openErr == FwpErrorInUse)
                {
                    preDetectedBlockers = DetectBlockingAntiCheats();
                }

                if (!runningAfterRepair && IsServiceRunning("WinDivert"))
                {
                    TryStopDeleteAndWaitService("WinDivert");
                }

                if ((openErr == FwpErrorInUse && string.IsNullOrEmpty(preDetectedBlockers)) ||
                    openErr == 1058 || openErr == 1072)
                {
                    Log("WinDivert занят/завис (" + openErr + "), выполняю очистку службы и повторную попытку...");
                    TryStopDeleteAndWaitService("WinDivert");
                    Thread.Sleep(350);
                    hData = WinDivertNative.WinDivertOpen(MainCaptureFilter, (int)WinDivertLayer.Network, 0, 0);
                    if (hData == IntPtr.Zero || hData == WinDivertNative.InvalidHandleValue)
                    {
                        openErr = Marshal.GetLastWin32Error();
                        Program.AppendStartupLog("WinDivertOpen(MainCaptureFilter) retry failed: win32=" + openErr + " (0x" + openErr.ToString("X8") + ")");
                        if (!runningAfterRepair && IsServiceRunning("WinDivert"))
                        {
                            TryStopDeleteAndWaitService("WinDivert");
                        }
                    }
                }

                if ((hData == IntPtr.Zero || hData == WinDivertNative.InvalidHandleValue) && openErr == 87)
                {
                    Log("Основной фильтр отклонён (" + openErr + "), пробую компактный fallback-фильтр WinDivert...");
                    hData = WinDivertNative.WinDivertOpen(CompactFallbackFilter, (int)WinDivertLayer.Network, 0, 0);
                    if (hData == IntPtr.Zero || hData == WinDivertNative.InvalidHandleValue)
                    {
                        openErr = Marshal.GetLastWin32Error();
                        Program.AppendStartupLog("WinDivertOpen(CompactFallbackFilter) failed: win32=" + openErr);
                        if (!runningAfterRepair && IsServiceRunning("WinDivert"))
                        {
                            TryStopDeleteAndWaitService("WinDivert");
                        }
                    }
                }
            }

            if (hData == IntPtr.Zero || hData == WinDivertNative.InvalidHandleValue)
            {
                if (!runningAfterRepair && IsServiceRunning("WinDivert"))
                {
                    TryStopDeleteAndWaitService("WinDivert");
                }
                string errDesc = string.IsNullOrEmpty(preDetectedBlockers)
                    ? DescribeWin32ErrorWithBlockers(openErr)
                    : (DescribeWin32Error(openErr) + " [активен: " + preDetectedBlockers + "]");
                error = "WinDivertOpen (Data) error " + openErr + " (" + errDesc + ")";
                Program.AppendStartupLog(error);
                hData = IntPtr.Zero;
                return false;
            }
            return true;
        }

        private bool TryOpenTelegramHandle(int activeTgPort, out IntPtr hTg, out string error)
        {
            hTg = IntPtr.Zero;
            error = null;
            string activeTgFilter = BuildTelegramCaptureFilter(activeTgPort);
            hTg = WinDivertNative.WinDivertOpen(activeTgFilter, (int)WinDivertLayer.Network, 5, 0);
            if (hTg == IntPtr.Zero || hTg == WinDivertNative.InvalidHandleValue)
            {
                int tgErr = Marshal.GetLastWin32Error();
                hTg = IntPtr.Zero;
                error = "WinDivertOpen (TelegramNAT) error " + tgErr + " (" + DescribeWin32Error(tgErr) + ")";
                return false;
            }
            return true;
        }

        private bool TryOpenWinDivertHandles(int activeTgPort, bool runningAfterRepair,
            out IntPtr hData, out IntPtr hTg, out string error)
        {
            hData = IntPtr.Zero;
            hTg = IntPtr.Zero;
            if (!TryOpenMainDataHandle(runningAfterRepair, out hData, out error))
            {
                return false;
            }

            if (!TryOpenTelegramHandle(activeTgPort, out hTg, out error))
            {
                CloseHandle(hData);
                hData = IntPtr.Zero;
                if (!runningAfterRepair && IsServiceRunning("WinDivert"))
                {
                    TryStopDeleteAndWaitService("WinDivert");
                }
                return false;
            }

            return true;
        }

        private bool TryOpenGgcRaceHandle(int activeGgcPort, out IntPtr hGgc, out string error, short priority = 3)
        {
            hGgc = IntPtr.Zero;
            error = null;
            uint[] prefixes = SnapshotPromotedGgcSlash24Prefixes(CurrentUtcTicks());
            if (prefixes.Length == 0)
            {
                return false;
            }
            string activeGgcFilter = BuildDynamicGgcRaceCaptureFilter(activeGgcPort, prefixes);
            hGgc = WinDivertNative.WinDivertOpen(activeGgcFilter, (int)WinDivertLayer.Network, priority, 0);
            if (hGgc == IntPtr.Zero || hGgc == WinDivertNative.InvalidHandleValue)
            {
                int ggcErr = Marshal.GetLastWin32Error();
                hGgc = IntPtr.Zero;
                error = "WinDivertOpen (GgcRaceNAT) error " + ggcErr + " (" + DescribeWin32Error(ggcErr) + ")";
                return false;
            }
            return true;
        }

        private uint[] SnapshotPromotedGgcSlash24Prefixes(long nowTicks)
        {
            if (_ggcPromotedSlash24s.IsEmpty) return new uint[0];
            var list = new List<KeyValuePair<uint, long>>(MaxPromotedGgcSlash24Subnets);
            foreach (KeyValuePair<uint, long> kv in _ggcPromotedSlash24s)
            {
                if (kv.Value > nowTicks)
                {
                    list.Add(kv);
                }
            }
            if (list.Count == 0) return new uint[0];
            if (list.Count > MaxPromotedGgcSlash24Subnets)
            {
                list.Sort((a, b) => b.Value.CompareTo(a.Value));
            }
            int take = Math.Min(list.Count, MaxPromotedGgcSlash24Subnets);
            uint[] res = new uint[take];
            for (int i = 0; i < take; i++) res[i] = list[i].Key;
            Array.Sort(res);
            return res;
        }

        private void ScheduleEnsureOrSwapGgcHandle()
        {
            if (!_running || !_ggcBridge.IsRunning) return;
            Interlocked.Exchange(ref _ggcSwapDirty, 1);
            if (Interlocked.CompareExchange(ref _ggcSwapInFlight, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(_ => DrainGgcHandleSwaps());
        }

        private void DrainGgcHandleSwaps()
        {
            while (true)
            {
                try
                {
                    while (_running && _ggcBridge.IsRunning && Interlocked.Exchange(ref _ggcSwapDirty, 0) != 0)
                    {
                        EnsureOrSwapGgcHandleLocked();
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _ggcSwapInFlight, 0);
                }

                // Re-check dirty after clearing _ggcSwapInFlight (standard lock-free drain pattern!)
                if (!_running || !_ggcBridge.IsRunning || Volatile.Read(ref _ggcSwapDirty) == 0)
                    return;
                if (Interlocked.CompareExchange(ref _ggcSwapInFlight, 1, 0) != 0)
                    return;
            }
        }

        private void EnsureOrSwapGgcHandleLocked()
        {
            IntPtr detachedOldH = IntPtr.Zero;
            Thread detachedOldThread = null;
            lock (_ggcHandleSwapLock)
            {
                if (!_running || !_ggcBridge.IsRunning) return;
                uint[] prefixes = SnapshotPromotedGgcSlash24Prefixes(CurrentUtcTicks());
                if (prefixes.Length == 0) return;

                short nextPrio = _ggcHandleNextPriority;
                IntPtr newH;
                string openErr;
                if (!TryOpenGgcRaceHandle(_ggcBridge.Port, out newH, out openErr, nextPrio))
                {
                    Log("Предупреждение: не удалось открыть/обновить Handle 4 (GGC Race): " + openErr);
                    return;
                }
                ConfigureHandleQueues(newH, GgcQueueLength, KernelQueueTimeMs, GgcQueueSizeBytes);
                _ggcHandleNextPriority = (short)(nextPrio == 3 ? 4 : 3);

                IntPtr oldH = _ggcHandle;
                Thread oldThread = _ggcThread;
                _ggcHandle = newH;
                _ggcFatalExit = false;
                _ggcNeedsSelfHeal = false;
                Interlocked.Exchange(ref _ggcProcStartTicks, 0);

                // Zero-gap overlapping swap: start new handle loop BEFORE shutting down old handle!
                // Each GgcCaptureLoopForHandle owns its own local pool/batch buffers (zero cross-thread buffer sharing!).
                IntPtr capturedNewH = newH;
                Thread newThread = new Thread(() => GgcCaptureLoopForHandle(capturedNewH))
                {
                    IsBackground = true,
                    Priority = ThreadPriority.AboveNormal,
                    Name = "NetPulse-WinDivert-GGC"
                };
                _ggcThread = newThread;
                newThread.Start();

                if (oldH != IntPtr.Zero && oldH != WinDivertNative.InvalidHandleValue)
                {
                    ShutdownHandleRecvOnly(oldH);
                    _drainingGgcHandles[oldH] = oldThread;
                    detachedOldH = oldH;
                    detachedOldThread = oldThread;
                }
            }

            // Detached non-blocking cleanup outside _ggcHandleSwapLock (<5ms swap latency instead of blocking 500ms);
            // Stop() -> CloseGgcHandleLocked() synchronously drains any entry still in _drainingGgcHandles.
            if (detachedOldH != IntPtr.Zero)
            {
                IntPtr hToClose = detachedOldH;
                Thread tToJoin = detachedOldThread;
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try
                    {
                        if (tToJoin != null && tToJoin.IsAlive)
                        {
                            try { tToJoin.Join(500); } catch { }
                        }
                    }
                    finally
                    {
                        Thread ignored;
                        if (_drainingGgcHandles.TryRemove(hToClose, out ignored))
                        {
                            CloseHandle(hToClose);
                        }
                    }
                });
            }
        }

        private void CloseGgcHandleLocked()
        {
            lock (_ggcHandleSwapLock)
            {
                IntPtr oldH = Interlocked.Exchange(ref _ggcHandle, IntPtr.Zero);
                Thread oldThread = _ggcThread;
                _ggcThread = null;
                if (oldH != IntPtr.Zero && oldH != WinDivertNative.InvalidHandleValue)
                {
                    ShutdownHandleRecvOnly(oldH);
                    if (oldThread != null && oldThread.IsAlive)
                    {
                        try { oldThread.Join(500); } catch { }
                    }
                    CloseHandle(oldH);
                }

                // Synchronously drain and close any detached swap handles so WinDivert unload NEVER leaks an open handle!
                foreach (KeyValuePair<IntPtr, Thread> kv in _drainingGgcHandles)
                {
                    Thread drainingThread;
                    if (_drainingGgcHandles.TryRemove(kv.Key, out drainingThread))
                    {
                        ShutdownHandleRecvOnly(kv.Key);
                        if (drainingThread != null && drainingThread.IsAlive)
                        {
                            try { drainingThread.Join(500); } catch { }
                        }
                        CloseHandle(kv.Key);
                    }
                }
            }
        }

        private bool TryOpenDnsRescueHandle(out IntPtr hDns, out string error)
        {
            hDns = IntPtr.Zero;
            error = null;
            hDns = WinDivertNative.WinDivertOpen(DnsRescueFilter, (int)WinDivertLayer.Network, 10, 0);
            if (hDns == IntPtr.Zero || hDns == WinDivertNative.InvalidHandleValue)
            {
                int dnsErr = Marshal.GetLastWin32Error();
                hDns = IntPtr.Zero;
                error = "WinDivertOpen (DnsRescue) error " + dnsErr + " (" + DescribeWin32Error(dnsErr) + ")";
                return false;
            }
            return true;
        }

        private void StartOrRestartWorkers(bool startMain = true, bool startTg = true, bool startDns = true, bool startGgc = true)
        {
            if (startMain && (_workerThread == null || !_workerThread.IsAlive) &&
                _handle != IntPtr.Zero && _handle != WinDivertNative.InvalidHandleValue)
            {
                _workerThread = new Thread(PacketCaptureLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.AboveNormal,
                    Name = "NetPulse-WinDivert-Data"
                };
                _workerThread.Start();
            }

            if (startTg && (_tgThread == null || !_tgThread.IsAlive) &&
                _tgHandle != IntPtr.Zero && _tgHandle != WinDivertNative.InvalidHandleValue)
            {
                _tgThread = new Thread(TelegramCaptureLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.AboveNormal,
                    Name = "NetPulse-WinDivert-TG"
                };
                _tgThread.Start();
            }

            if (startGgc && (_ggcThread == null || !_ggcThread.IsAlive) &&
                _ggcHandle != IntPtr.Zero && _ggcHandle != WinDivertNative.InvalidHandleValue)
            {
                IntPtr curGgc = _ggcHandle;
                _ggcThread = new Thread(() => GgcCaptureLoopForHandle(curGgc))
                {
                    IsBackground = true,
                    Priority = ThreadPriority.AboveNormal,
                    Name = "NetPulse-WinDivert-GGC"
                };
                _ggcThread.Start();
            }

            IntPtr curDns;
            lock (_dnsSendLock) { curDns = _dnsHandle; }
            if (startDns && (_dnsThread == null || !_dnsThread.IsAlive) &&
                curDns != IntPtr.Zero && curDns != WinDivertNative.InvalidHandleValue)
            {
                _dnsThread = new Thread(DnsCaptureLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.AboveNormal,
                    Name = "NetPulse-WinDivert-DNS"
                };
                _dnsThread.Start();
            }
        }

        internal bool EvaluateWatchdogSelfHealForTest(
            bool workerAlive, bool fatalExit, int errStreak, bool acBlocking, Func<bool> mockReopenFn)
        {
            if (!_running || acBlocking) return false;
            bool needHeal = !workerAlive || fatalExit || errStreak >= 64;
            if (!needHeal || mockReopenFn == null) return false;
            long nowTicks = DateTime.UtcNow.Ticks;
            int backoffMs = Math.Min(30000, 2000 << Math.Min(4, _consecutiveSelfHealFails));
            long last = Interlocked.Read(ref _lastSelfHealTicks);
            if (last > 0 && (nowTicks - last) < TimeSpan.FromMilliseconds(backoffMs).Ticks)
                return false;

            Interlocked.Exchange(ref _lastSelfHealTicks, nowTicks);
            bool ok = mockReopenFn();
            if (ok)
            {
                _consecutiveSelfHealFails = 0;
                _mainFatalExit = false;
                _tgFatalExit = false;
                _dnsFatalExit = false;
                _mainNeedsSelfHeal = false;
                _tgNeedsSelfHeal = false;
                _dnsNeedsSelfHeal = false;
                Interlocked.Increment(ref _selfHealCount);
                Interlocked.Increment(ref _globalSelfHealCount);
                return true;
            }
            _consecutiveSelfHealFails++;
            return false;
        }

        private void PerformWatchdogSelfHeal(string reason, bool healMain, bool healTg, bool healDns = false, bool healGgc = false)
        {
            if (!_running || (!healMain && !healTg && !healDns && !healGgc) || Interlocked.CompareExchange(ref _selfHealInFlight, 1, 0) != 0)
                return;
            try
            {
                long nowTicks = DateTime.UtcNow.Ticks;
                int backoffMs = Math.Min(30000, 2000 << Math.Min(4, _consecutiveSelfHealFails));
                long prevTicks = Interlocked.Read(ref _lastSelfHealTicks);
                if (prevTicks > 0 && (nowTicks - prevTicks) < TimeSpan.FromMilliseconds(backoffMs).Ticks)
                    return;

                if (IsActiveGameAntiCheatBlockingWinDivert(out string activeAc))
                {
                    Log("Watchdog: активен античит (" + activeAc + "), отмена переоткрытия драйвера.");
                    _mainFatalExit = true;
                    _tgFatalExit = true;
                    _ggcFatalExit = true;
                    _dnsFatalExit = true;
                    return;
                }

                Interlocked.Exchange(ref _lastSelfHealTicks, nowTicks);

                IntPtr oldData = IntPtr.Zero;
                if (healMain)
                {
                    lock (_mainHandleLock)
                    {
                        oldData = _handle;
                        _handle = IntPtr.Zero;
                    }
                }
                IntPtr oldTg = healTg ? Interlocked.Exchange(ref _tgHandle, IntPtr.Zero) : IntPtr.Zero;
                IntPtr oldDns = IntPtr.Zero;
                if (healDns)
                {
                    lock (_dnsSendLock)
                    {
                        oldDns = _dnsHandle;
                        _dnsHandle = IntPtr.Zero;
                    }
                }

                if (healMain) ShutdownHandle(oldData);
                if (healTg) ShutdownHandle(oldTg);
                if (healGgc) CloseGgcHandleLocked();
                if (healDns) ShutdownHandle(oldDns);

                if (healMain && _workerThread != null) { try { _workerThread.Join(500); } catch { } }
                if (healTg && _tgThread != null) { try { _tgThread.Join(500); } catch { } }
                if (healDns && _dnsThread != null) { try { _dnsThread.Join(500); } catch { } }

                if (healMain && oldData != IntPtr.Zero && oldData != WinDivertNative.InvalidHandleValue)
                {
                    lock (_mainHandleLock)
                    {
                        CloseHandle(oldData);
                    }
                }
                if (healTg) CloseHandle(oldTg);
                if (healDns && oldDns != IntPtr.Zero && oldDns != WinDivertNative.InvalidHandleValue)
                {
                    lock (_dnsSendLock)
                    {
                        CloseHandle(oldDns);
                    }
                }

                if (!_running) return;

                if (healMain && healTg && !string.IsNullOrEmpty(_activeNativeDir))
                {
                    TryRepairStaleWinDivertService(_activeNativeDir);
                }

                int tgPort = _tgBridge.IsRunning ? _tgBridge.Port : TelegramTransparentBridge.DefaultTransparentPort;
                string err = null;
                IntPtr newData = IntPtr.Zero;
                IntPtr newTg = IntPtr.Zero;
                IntPtr newGgc = IntPtr.Zero;
                IntPtr newDns = IntPtr.Zero;

                if (healMain && healTg)
                {
                    if (!TryOpenWinDivertHandles(tgPort, IsServiceRunning("WinDivert"), out newData, out newTg, out err))
                    {
                        _consecutiveSelfHealFails++;
                        Log("Watchdog переоткрытие WinDivert не удалось (" + _consecutiveSelfHealFails + "): " + err);
                        return;
                    }
                }
                else if (healMain)
                {
                    if (!TryOpenMainDataHandle(IsServiceRunning("WinDivert"), out newData, out err))
                    {
                        _consecutiveSelfHealFails++;
                        Log("Watchdog переоткрытие Handle 1 (Data) не удалось (" + _consecutiveSelfHealFails + "): " + err);
                        return;
                    }
                }
                else if (healTg)
                {
                    if (!TryOpenTelegramHandle(tgPort, out newTg, out err))
                    {
                        _consecutiveSelfHealFails++;
                        Log("Watchdog переоткрытие Handle 2 (TG) не удалось (" + _consecutiveSelfHealFails + "): " + err);
                        return;
                    }
                }

                if (healDns)
                {
                    string dnsErr;
                    if (!TryOpenDnsRescueHandle(out newDns, out dnsErr))
                    {
                        newDns = IntPtr.Zero;
                        if (!healMain && !healTg && !healGgc)
                        {
                            _consecutiveSelfHealFails++;
                            Log("Watchdog переоткрытие Handle 3 (DNS Rescue) не удалось (" + _consecutiveSelfHealFails + "): " + dnsErr);
                            return;
                        }
                        Log("Предупреждение: Watchdog не смог переоткрыть Handle 3 (DNS Rescue): " + dnsErr);
                    }
                }

                if (healGgc)
                {
                    lock (_ggcHandleSwapLock)
                    {
                        _ggcNatTable.Clear();
                        if (_ggcBridge.IsRunning && !_ggcPromotedSlash24s.IsEmpty)
                        {
                            string ggcErr;
                            short prio = _ggcHandleNextPriority;
                            if (!TryOpenGgcRaceHandle(_ggcBridge.Port, out newGgc, out ggcErr, prio))
                            {
                                newGgc = IntPtr.Zero;
                                Log("Предупреждение: Watchdog не смог переоткрыть Handle 4 (GGC Race): " + ggcErr);
                            }
                            else
                            {
                                _ggcHandleNextPriority = (short)(prio == 3 ? 4 : 3);
                                ConfigureHandleQueues(newGgc, GgcQueueLength, KernelQueueTimeMs, GgcQueueSizeBytes);
                            }
                        }
                        _ggcHandle = newGgc;
                        _ggcFatalExit = false;
                        _ggcNeedsSelfHeal = false;
                        Interlocked.Exchange(ref _ggcProcStartTicks, 0);
                    }
                }

                if (healMain)
                {
                    ConfigureHandleQueues(newData, KernelQueueLength, KernelQueueTimeMs, KernelQueueSizeBytes);
                    lock (_mainHandleLock)
                    {
                        _handle = newData;
                    }
                    _mainFatalExit = false;
                    _mainNeedsSelfHeal = false;
                    Interlocked.Exchange(ref _mainProcStartTicks, 0);
                    _recentUnknownHellos.Clear();
                    DisarmEcmpDeadlineTimer();
                    _ecmpConsecutiveDeadlineByIp.Clear();
                    _cleanSplitAlertTrack.Clear();
                    _synSentTicksByFlow.Clear();
                    _lastClientHelloSeqByFlow.Clear();
                    _multiSegHelloEnds.Clear();
                    _trueMultiSegPqFlows.Clear();
                }

                if (healTg)
                {
                    ConfigureHandleQueues(newTg, 4096, KernelQueueTimeMs, 4194304);
                    _tgHandle = newTg;
                    _tgFatalExit = false;
                    _tgNeedsSelfHeal = false;
                    Interlocked.Exchange(ref _tgProcStartTicks, 0);
                }

                if (healDns)
                {
                    ClearPendingDnsQueries();
                    if (newDns != IntPtr.Zero)
                    {
                        ConfigureHandleQueues(newDns, DnsQueueLength, DnsQueueTimeMs, DnsQueueSizeBytes);
                    }
                    lock (_dnsSendLock)
                    {
                        _dnsHandle = newDns;
                    }
                    _dnsFatalExit = false;
                    _dnsNeedsSelfHeal = false;
                    Interlocked.Exchange(ref _dnsProcStartTicks, 0);
                }

                _consecutiveSelfHealFails = 0;
                if (_reaperTimer == null && _running)
                {
                    _reaperTimer = new Timer(_ => RunBackgroundReaper(), null, 30000, 30000);
                }

                long count = Interlocked.Increment(ref _selfHealCount);
                Interlocked.Increment(ref _globalSelfHealCount);
                NetworkAccelerator.ReassertProcessAntiThrottle(ensureHighPriority: true);
                StartOrRestartWorkers(healMain, healTg, healDns && newDns != IntPtr.Zero, healGgc && newGgc != IntPtr.Zero);
                var scopeParts = new List<string>(4);
                if (healMain) scopeParts.Add("Data");
                if (healTg) scopeParts.Add("TG");
                if (healGgc) scopeParts.Add("GGC");
                if (healDns) scopeParts.Add("DNS");
                string scope = string.Join("+", scopeParts.ToArray());
                Log("Watchdog самовосстановление (" + scope + "): переоткрыт WinDivert без разрыва остальных сессий (" + reason + ", #" + count + ")");
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _selfHealInFlight, 0);
            }
        }

        internal static bool IsAnyLoopProcessingStalled(long nowTicks, long mainProcStartTicks, long tgProcStartTicks, out string stalledLoopName)
        {
            return IsAnyLoopProcessingStalled(nowTicks, mainProcStartTicks, tgProcStartTicks, 0, out stalledLoopName);
        }

        internal static bool IsAnyLoopProcessingStalled(long nowTicks, long mainProcStartTicks, long tgProcStartTicks, long dnsProcStartTicks, out string stalledLoopName)
        {
            stalledLoopName = null;
            long limitTicks = TimeSpan.FromMilliseconds(WatchdogStallThresholdMs).Ticks;
            if (mainProcStartTicks > 0 && (nowTicks - mainProcStartTicks) >= limitTicks)
            {
                stalledLoopName = "MainCaptureLoop";
                return true;
            }
            if (tgProcStartTicks > 0 && (nowTicks - tgProcStartTicks) >= limitTicks)
            {
                stalledLoopName = "TelegramCaptureLoop";
                return true;
            }
            if (dnsProcStartTicks > 0 && (nowTicks - dnsProcStartTicks) >= limitTicks)
            {
                stalledLoopName = "DnsCaptureLoop";
                return true;
            }
            return false;
        }

        private void SupervisorLoop()
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
            int acCheckTick = 0;

            while (_running)
            {
                try
                {
                    Thread.Sleep(500);
                    if (!_running) break;
                    NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

                    // Lightweight 5.0s SCM kernel AC driver probe (<0.3ms):
                    // Triggers ONLY on running kernel AC drivers (never idle tray helper processes).
                    if ((++acCheckTick % 10) == 0)
                    {
                        string liveAc = DetectBlockingAntiCheatServicesFast();
                        if (!string.IsNullOrEmpty(liveAc))
                        {
                            if (Interlocked.CompareExchange(ref _antiCheatHandoffNotified, 1, 0) == 0)
                            {
                                Action<string> handoff = OnAntiCheatHandoffRequired;
                                if (handoff != null)
                                {
                                    string capturedAc = liveAc;
                                    ThreadPool.QueueUserWorkItem(_ => { try { handoff(capturedAc); } catch { } });
                                }
                            }
                            continue;
                        }
                    }

                    bool dataDead = _workerThread != null && !_workerThread.IsAlive;
                    bool tgDead = _tgThread != null && !_tgThread.IsAlive;
                    bool ggcActive = _ggcHandle != IntPtr.Zero && _ggcHandle != WinDivertNative.InvalidHandleValue;
                    bool ggcDead = ggcActive && _ggcThread != null && !_ggcThread.IsAlive;
                    bool dnsDead = _dnsThread != null && !_dnsThread.IsAlive;

                    long nowTicks = DateTime.UtcNow.Ticks;
                    long stallLimit = TimeSpan.FromMilliseconds(WatchdogStallThresholdMs).Ticks;
                    long mainStart = Interlocked.Read(ref _mainProcStartTicks);
                    long tgStart = Interlocked.Read(ref _tgProcStartTicks);
                    long ggcStart = ggcActive ? Interlocked.Read(ref _ggcProcStartTicks) : 0L;
                    long dnsStart = Interlocked.Read(ref _dnsProcStartTicks);
                    bool mainStalled = mainStart > 0 && (nowTicks - mainStart) >= stallLimit;
                    bool tgStalled = tgStart > 0 && (nowTicks - tgStart) >= stallLimit;
                    bool ggcStalled = ggcActive && ggcStart > 0 && (nowTicks - ggcStart) >= stallLimit;
                    bool dnsStalled = dnsStart > 0 && (nowTicks - dnsStart) >= stallLimit;

                    bool healMain = _mainFatalExit || _mainNeedsSelfHeal || mainStalled || (dataDead && tgDead);
                    bool healTg = _tgFatalExit || _tgNeedsSelfHeal || tgStalled || (dataDead && tgDead);
                    bool healGgc = ggcActive && (_ggcFatalExit || _ggcNeedsSelfHeal || ggcStalled);
                    bool healDns = _dnsFatalExit || _dnsNeedsSelfHeal || dnsStalled;

                    if (healMain || healTg || healGgc || healDns)
                    {
                        if (IsActiveGameAntiCheatBlockingWinDivert(out string blockingAc))
                        {
                            _mainFatalExit = true;
                            _tgFatalExit = true;
                            _ggcFatalExit = true;
                            _dnsFatalExit = true;
                            if (Interlocked.CompareExchange(ref _antiCheatHandoffNotified, 1, 0) == 0)
                            {
                                Action<string> handoff = OnAntiCheatHandoffRequired;
                                if (handoff != null)
                                {
                                    ThreadPool.QueueUserWorkItem(_ => { try { handoff(blockingAc); } catch { } });
                                }
                            }
                            break;
                        }
                        string reason = mainStalled
                            ? "зависание MainCaptureLoop"
                            : (tgStalled ? "зависание TelegramCaptureLoop"
                            : (ggcStalled ? "зависание GgcCaptureLoop"
                            : (dnsStalled ? "зависание DnsCaptureLoop"
                            : ((_mainFatalExit || _tgFatalExit || _ggcFatalExit || _dnsFatalExit) ? "сбой драйвера"
                            : ((_mainNeedsSelfHeal || _tgNeedsSelfHeal || _ggcNeedsSelfHeal || _dnsNeedsSelfHeal) ? "серия ошибок" : "остановка потоков")))));
                        PerformWatchdogSelfHeal(reason, healMain, healTg, healDns, healGgc);
                        continue;
                    }

                    if (dataDead && _handle != IntPtr.Zero && _handle != WinDivertNative.InvalidHandleValue)
                    {
                        Log("WinDivert Data worker stopped unexpectedly, restarting thread...");
                        StartOrRestartWorkers(startMain: true, startTg: false, startDns: false, startGgc: false);
                    }

                    if (tgDead && _tgHandle != IntPtr.Zero && _tgHandle != WinDivertNative.InvalidHandleValue)
                    {
                        Log("WinDivert TG worker stopped unexpectedly, restarting thread...");
                        StartOrRestartWorkers(startMain: false, startTg: true, startDns: false, startGgc: false);
                    }

                    if (ggcDead && _ggcHandle != IntPtr.Zero && _ggcHandle != WinDivertNative.InvalidHandleValue)
                    {
                        Log("WinDivert GGC worker stopped unexpectedly, restarting thread...");
                        StartOrRestartWorkers(startMain: false, startTg: false, startDns: false, startGgc: true);
                    }

                    IntPtr curDns;
                    lock (_dnsSendLock) { curDns = _dnsHandle; }
                    if (dnsDead && curDns != IntPtr.Zero && curDns != WinDivertNative.InvalidHandleValue)
                    {
                        Log("WinDivert DNS worker stopped unexpectedly, restarting thread...");
                        StartOrRestartWorkers(startMain: false, startTg: false, startDns: true, startGgc: false);
                    }
                }
                catch { }
            }
        }

        private static void ConfigureHandleQueues(IntPtr h, ulong qLen, ulong qTime, ulong qSize)
        {
            try
            {
                WinDivertNative.WinDivertSetParam(h, (int)WinDivertParam.QueueLength, qLen);
                WinDivertNative.WinDivertSetParam(h, (int)WinDivertParam.QueueTime, qTime);
                WinDivertNative.WinDivertSetParam(h, (int)WinDivertParam.QueueSize, qSize);
            }
            catch { }
        }

        private static void EnsureTelegramBridgeFirewallRule(int bridgePort)
        {
            EnsureBridgeFirewallRule(bridgePort, "NetPulse TG Bridge", TelegramTransparentBridge.DefaultTransparentPort);
        }

        private static void EnsureBridgeFirewallRule(int bridgePort, string baseRuleName, int defaultPort)
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                    Type ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
                    if (policyType == null || ruleType == null) return;

                    object policy = Activator.CreateInstance(policyType);
                    object rules = policyType.InvokeMember("Rules",
                        System.Reflection.BindingFlags.GetProperty, null, policy, null);
                    if (rules == null) return;

                    string ruleName = bridgePort == defaultPort
                        ? baseRuleName
                        : (baseRuleName + " " + bridgePort);

                    Type rulesType = rules.GetType();
                    try
                    {
                        object existing = rulesType.InvokeMember("Item",
                            System.Reflection.BindingFlags.InvokeMethod, null, rules, new object[] { ruleName });
                        if (existing != null) return;
                    }
                    catch { }

                    object rule = Activator.CreateInstance(ruleType);
                    ruleType.InvokeMember("Name", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { ruleName });
                    ruleType.InvokeMember("Protocol", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { 6 });
                    ruleType.InvokeMember("LocalPorts", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { bridgePort.ToString() });
                    ruleType.InvokeMember("Direction", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { 1 });
                    ruleType.InvokeMember("Action", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { 1 });
                    ruleType.InvokeMember("Profiles", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { int.MaxValue });
                    ruleType.InvokeMember("Enabled", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { true });
                    rulesType.InvokeMember("Add", System.Reflection.BindingFlags.InvokeMethod, null, rules, new object[] { rule });
                }
                catch { }
            });
        }

        public void Stop()
        {
            Stop(flushWindowsDnsCache: true);
        }

        public void Stop(bool flushWindowsDnsCache)
        {
            UnsubscribeNetworkEvents();
            try { if (_reaperTimer != null) _reaperTimer.Dispose(); } catch { }
            _reaperTimer = null;
            DisposeDnsSilentDropTimerAndClearPending();
            DisposeEcmpDeadlineTimer();
            FlushPendingLogsAndStopTimer();
            IntPtr dnsHandleSnapshot;
            lock (_dnsSendLock)
            {
                dnsHandleSnapshot = _dnsHandle;
            }
            if (!_running && _handle == IntPtr.Zero && _tgHandle == IntPtr.Zero && _ggcHandle == IntPtr.Zero && dnsHandleSnapshot == IntPtr.Zero)
            {
                try { _tgBridge.Stop(); } catch { }
                try { _ggcBridge.Stop(); } catch { }
                try { LocalAuthoritativeDns.ClearCaches(); } catch { }
                return;
            }
            _running = false;
            CancellationTokenSource stopCtsSnap = Volatile.Read(ref _stopCts);
            if (stopCtsSnap != null)
            {
                try { stopCtsSnap.Cancel(); } catch { }
            }
            try { _tgBridge.Stop(); } catch { }
            try { _ggcBridge.Stop(); } catch { }
            if (Interlocked.Exchange(ref _instanceCountedRunning, 0) == 1)
            {
                Interlocked.Decrement(ref _activeInstanceCount);
            }
            NetworkAccelerator.SyncTimerResolutionForActiveGameOrVoice();

            IntPtr oldMain;
            lock (_mainHandleLock)
            {
                oldMain = _handle;
                _handle = IntPtr.Zero;
            }
            IntPtr oldDns;
            lock (_dnsSendLock)
            {
                oldDns = _dnsHandle;
                _dnsHandle = IntPtr.Zero;
            }

            ShutdownHandle(oldMain);
            ShutdownHandle(_tgHandle);
            CloseGgcHandleLocked();
            ShutdownHandle(oldDns);

            if (_workerThread != null) { try { _workerThread.Join(1500); } catch { } }
            if (_tgThread != null) { try { _tgThread.Join(1500); } catch { } }
            if (_dnsThread != null) { try { _dnsThread.Join(1500); } catch { } }
            if (_supervisorThread != null) { try { _supervisorThread.Join(1000); } catch { } }

            try
            {
                using (var proc = Process.GetCurrentProcess())
                {
                    if (_elevatedProcessPriority || proc.PriorityClass == ProcessPriorityClass.High)
                    {
                        proc.PriorityClass = _elevatedProcessPriority ? _savedProcessPriority : ProcessPriorityClass.Normal;
                        _elevatedProcessPriority = false;
                    }
                }
            }
            catch { }
            if (!WintunHybridEngine.IsAnyInstanceRunning)
            {
                NetworkAccelerator.RestoreProcessAntiThrottle();
            }

            if (oldMain != IntPtr.Zero && oldMain != WinDivertNative.InvalidHandleValue)
            {
                lock (_mainHandleLock)
                {
                    CloseHandle(oldMain);
                }
            }
            CloseHandle(_tgHandle);
            CloseGgcHandleLocked();
            if (oldDns != IntPtr.Zero && oldDns != WinDivertNative.InvalidHandleValue)
            {
                lock (_dnsSendLock)
                {
                    CloseHandle(oldDns);
                }
            }
            _tgHandle = IntPtr.Zero;
            _ggcHandle = IntPtr.Zero;
            _ggcFatalExit = false;
            _ggcNeedsSelfHeal = false;
            Interlocked.Exchange(ref _ggcProcStartTicks, 0);
            ClearAllGgcPromotionState();
            _dnsFatalExit = false;
            _dnsNeedsSelfHeal = false;
            Interlocked.Exchange(ref _dnsProcStartTicks, 0);
            _inFlightDnsRescues.Clear();
            try { LocalAuthoritativeDns.ClearCaches(); } catch { }

            if (_weLoadedWinDivert)
            {
                _weLoadedWinDivert = false;
                for (int i = 0; i < 12 && IsServiceRunning("WinDivert"); i++)
                {
                    Thread.Sleep(40);
                }
                if (IsServiceRunning("WinDivert"))
                {
                    TryStopDeleteAndWaitService("WinDivert");
                }
                for (int i = 0; i < 24 && IsServiceRunning("WinDivert"); i++)
                {
                    Thread.Sleep(50);
                }
            }

            _autoTtlCache.Clear();
            _measuredHopsCache.Clear();
            _measuredRttMsCache.Clear();
            _synSentTicksByFlow.Clear();
            _discordVoiceIps.Clear();
            _antiCheatIps.Clear();
            _pureDomesticIps.Clear();
            _autoLearnedBlockedIps.Clear();
            _autoLearnedBlockedHosts.Clear();
            _cleanSplitOnlyIps.Clear();
            _cleanSplitOnlyHosts.Clear();
            _cleanSplitAlertTrack.Clear();
            _recentUnknownHellos.Clear();
            DisarmEcmpDeadlineTimer();
            _establishedTlsFlows.Clear();
            _ecmpRehashIpWindows.Clear();
            _ecmpRehashedFlows.Clear();
            _ecmpConsecutiveDeadlineByIp.Clear();
            _ggcHappyEyeballsIps.Clear();
            ClearAllGgcPromotionState();
            _knownGgcQuicSlash24s.Clear();
            _quicAliveGgcSlash24s.Clear();
            _quicBlockedGgcSlash24s.Clear();
            _quicProbeFailBySlash24.Clear();
            _localIspGgcIpv4s.Clear();
            _ggcNatTable.Clear();
            CloseGgcHandleLocked();
            RefreshActiveOsDnsServersSnapshot();
            _lastClientHelloSeqByFlow.Clear();
            _multiSegHelloEnds.Clear();
            _trueMultiSegPqFlows.Clear();
            _voiceFlowStates.Clear();
            _gameUdpHandshakeStates.Clear();
            _synAckAliveIps.Clear();
            Volatile.Write(ref _lastFastFailRstLenForTest, 0);
            Interlocked.Exchange(ref _ecmpRehashFastFailsCount, 0);
            Interlocked.Exchange(ref _ecmpActiveDeadlineFastFailsCount, 0);
            Interlocked.Exchange(ref _failedInboundInjections, 0);
            Interlocked.Exchange(ref _lastFailedInboundLogTicks, 0);
            Interlocked.Exchange(ref _lsoBatchFallbackCount, 0);
            Interlocked.Exchange(ref _tlsFatalAlertsObserved, 0);
            Interlocked.Exchange(ref _cleanSplitLearnedCount, 0);
            Interlocked.Exchange(ref _inboundHttpOn443DroppedCount, 0);
            Interlocked.Exchange(ref _localGgcQuicBadSumInjectedCount, 0);
            Interlocked.Exchange(ref _quicFakeInitialInjectedCount, 0);
            Interlocked.Exchange(ref _zeroCopyBulkPassthroughPackets, 0);
            Interlocked.Exchange(ref _tgDeadDcFastFailsCount, 0);
            _recentRstHostWindows.Clear();
            _ispGameThrottlingSetUtcTicks = 0;
            _telegramNatTable.Clear();
            GameBypassAutoTriggered = false;
            Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
            Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
            Interlocked.Exchange(ref _lastDiscordActivityTicks, 0);
            Interlocked.Exchange(ref _gameUdpPunchedFlowCount, 0);
            Interlocked.Exchange(ref _autoLearnedDpiCount, 0);
            Interlocked.Exchange(ref _serverHelloLockedCount, 0);
            Interlocked.Exchange(ref _strategyRotationsCount, 0);
            Interlocked.Exchange(ref _quicFastFallbacksCount, 0);
            Interlocked.Exchange(ref _voiceSilentRepunchCount, 0);
            Interlocked.Exchange(ref _universalUdpEscalations, 0);
            if (flushWindowsDnsCache)
            {
                DohResolver.FlushWindowsDnsCache();
            }
            Log(flushWindowsDnsCache
                ? "WinDivert остановлен, фильтры очищены."
                : "WinDivert остановлен для безопасного перехода на Wintun.");
        }

        private void SubscribeNetworkEvents()
        {
            if (Interlocked.CompareExchange(ref _networkEventsSubscribed, 1, 0) == 0)
            {
                try
                {
                    NetworkChange.NetworkAddressChanged += OnNetworkChangeEvent;
                    NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityEvent;
                    NetworkAccelerator.OnVpnSymbiosisChanged += OnVpnSymbiosisChangedCallback;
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
                try { NetworkAccelerator.OnVpnSymbiosisChanged -= OnVpnSymbiosisChangedCallback; } catch { }
                try { SystemPowerCoordinator.UnregisterResumeHandler(OnPowerResume); } catch { }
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
                NetworkAccelerator.RefreshActiveMtu();
                _autoTtlCache.Clear();
                _measuredHopsCache.Clear();
                _measuredRttMsCache.Clear();
                _synSentTicksByFlow.Clear();
                _recentUnknownHellos.Clear();
                DisarmEcmpDeadlineTimer();
                _lastClientHelloSeqByFlow.Clear();
                _multiSegHelloEnds.Clear();
                _trueMultiSegPqFlows.Clear();
                _ecmpRehashIpWindows.Clear();
                _ecmpRehashedFlows.Clear();
                _ecmpConsecutiveDeadlineByIp.Clear();
                _ggcHappyEyeballsIps.Clear();
                ClearAllGgcPromotionState();
                // Preserve learned _quicAliveGgcSlash24s / _knownGgcQuicSlash24s / _localIspGgcIpv4s across sleep/wake!
                _quicBlockedGgcSlash24s.Clear();
                _quicProbeFailBySlash24.Clear();
                _ggcNatTable.Clear();
                CloseGgcHandleLocked();
                RefreshActiveOsDnsServersSnapshot();
                _cleanSplitAlertTrack.Clear();
                _recentRstHostWindows.Clear();
                ClearPendingDnsQueries();
                try { LocalAuthoritativeDns.PruneCaches(); } catch { }
                try { _reaperTimer?.Dispose(); } catch { }
                _reaperTimer = _running ? new Timer(_ => RunBackgroundReaper(), null, 30000, 30000) : null;
                // Preserve active Telegram NAT sessions across sleep/wake; only prune stale entries.
                PruneTelegramNatTable();
                _synAckAliveIps.Clear();
                Log("Пробуждение системы (PowerResume): транзиентные кэши и reaper-таймер обновлены (активные TG NAT сохранены).");
            }
            catch { }
        }

        private void OnNetworkChangeEvent(object sender, EventArgs e)
        {
            ScheduleNetworkReset();
        }

        private void OnNetworkAvailabilityEvent(object sender, NetworkAvailabilityEventArgs e)
        {
            ScheduleNetworkReset();
        }

        private void ScheduleNetworkReset()
        {
            Volatile.Write(ref _lastVpnRefreshTicks, 0);
            if (!_running) return;
            lock (_networkChangeLock)
            {
                if (!_running) return;
                if (_networkChangeTimer == null)
                {
                    _networkChangeTimer = new Timer(_ => HandleDebouncedNetworkChange(), null, 250, Timeout.Infinite);
                }
                else
                {
                    try { _networkChangeTimer.Change(250, Timeout.Infinite); } catch { }
                }
            }
        }

        public void ForceRefreshNetworkState()
        {
            try
            {
                NetworkAccelerator.InvalidateVpnCache();
                RefreshVpnSymbiosisIfNeeded(true);
                NetworkAccelerator.RefreshActiveMtu();
                string currentFp = DohResolver.GetActiveNetworkFingerprint();
                string currentStableIpv4 = BuildStableIpv4GatewayKey();
                lock (_networkChangeLock)
                {
                    _lastNetworkFingerprint = currentFp;
                    _lastStableIpv4GatewayKey = currentStableIpv4;
                }
                _autoTtlCache.Clear();
                _measuredHopsCache.Clear();
                _measuredRttMsCache.Clear();
                _synSentTicksByFlow.Clear();
                _discordVoiceIps.Clear();
                _antiCheatIps.Clear();
                _pureDomesticIps.Clear();
                _autoLearnedBlockedIps.Clear();
                _autoLearnedBlockedHosts.Clear();
                _cleanSplitOnlyIps.Clear();
                _cleanSplitOnlyHosts.Clear();
                _cleanSplitAlertTrack.Clear();
                _recentUnknownHellos.Clear();
                DisarmEcmpDeadlineTimer();
                _ecmpRehashIpWindows.Clear();
                _ecmpRehashedFlows.Clear();
                _ecmpConsecutiveDeadlineByIp.Clear();
                _ggcHappyEyeballsIps.Clear();
                ClearAllGgcPromotionState();
                // Preserve learned _quicAliveGgcSlash24s / _knownGgcQuicSlash24s / _localIspGgcIpv4s across Refresh
                // so active H3 Alt-Svc never gets cold-poisoned; allow blocked /24s to re-probe cleanly.
                _quicBlockedGgcSlash24s.Clear();
                _quicProbeFailBySlash24.Clear();
                _ggcNatTable.Clear();
                CloseGgcHandleLocked();
                RefreshActiveOsDnsServersSnapshot();
                _lastClientHelloSeqByFlow.Clear();
                _multiSegHelloEnds.Clear();
                _trueMultiSegPqFlows.Clear();
                _voiceFlowStates.Clear();
                _gameUdpHandshakeStates.Clear();
                _synAckAliveIps.Clear();
                Volatile.Write(ref _lastFastFailRstLenForTest, 0);
                Interlocked.Exchange(ref _ecmpRehashFastFailsCount, 0);
                Interlocked.Exchange(ref _ecmpActiveDeadlineFastFailsCount, 0);
                _recentRstHostWindows.Clear();
                _ispGameThrottlingSetUtcTicks = 0;
                IspGameThrottlingDetected = false;
                GameBypassAutoTriggered = false;
                ClearPendingDnsQueries();
                try { LocalAuthoritativeDns.ClearCaches(); } catch { }
                Interlocked.Exchange(ref _lastGameIspProbeTicks, 0);
                Interlocked.Exchange(ref _gameProbeLogEmitted, 0);
                Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
                Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
                Interlocked.Exchange(ref _lastDiscordActivityTicks, 0);
                IspStrategyCore.ClearRuntimeStrategies();
                DohResolver.OnNetworkChanged();
                TelegramWssFront.OnNetworkChanged();
                Log("Сеть обновлена: кэши AutoTTL, локальных маршрутов и пулов сброшены без перезапуска ядра.");
            }
            catch { }
        }

        internal static string BuildStableIpv4GatewayKey()
        {
            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                var parts = new List<string>(4);
                for (int i = 0; i < nics.Length; i++)
                {
                    NetworkInterface nic = nics[i];
                    if (nic == null || nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                        continue;
                    string combinedName = (nic.Name ?? "") + " " + (nic.Description ?? "");
                    if (IsSplitTunnelOverlayVpnName(combinedName) ||
                        combinedName.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        combinedName.IndexOf("TAP-", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        combinedName.IndexOf("WireGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        combinedName.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        combinedName.IndexOf("Amnezia", StringComparison.OrdinalIgnoreCase) >= 0)
                        continue;
                    IPInterfaceProperties props = nic.GetIPProperties();
                    if (props == null) continue;
                    string gw = null;
                    foreach (GatewayIPAddressInformation g in props.GatewayAddresses)
                    {
                        if (g != null && g.Address != null && g.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            string s = g.Address.ToString();
                            if (!string.Equals(s, "0.0.0.0", StringComparison.Ordinal))
                            {
                                gw = s;
                                break;
                            }
                        }
                    }
                    if (string.IsNullOrEmpty(gw)) continue;
                    string v4 = "";
                    foreach (UnicastIPAddressInformation u in props.UnicastAddresses)
                    {
                        if (u != null && u.Address != null && u.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            v4 = u.Address.ToString();
                            break;
                        }
                    }
                    int ifIdx = 0;
                    try
                    {
                        IPv4InterfaceProperties v4p = props.GetIPv4Properties();
                        if (v4p != null) ifIdx = v4p.Index;
                    }
                    catch { }
                    parts.Add(ifIdx + ":" + gw + ":" + v4);
                }
                if (parts.Count == 0) return "";
                parts.Sort(StringComparer.Ordinal);
                return string.Join("|", parts.ToArray());
            }
            catch
            {
                return "";
            }
        }

        private void HandleDebouncedNetworkChange()
        {
            if (!_running) return;
            try
            {
                NetworkAccelerator.InvalidateVpnCache();
                RefreshVpnSymbiosisIfNeeded(true);
                string currentFp = DohResolver.GetActiveNetworkFingerprint();
                string currentStableIpv4 = BuildStableIpv4GatewayKey();
                lock (_networkChangeLock)
                {
                    if (!BypassProxyEngine.ShouldResetForNetworkFingerprint(ref _lastNetworkFingerprint, currentFp))
                        return;

                    if (!_vpnSymbiosisActive &&
                        !string.IsNullOrEmpty(_lastStableIpv4GatewayKey) &&
                        !string.IsNullOrEmpty(currentStableIpv4) &&
                        string.Equals(_lastStableIpv4GatewayKey, currentStableIpv4, StringComparison.Ordinal))
                    {
                        try { DohResolver.SeedIpv6ConnectivityFast(); } catch { }
                        return;
                    }
                    _lastStableIpv4GatewayKey = currentStableIpv4;
                }
                DohResolver.SeedIpv6ConnectivityFast();
                NetworkAccelerator.RefreshActiveMtu();
                _autoTtlCache.Clear();
                _measuredHopsCache.Clear();
                _measuredRttMsCache.Clear();
                _synSentTicksByFlow.Clear();
                _discordVoiceIps.Clear();
                _antiCheatIps.Clear();
                _pureDomesticIps.Clear();
                _autoLearnedBlockedIps.Clear();
                _autoLearnedBlockedHosts.Clear();
                _cleanSplitOnlyIps.Clear();
                _cleanSplitOnlyHosts.Clear();
                _cleanSplitAlertTrack.Clear();
                _recentUnknownHellos.Clear();
                DisarmEcmpDeadlineTimer();
                _ecmpRehashIpWindows.Clear();
                _ecmpRehashedFlows.Clear();
                _ecmpConsecutiveDeadlineByIp.Clear();
                _ggcHappyEyeballsIps.Clear();
                ClearAllGgcPromotionState();
                // Genuine physical network/gateway change: clear GGC QUIC learned state (IspStrategyCore resets disk cache too).
                _knownGgcQuicSlash24s.Clear();
                _quicAliveGgcSlash24s.Clear();
                _quicBlockedGgcSlash24s.Clear();
                _quicProbeFailBySlash24.Clear();
                _localIspGgcIpv4s.Clear();
                _ggcNatTable.Clear();
                CloseGgcHandleLocked();
                RefreshActiveOsDnsServersSnapshot();
                _lastClientHelloSeqByFlow.Clear();
                _multiSegHelloEnds.Clear();
                _trueMultiSegPqFlows.Clear();
                _voiceFlowStates.Clear();
                _gameUdpHandshakeStates.Clear();
                _synAckAliveIps.Clear();
                Volatile.Write(ref _lastFastFailRstLenForTest, 0);
                Interlocked.Exchange(ref _ecmpRehashFastFailsCount, 0);
                Interlocked.Exchange(ref _ecmpActiveDeadlineFastFailsCount, 0);
                _recentRstHostWindows.Clear();
                _ispGameThrottlingSetUtcTicks = 0;
                IspGameThrottlingDetected = false;
                GameBypassAutoTriggered = false;
                ClearPendingDnsQueries();
                try { LocalAuthoritativeDns.ClearCaches(); } catch { }
                IspStrategyCore.HandleNetworkChanged(currentFp);
                SeedQuicAliveGgcSlash24sFromPersistence(CurrentUtcTicks());
                Interlocked.Exchange(ref _lastGameIspProbeTicks, 0);
                Interlocked.Exchange(ref _gameProbeLogEmitted, 0);
                PruneTelegramNatTable();
                Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
                Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
                Interlocked.Exchange(ref _lastDiscordActivityTicks, 0);
                if (BypassProxyEngine.TryClaimGlobalNetworkResetForFingerprint(currentFp))
                {
                    TelegramWssFront.OnNetworkChanged();
                    DohResolver.OnNetworkChanged();
                }
                Log("Смена сети: кэш AutoTTL, Discord Voice и TG WSS сброшены (активные TG NAT сохранены).");
            }
            catch { }
        }

        private static void ShutdownHandle(IntPtr h)
        {
            if (h != IntPtr.Zero && h != WinDivertNative.InvalidHandleValue)
            {
                try { WinDivertNative.WinDivertShutdown(h, (int)WinDivertShutdownHow.Both); } catch { }
            }
        }

        private static void ShutdownHandleRecvOnly(IntPtr h)
        {
            if (h != IntPtr.Zero && h != WinDivertNative.InvalidHandleValue)
            {
                try { WinDivertNative.WinDivertShutdown(h, (int)WinDivertShutdownHow.Recv); } catch { }
            }
        }

        private static void CloseHandle(IntPtr h)
        {
            if (h != IntPtr.Zero && h != WinDivertNative.InvalidHandleValue)
            {
                try { WinDivertNative.WinDivertClose(h); } catch { }
            }
        }

        private static bool IsFatalWinDivertError(int err)
        {
            return err == 995 || err == 6 || err == 232 || err == 5 || err == 1236;
        }

        /// <summary>
        /// Dedicated Telegram Desktop NAT Plane loop (Handle 2, Priority 10):
        /// Uses single-packet WinDivertRecv so 16-64 KB LSOv2/TSO media uploads (IPv4 TotalLength == 0) never truncate inside batches,
        /// completely isolating Telegram from streaming/web bursts.
        /// </summary>
        private void TelegramCaptureLoop()
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            byte[] recvBuf = new byte[131072];
            // Exclusive per-thread NAT segmentation buffers (zero mutable sharing during overlapping Handle 4 swap!)
            var ggcPool = new ThreadBufferPool(96, 2048);
            byte[] ggcBatchBuf = new byte[163840];
            WinDivertAddress[] ggcBatchAddrs = new WinDivertAddress[96];
            int errStreak = 0;
            int insBufStreak = 0;

            while (_running)
            {
                try
                {
                IntPtr h = _tgHandle;
                if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue) break;

                WinDivertAddress addr = default(WinDivertAddress);
                uint recvLen;
                if (!WinDivertNative.WinDivertRecv(h, recvBuf, (uint)recvBuf.Length, out recvLen, ref addr))
                {
                    int recvErr = Marshal.GetLastWin32Error();
                    if (!_running || IsFatalWinDivertError(recvErr))
                    {
                        if (_running && IsFatalWinDivertError(recvErr))
                        {
                            _tgFatalExit = true;
                            _tgNeedsSelfHeal = true;
                        }
                        break;
                    }
                    if (recvErr == 122) // ERROR_INSUFFICIENT_BUFFER — never trigger self-heal
                    {
                        if (++insBufStreak > 16) Thread.Sleep(1);
                        continue;
                    }
                    insBufStreak = 0;
                    if (++errStreak >= 64)
                    {
                        _tgNeedsSelfHeal = true;
                        break;
                    }
                    if (errStreak > 16) Thread.Sleep(1);
                    continue;
                }
                errStreak = 0;
                insBufStreak = 0;
                Interlocked.Exchange(ref _tgProcStartTicks, DateTime.UtcNow.Ticks);
                try
                {
                    NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
                    RefreshVpnSymbiosisIfNeeded(false);

                    int singleLen = (int)recvLen;
                    if (singleLen <= 0) continue;

                    if (ShouldPassthroughForVpn(addr.NetworkIfIdx))
                    {
                        SendRaw(h, null, recvBuf, recvLen, ref addr);
                        continue;
                    }

                    try
                    {
                        ParsedPacket pkt;
                        if (!ParsedPacket.TryParse(recvBuf, singleLen, out pkt) || pkt.Protocol != 6 || !addr.Outbound)
                        {
                            SendRaw(h, null, recvBuf, recvLen, ref addr);
                            continue;
                        }

                        // 1. Outbound replies from local Telegram bridge -> rewrite back to Telegram.exe
                        if (!pkt.IsIPv6 && pkt.SrcPort == _tgBridge.Port)
                        {
                            if (HandleTelegramBridgeReply(h, recvBuf, singleLen, pkt, ref addr))
                                continue;
                            SendRaw(h, null, recvBuf, recvLen, ref addr);
                            continue;
                        }

                        // 2. Fail-fast IPv6 Telegram DC SYNs whenever Telegram Auto-WSS NAT is active (or IPv4-only):
                        //    inject SYN|ACK (0x12, Seq=S, Ack=cli_seq+1, Win=65535) immediately followed by RST|ACK (0x14, Seq=S+1, Ack=cli_seq+1)
                        //    so Windows tcpip.sys exits SYN_SENT in 1-4ms (1 SYN) instead of retrying 5 SYNs over ~2042ms!
                        if (pkt.IsIPv6 &&
                            (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                            (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0 &&
                            PacketDesyncCodec.IsTelegramDcIPv6Dst(recvBuf, singleLen) &&
                            ((_telegramNatEnabled && _tgBridge.IsRunning) || !DohResolver.HasGlobalIpv6Connectivity()))
                        {
                            int synAckLen, rstLen;
                            if (PacketDesyncCodec.BuildInboundTcpSynAckAndRstForSynInto(
                                    recvBuf, pkt, _tgScratchSynAck, out synAckLen, _tgScratchRst, out rstLen) &&
                                InjectInboundPairBatch(h, null,
                                    _tgScratchSynAck, synAckLen,
                                    _tgScratchRst, rstLen,
                                    true, ref addr, _tgFailFastBatchBuf, _tgFailFastBatchAddrs))
                            {
                                continue;
                            }
                        }

                        // 3. Outbound IPv4 TCP to Telegram DC subnets -> Transparent NAT into :10810 (skipping NetBypass's own ports)
                        if (!pkt.IsIPv6 &&
                            _telegramNatEnabled && _tgBridge.IsRunning &&
                            !PacketDesyncCodec.IsExcludedOrPrivateIp(recvBuf, pkt) &&
                            (pkt.DstPort == 80 || pkt.DstPort == 443 || pkt.DstPort == 5222) &&
                            PacketDesyncCodec.IsTelegramDcIPv4(pkt.IPv4DstAddr) &&
                            !IsBypassOwnedFlow(pkt))
                        {
                            if (HandleTelegramOutboundNat(h, recvBuf, singleLen, pkt, ref addr))
                                continue;
                        }

                        SendRaw(h, null, recvBuf, recvLen, ref addr);
                    }
                    catch
                    {
                        try
                        {
                            SendRaw(h, null, recvBuf, recvLen, ref addr);
                        }
                        catch { }
                    }
                }
                finally
                {
                    long tgDone = DateTime.UtcNow.Ticks;
                    Interlocked.Exchange(ref _tgProcStartTicks, 0);
                    Interlocked.Exchange(ref _tgHeartbeatTicks, tgDone);
                }
                }
                catch
                {
                    Interlocked.Exchange(ref _tgProcStartTicks, 0);
                    if (!_running) break;
                    try { Thread.Sleep(1); } catch { }
                }
            }
        }

        // =========================================================================
        // Handle 3 (Priority 10): Reactive-Only Zero-3rdParty Local Authoritative DNS Rescue
        // - 0ms overhead on healthy, domestic, local, NCSI, anti-cheat & non-A/AAAA/SVCB/HTTPS DNS.
        // - Suppresses bare fake NXDOMAIN, sinkhole/bogon, and foreign SERVFAIL/REFUSED before tcpip.sys/Dnscache.
        // - Coalesces retries (up to 8 waiters) onto LocalAuthoritativeDns.ResolveAsync (IANA Root -> TLD -> Auth NS).
        // - Single one-shot 700ms silent-drop timer armed ONLY while pending queries exist -> 0.0% idle CPU.
        // =========================================================================

        internal int PendingDnsQueryCountForTest => _pendingDnsQueries.Count;
        internal long DnsRescuedCountForTest => Interlocked.Read(ref _dnsRescuedCount);
        internal bool IsDnsSilentDropTimerArmedForTest
        {
            get { lock (_dnsTimerLock) { return _dnsSilentDropTimerArmed; } }
        }

        internal void ClearDnsRescueStateForTest()
        {
            ClearPendingDnsQueries();
            _inFlightDnsRescues.Clear();
            try { LocalAuthoritativeDns.ClearCaches(); } catch { }
        }

        private static bool IsInterceptableDnsQtype(ushort qtype)
        {
            return qtype == 1 || qtype == 28 || qtype == 64 || qtype == 65;
        }

        private static bool IsAlwaysExcludedDnsDomain(string qname)
        {
            if (string.IsNullOrEmpty(qname)) return true;
            return PacketDesyncCodec.IsLocalOnlyHostname(qname) ||
                   PacketDesyncCodec.IsNcsiOrConnectivityDomain(qname) ||
                   PacketDesyncCodec.IsAntiCheatDomain(qname);
        }

        private static bool IsDnsRescueExcludedDomain(string qname)
        {
            if (string.IsNullOrEmpty(qname)) return true;
            return IsAlwaysExcludedDnsDomain(qname) ||
                   PacketDesyncCodec.IsPureDomesticDomain(qname);
        }

        internal static bool ShouldFastStripAaaaUniversalForTest(string qname, ushort qtype, bool hasGlobalIpv6)
        {
            return qtype == 28 && !hasGlobalIpv6 && !IsAlwaysExcludedDnsDomain(qname);
        }

        internal static bool ShouldTriggerEmptyNoErrorARescueForTest(string qname, ushort anCount, ushort nsCount)
        {
            if (string.IsNullOrEmpty(qname) || qname.StartsWith("_", StringComparison.Ordinal)) return false;
            return anCount > 0 || nsCount == 0 || PacketDesyncCodec.IsStrictTspuTargetHost(qname);
        }

        private void RefreshActiveOsDnsServersSnapshot()
        {
            try
            {
                var v4List = new List<uint>(8);
                var v6List = new List<IpAddrKey>(8);
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < nics.Length; i++)
                {
                    NetworkInterface nic = nics[i];
                    if (nic == null || nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    IPInterfaceProperties props = nic.GetIPProperties();
                    if (props == null) continue;
                    foreach (IPAddress dns in props.DnsAddresses)
                    {
                        if (dns == null) continue;
                        if (dns.AddressFamily == AddressFamily.InterNetwork)
                        {
                            byte[] b = dns.GetAddressBytes();
                            if (b.Length == 4)
                            {
                                uint ip4 = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                                if (ip4 != 0u && !v4List.Contains(ip4)) v4List.Add(ip4);
                            }
                        }
                        else if (dns.AddressFamily == AddressFamily.InterNetworkV6)
                        {
                            byte[] b = dns.GetAddressBytes();
                            if (b.Length == 16)
                            {
                                ulong hi = ((ulong)b[0] << 56) | ((ulong)b[1] << 48) | ((ulong)b[2] << 40) | ((ulong)b[3] << 32) |
                                           ((ulong)b[4] << 24) | ((ulong)b[5] << 16) | ((ulong)b[6] << 8) | b[7];
                                ulong lo = ((ulong)b[8] << 56) | ((ulong)b[9] << 48) | ((ulong)b[10] << 40) | ((ulong)b[11] << 32) |
                                           ((ulong)b[12] << 24) | ((ulong)b[13] << 16) | ((ulong)b[14] << 8) | b[15];
                                IpAddrKey k6 = IpAddrKey.FromIPv6(hi, lo);
                                if (!v6List.Contains(k6)) v6List.Add(k6);
                            }
                        }
                    }
                }
                _activeOsDnsIpv4s = v4List.ToArray();
                _activeOsDnsIpv6s = v6List.ToArray();
            }
            catch { }
        }

        private static bool IsLinkLocalIpv6(ulong hi)
        {
            return (hi & 0xFFC0000000000000UL) == 0xFE80000000000000UL;
        }

        private bool IsActiveOsConfiguredDnsServer(in ParsedPacket pkt)
        {
            if (!pkt.IsIPv6)
            {
                uint[] list = _activeOsDnsIpv4s;
                for (int i = 0; i < list.Length; i++)
                {
                    if (list[i] == pkt.IPv4DstAddr) return true;
                }
                return false;
            }
            IpAddrKey[] list6 = _activeOsDnsIpv6s;
            for (int i = 0; i < list6.Length; i++)
            {
                if (list6[i].Hi == pkt.IPv6DstAddrHi && list6[i].Lo == pkt.IPv6DstAddrLo) return true;
            }
            return false;
        }

        internal bool ShouldTrackSilentDropForDnsDstForTest(in ParsedPacket pkt)
        {
            return ShouldTrackSilentDropForDnsDst(pkt);
        }

        private bool ShouldTrackSilentDropForDnsDst(in ParsedPacket pkt)
        {
            if (!pkt.IsIPv6)
            {
                if (IsPrivateOrReservedIpv4(pkt.IPv4DstAddr)) return true;
            }
            else
            {
                if (IsLinkLocalIpv6(pkt.IPv6DstAddrHi)) return true;
            }
            return IsActiveOsConfiguredDnsServer(pkt);
        }

        internal void RecordPassiveDomesticIpsFromDnsReplyForTest(byte[] dnsBuf, int offset, int len, string qname, long nowTicks)
        {
            RecordPassiveDomesticIpsFromDnsReply(dnsBuf, offset, len, qname, nowTicks);
        }

        private static bool TrySkipDnsWireNameSafe(byte[] dnsBuf, ref int pos, int end)
        {
            int guard = 0;
            while (pos < end && ++guard <= 64)
            {
                byte l = dnsBuf[pos++];
                if (l == 0) return true;
                byte tag = (byte)(l & 0xC0);
                if (tag == 0xC0)
                {
                    if (pos >= end) return false;
                    pos++;
                    return true;
                }
                if (tag != 0) return false; // reject reserved label bits (0x40 / 0x80)
                if (l > 63 || pos + l > end) return false;
                pos += l;
            }
            return false;
        }

        internal static bool ShouldProactivelyPrePromoteGgcDnsReply(string qname, uint ipHostOrder)
        {
            if (ipHostOrder == 0u || string.IsNullOrEmpty(qname) || IsPrivateOrReservedIpv4(ipHostOrder))
                return false;
            return PacketDesyncCodec.IsGoogleVideoOrCdnHost(qname) && IsGgcRaceEligibleIpv4(ipHostOrder);
        }

        internal void ObserveGgcDnsReplyForTest(byte[] dnsBuf, int offset, int len, string qname, long nowTicks)
        {
            TryProactivelyPrePromoteGgcFromDnsReply(dnsBuf, offset, len, qname, nowTicks);
        }

        private void TryProactivelyPrePromoteGgcFromDnsReply(byte[] dnsBuf, int offset, int len, string qname, long nowTicks)
        {
            if (dnsBuf == null || offset < 0 || len < 17 || offset + len > dnsBuf.Length ||
                !PacketDesyncCodec.IsGoogleVideoOrCdnHost(qname))
                return;

            int qdCount = ((dnsBuf[offset + 4] & 0xFF) << 8) | (dnsBuf[offset + 5] & 0xFF);
            int anCount = ((dnsBuf[offset + 6] & 0xFF) << 8) | (dnsBuf[offset + 7] & 0xFF);
            if (qdCount != 1 || anCount <= 0) return;

            int end = offset + len;
            int pos = offset + 12;
            if (!TrySkipDnsWireNameSafe(dnsBuf, ref pos, end)) return;
            pos += 4; // QTYPE + QCLASS
            if (pos > end) return;

            for (int i = 0; i < anCount && pos < end; i++)
            {
                if (!TrySkipDnsWireNameSafe(dnsBuf, ref pos, end)) break;
                if (pos + 10 > end) break;
                ushort rrType = (ushort)(((dnsBuf[pos] & 0xFF) << 8) | (dnsBuf[pos + 1] & 0xFF));
                ushort rrClass = (ushort)(((dnsBuf[pos + 2] & 0xFF) << 8) | (dnsBuf[pos + 3] & 0xFF));
                ushort rdLen = (ushort)(((dnsBuf[pos + 8] & 0xFF) << 8) | (dnsBuf[pos + 9] & 0xFF));
                pos += 10;
                if (pos + rdLen > end) break;
                if (rrClass == 1 && rrType == 1 && rdLen == 4)
                {
                    uint ip4 = ((uint)dnsBuf[pos] << 24) | ((uint)dnsBuf[pos + 1] << 16) |
                               ((uint)dnsBuf[pos + 2] << 8) | dnsBuf[pos + 3];
                    // v5.2.0: Record ALL googlevideo.com / c.youtube.com IPv4s (local + Google-ASN) for adaptive QUIC H3 unlock;
                    // ZERO Handle-4 /24 NAT promotion!
                    if (ip4 != 0u && !IsPrivateOrReservedIpv4(ip4))
                    {
                        RecordGgcQuicCandidateIpv4(ip4, nowTicks);
                    }
                }
                pos += rdLen;
            }
        }

        private void TryProactivelyPrePromoteGgcFromAuthAddresses(string qname, IPAddress[] addresses, long nowTicks)
        {
            if (addresses == null || addresses.Length == 0 || !PacketDesyncCodec.IsGoogleVideoOrCdnHost(qname))
                return;
            for (int i = 0; i < addresses.Length; i++)
            {
                IPAddress ip = addresses[i];
                if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) continue;
                uint ip4 = PolymorphicStealthCodec.Ipv4AddressToUint(ip);
                if (ip4 != 0u && !IsPrivateOrReservedIpv4(ip4))
                {
                    RecordGgcQuicCandidateIpv4(ip4, nowTicks);
                }
            }
        }

        private void RecordPassiveDomesticIpsFromDnsReply(byte[] dnsBuf, int offset, int len, string qname, long nowTicks)
        {
            if (dnsBuf == null || offset < 0 || len < 17 || offset + len > dnsBuf.Length ||
                string.IsNullOrEmpty(qname) || !PacketDesyncCodec.IsPureDomesticDomain(qname))
                return;
            int qdCount = ((dnsBuf[offset + 4] & 0xFF) << 8) | (dnsBuf[offset + 5] & 0xFF);
            int anCount = ((dnsBuf[offset + 6] & 0xFF) << 8) | (dnsBuf[offset + 7] & 0xFF);
            if (qdCount != 1 || anCount <= 0) return;

            int end = offset + len;
            int pos = offset + 12;
            if (!TrySkipDnsWireNameSafe(dnsBuf, ref pos, end)) return;
            pos += 4; // QTYPE + QCLASS
            if (pos > end) return;

            long exp = nowTicks + TimeSpan.FromMinutes(30).Ticks;
            for (int i = 0; i < anCount && pos < end; i++)
            {
                if (!TrySkipDnsWireNameSafe(dnsBuf, ref pos, end)) break;
                if (pos + 10 > end) break;
                ushort rrType = (ushort)(((dnsBuf[pos] & 0xFF) << 8) | (dnsBuf[pos + 1] & 0xFF));
                ushort rrClass = (ushort)(((dnsBuf[pos + 2] & 0xFF) << 8) | (dnsBuf[pos + 3] & 0xFF));
                ushort rdLen = (ushort)(((dnsBuf[pos + 8] & 0xFF) << 8) | (dnsBuf[pos + 9] & 0xFF));
                pos += 10;
                if (pos + rdLen > end) break;
                if (rrClass == 1 && rrType == 1 && rdLen == 4)
                {
                    uint ip4 = ((uint)dnsBuf[pos] << 24) | ((uint)dnsBuf[pos + 1] << 16) |
                               ((uint)dnsBuf[pos + 2] << 8) | dnsBuf[pos + 3];
                    if (ip4 != 0u && !IsPrivateOrReservedIpv4(ip4) && !IspStrategyCore.IsSharedAnycastCdnIpv4(ip4))
                    {
                        _pureDomesticIps.Put(IpAddrKey.FromIPv4(ip4), exp, nowTicks);
                    }
                }
                pos += rdLen;
            }
        }

        internal static bool ShouldFastEmptyNoErrorForTest(ushort qtype) => ShouldFastEmptyNoError(qtype);

        private static bool ShouldFastEmptyNoError(ushort qtype)
        {
            if (qtype == 65 || qtype == 64)
            {
                IspTopologyProfile prof = IspStrategyCore.ActiveProfile;
                return prof == null || prof.DirectQuicBlocked || !prof.IsCleanIsp;
            }
            return qtype == 28 && !DohResolver.HasGlobalIpv6Connectivity();
        }

        private bool TrySendDnsRaw(IntPtr expectedHandle, byte[] pkt, uint len, ref WinDivertAddress addr)
        {
            if (expectedHandle == IntPtr.Zero || expectedHandle == WinDivertNative.InvalidHandleValue || !_running)
                return false;
            lock (_dnsSendLock)
            {
                if (!_running || _dnsHandle != expectedHandle) return false;
                uint sent;
                return WinDivertNative.WinDivertSend(expectedHandle, pkt, len, out sent, ref addr);
            }
        }

        private bool TryInjectInboundDnsReply(IntPtr expectedHandle, byte[] replyPkt, int replyLen, bool isIPv6, ref WinDivertAddress baseAddr)
        {
            if (expectedHandle == IntPtr.Zero || expectedHandle == WinDivertNative.InvalidHandleValue ||
                !_running || replyPkt == null || replyLen <= 0)
                return false;

            WinDivertAddress inAddr = baseAddr;
            inAddr.Outbound = false;
            inAddr.Impostor = true;
            inAddr.Sniffed = false;
            inAddr.Loopback = false;
            inAddr.IPv6 = isIPv6;
            inAddr.IPChecksum = false;
            inAddr.TCPChecksum = false;
            inAddr.UDPChecksum = false;
            WinDivertNative.WinDivertHelperCalcChecksums(replyPkt, (uint)replyLen, ref inAddr, 0);

            bool ok = false;
            int win32Err = 0;
            lock (_dnsSendLock)
            {
                if (!_running || _dnsHandle != expectedHandle) return false;
                uint sent;
                ok = WinDivertNative.WinDivertSend(expectedHandle, replyPkt, (uint)replyLen, out sent, ref inAddr);
                if (!ok) win32Err = Marshal.GetLastWin32Error();
            }

            if (!ok)
            {
                long failCount = Interlocked.Increment(ref _failedInboundInjections);
                long nowTicks = DateTime.UtcNow.Ticks;
                long prevLog = Interlocked.Read(ref _lastFailedInboundLogTicks);
                if ((nowTicks - prevLog) >= TimeSpan.FromSeconds(10).Ticks &&
                    Interlocked.CompareExchange(ref _lastFailedInboundLogTicks, nowTicks, prevLog) == prevLog)
                {
                    Log("WinDivert DNS inbound inject failed (ipv6=" + (isIPv6 ? "1" : "0") +
                        ", len=" + replyLen + ", ifIdx=" + inAddr.NetworkIfIdx +
                        ", win32=" + win32Err + ", total=" + failCount + ")");
                }
            }
            return ok;
        }

        private static bool TryExtractCleanQuestionWire(byte[] dnsBuf, int offset, int len, out byte[] questionWire)
        {
            questionWire = null;
            if (dnsBuf == null || offset < 0 || len < 17 || offset + len > dnsBuf.Length) return false;
            int pos = offset + 12;
            int end = offset + len;
            while (pos < end)
            {
                int labelLen = dnsBuf[pos++] & 0xFF;
                if (labelLen == 0) break;
                if (labelLen > 63 || pos + labelLen > end) return false;
                pos += labelLen;
            }
            if (pos + 4 > end) return false;
            int qWireLen = (pos + 4) - offset;
            if (qWireLen < 17) return false;

            byte[] clean = new byte[qWireLen];
            Buffer.BlockCopy(dnsBuf, offset, clean, 0, qWireLen);
            // Normalize header to standard query (QR=0, RD=1, QDCOUNT=1, AN/NS/AR=0)
            clean[2] = 0x01;
            clean[3] = 0x00;
            clean[4] = 0x00; clean[5] = 0x01;
            clean[6] = 0x00; clean[7] = 0x00;
            clean[8] = 0x00; clean[9] = 0x00;
            clean[10] = 0x00; clean[11] = 0x00;
            questionWire = clean;
            return true;
        }

        internal static bool TryBuildSyntheticOutboundQueryFromInboundForTest(
            byte[] inboundPkt, int inboundLen, in ParsedPacket pkt, ushort txId,
            out byte[] origQueryPkt, out ParsedPacket queryMeta, out byte[] questionWire)
        {
            return TryBuildSyntheticOutboundQueryFromInbound(
                inboundPkt, inboundLen, pkt, txId, out origQueryPkt, out queryMeta, out questionWire);
        }

        private static bool TryBuildSyntheticOutboundQueryFromInbound(
            byte[] inboundPkt, int inboundLen, in ParsedPacket pkt, ushort txId,
            out byte[] origQueryPkt, out ParsedPacket queryMeta, out byte[] questionWire)
        {
            origQueryPkt = null;
            queryMeta = default(ParsedPacket);
            questionWire = null;
            if (inboundPkt == null || inboundLen <= 0 || pkt.Protocol != 17) return false;
            if (!TryExtractCleanQuestionWire(inboundPkt, pkt.PayloadOffset, pkt.PayloadLength, out questionWire))
                return false;

            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            int udpLen = 8 + questionWire.Length;
            int totalLen = ipHdrLen + udpLen;
            if (totalLen > 65535) return false;
            if (!pkt.IsIPv6 && inboundLen < 20) return false;
            if (pkt.IsIPv6 && inboundLen < 40) return false;

            byte[] synth = new byte[totalLen];
            if (!pkt.IsIPv6)
            {
                synth[0] = 0x45;
                synth[2] = (byte)(totalLen >> 8);
                synth[3] = (byte)(totalLen & 0xFF);
                synth[6] = 0x40;
                synth[8] = 64;
                synth[9] = 17;
                // Swap inbound dst (client IP) -> outbound src, inbound src (DNS IP) -> outbound dst
                Buffer.BlockCopy(inboundPkt, 16, synth, 12, 4);
                Buffer.BlockCopy(inboundPkt, 12, synth, 16, 4);
            }
            else
            {
                synth[0] = 0x60;
                synth[4] = (byte)(udpLen >> 8);
                synth[5] = (byte)(udpLen & 0xFF);
                synth[6] = 17;
                synth[7] = 64;
                // Swap inbound IPv6 dst (client IP) -> outbound src, inbound src (DNS IP) -> outbound dst
                Buffer.BlockCopy(inboundPkt, 24, synth, 8, 16);
                Buffer.BlockCopy(inboundPkt, 8, synth, 24, 16);
            }

            // Swap UDP ports: inbound dstPort (clientPort) -> outbound srcPort, inbound srcPort (53) -> outbound dstPort
            synth[ipHdrLen] = (byte)(pkt.DstPort >> 8);
            synth[ipHdrLen + 1] = (byte)(pkt.DstPort & 0xFF);
            synth[ipHdrLen + 2] = (byte)(pkt.SrcPort >> 8);
            synth[ipHdrLen + 3] = (byte)(pkt.SrcPort & 0xFF);
            synth[ipHdrLen + 4] = (byte)(udpLen >> 8);
            synth[ipHdrLen + 5] = (byte)(udpLen & 0xFF);
            Buffer.BlockCopy(questionWire, 0, synth, ipHdrLen + 8, questionWire.Length);
            synth[ipHdrLen + 8] = (byte)(txId >> 8);
            synth[ipHdrLen + 9] = (byte)(txId & 0xFF);

            if (!ParsedPacket.TryParse(synth, synth.Length, out queryMeta))
                return false;

            origQueryPkt = synth;
            return true;
        }

        private static byte[] BuildWireReplyForAuthResult(LocalAuthResult res, byte[] questionWire, ushort qtype, ushort txId)
        {
            if (questionWire == null || questionWire.Length < 17) return null;
            if (res != null)
            {
                if (res.Status == LocalAuthStatus.SuccessIps && res.Addresses != null && res.Addresses.Length > 0)
                {
                    uint ttl = res.TtlSeconds > 0 ? res.TtlSeconds : 60u;
                    byte[] ipWire = DohResolver.BuildDnsIpReplyWire(questionWire, 0, questionWire.Length, res.Addresses, qtype, ttl);
                    if (ipWire != null && ipWire.Length >= 12) return ipWire;
                }
                else if (res.Status == LocalAuthStatus.AuthoritativeNxDomain)
                {
                    if (res.RawWireReply != null && res.RawWireReply.Length >= 12 && res.RawWireReply.Length <= 1232)
                    {
                        byte[] negWire = DohResolver.BuildDnsAuthNegativeReplyWire(
                            res.RawWireReply, questionWire, 0, questionWire.Length, txId, true);
                        if (negWire != null && negWire.Length >= 12) return negWire;
                    }
                    return PacketDesyncCodec.BuildDnsNxDomainWire(questionWire, 0, questionWire.Length);
                }
                else if (res.Status == LocalAuthStatus.AuthoritativeNoData)
                {
                    if (res.RawWireReply != null && res.RawWireReply.Length >= 12 && res.RawWireReply.Length <= 1232)
                    {
                        byte[] negWire = DohResolver.BuildDnsAuthNegativeReplyWire(
                            res.RawWireReply, questionWire, 0, questionWire.Length, txId, false);
                        if (negWire != null && negWire.Length >= 12) return negWire;
                    }
                    return PacketDesyncCodec.BuildEmptyNoErrorDnsWire(questionWire, 0, questionWire.Length);
                }
            }
            // Total rescue failure -> SERVFAIL (NEVER release bare fake NXDOMAIN!)
            return PacketDesyncCodec.BuildDnsServFailWire(questionWire, 0, questionWire.Length);
        }

        private bool InjectWireReplyForQuery(
            IntPtr h, byte[] origQueryPkt, in ParsedPacket queryMeta, byte[] wireReply, ushort txId,
            ref WinDivertAddress baseAddr, byte[] replyScratch)
        {
            if (wireReply == null || wireReply.Length < 12) return false;
            int needed = (queryMeta.IsIPv6 ? 40 : 20) + 8 + wireReply.Length;
            byte[] buf = (replyScratch != null && needed <= replyScratch.Length) ? replyScratch : new byte[needed];
            int replyLen = PacketDesyncCodec.BuildInboundDnsReplyPacketInto(origQueryPkt, queryMeta, wireReply, txId, buf);
            if (replyLen <= 0) return false;
            return TryInjectInboundDnsReply(h, buf, replyLen, queryMeta.IsIPv6, ref baseAddr);
        }

        private void ArmDnsSilentDropTimerIfNeeded()
        {
            if (!_running || _pendingDnsQueries.IsEmpty) return;
            lock (_dnsTimerLock)
            {
                if (!_running || _pendingDnsQueries.IsEmpty || _dnsSilentDropTimerArmed) return;
                _dnsSilentDropTimerArmed = true;
                if (_dnsSilentDropTimer == null)
                {
                    _dnsSilentDropTimer = new Timer(_ => OnDnsSilentDropTimerFired(), null, DnsSilentDropTriggerMs, Timeout.Infinite);
                }
                else
                {
                    try { _dnsSilentDropTimer.Change(DnsSilentDropTriggerMs, Timeout.Infinite); } catch { }
                }
            }
        }

        private void DisarmDnsSilentDropTimerLocked()
        {
            _dnsSilentDropTimerArmed = false;
            if (_dnsSilentDropTimer != null)
            {
                try { _dnsSilentDropTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
            }
        }

        private void ClearPendingDnsQueries()
        {
            _pendingDnsQueries.Clear();
            lock (_dnsTimerLock)
            {
                DisarmDnsSilentDropTimerLocked();
            }
        }

        private void DisposeDnsSilentDropTimerAndClearPending()
        {
            _pendingDnsQueries.Clear();
            lock (_dnsTimerLock)
            {
                _dnsSilentDropTimerArmed = false;
                if (_dnsSilentDropTimer != null)
                {
                    try { _dnsSilentDropTimer.Dispose(); } catch { }
                    _dnsSilentDropTimer = null;
                }
            }
        }

        private PendingDnsEntry PopPendingDnsQuery(ushort clientPort, ushort txId)
        {
            PendingDnsEntry removed;
            if (!_pendingDnsQueries.TryRemove(new PendingDnsKey(clientPort, txId), out removed))
                return null;
            Interlocked.Exchange(ref removed.RescuedFlag, 1);
            if (_pendingDnsQueries.IsEmpty)
            {
                lock (_dnsTimerLock)
                {
                    if (_pendingDnsQueries.IsEmpty && _dnsSilentDropTimerArmed)
                    {
                        DisarmDnsSilentDropTimerLocked();
                    }
                }
            }
            return removed;
        }

        private void TrackPendingDnsQuery(
            ushort clientPort, ushort txId, string qname, ushort qtype,
            byte[] origQueryPkt, in ParsedPacket queryMeta, byte[] questionWire,
            WinDivertAddress baseAddr, IntPtr hDns)
        {
            long nowTicks = CurrentUtcTicks();
            if ((Interlocked.Increment(ref _hotMapInsertTick) & 63) == 0 && _pendingDnsQueries.Count >= MaxPendingDnsQueries)
            {
                PrunePendingDnsQueries(nowTicks);
                if (_pendingDnsQueries.Count >= MaxPendingDnsQueries)
                {
                    EvictOldestHalfBy(_pendingDnsQueries, e => e.SentUtcTicks, MaxPendingDnsQueries - 64);
                }
            }

            _pendingDnsQueries[new PendingDnsKey(clientPort, txId)] = new PendingDnsEntry
            {
                Qname = qname,
                Qtype = qtype,
                TxId = txId,
                OrigQueryPkt = origQueryPkt,
                QueryMeta = queryMeta,
                QuestionWire = questionWire,
                BaseAddr = baseAddr,
                DnsHandle = hDns,
                SentUtcTicks = nowTicks,
                RescuedFlag = 0
            };
            ArmDnsSilentDropTimerIfNeeded();
        }

        private void PrunePendingDnsQueries(long nowTicks)
        {
            if (_pendingDnsQueries.IsEmpty) return;
            long ttlTicks = TimeSpan.FromMilliseconds(PendingDnsQueryTtlMs).Ticks;
            foreach (var kv in _pendingDnsQueries)
            {
                if ((nowTicks - kv.Value.SentUtcTicks) >= ttlTicks)
                {
                    PendingDnsEntry rem;
                    _pendingDnsQueries.TryRemove(kv.Key, out rem);
                }
            }
            if (_pendingDnsQueries.Count > MaxPendingDnsQueries)
            {
                EvictOldestHalfBy(_pendingDnsQueries, e => e.SentUtcTicks, MaxPendingDnsQueries / 2);
            }
            if (_pendingDnsQueries.IsEmpty)
            {
                lock (_dnsTimerLock)
                {
                    if (_pendingDnsQueries.IsEmpty && _dnsSilentDropTimerArmed)
                    {
                        DisarmDnsSilentDropTimerLocked();
                    }
                }
            }
        }

        private void OnDnsSilentDropTimerFired()
        {
            lock (_dnsTimerLock)
            {
                _dnsSilentDropTimerArmed = false;
            }
            if (!_running || _pendingDnsQueries.IsEmpty) return;

            try
            {
                long nowTicks = CurrentUtcTicks();
                long triggerTicks = TimeSpan.FromMilliseconds(DnsSilentDropTriggerMs).Ticks;
                long ttlTicks = TimeSpan.FromMilliseconds(PendingDnsQueryTtlMs).Ticks;
                long minRemainingMs = long.MaxValue;

                foreach (var kv in _pendingDnsQueries)
                {
                    PendingDnsEntry entry = kv.Value;
                    long age = nowTicks - entry.SentUtcTicks;
                    if (age >= ttlTicks)
                    {
                        PendingDnsEntry rem;
                        _pendingDnsQueries.TryRemove(kv.Key, out rem);
                        continue;
                    }

                    if (age >= triggerTicks)
                    {
                        PendingDnsEntry rem;
                        if (_pendingDnsQueries.TryRemove(kv.Key, out rem) &&
                            Interlocked.CompareExchange(ref rem.RescuedFlag, 1, 0) == 0)
                        {
                            if (_running && !ShouldPassthroughForVpn(rem.BaseAddr.NetworkIfIdx))
                            {
                                TriggerDnsRescueForWaiter(
                                    rem.Qname, rem.Qtype, rem.TxId,
                                    rem.OrigQueryPkt, rem.QueryMeta, rem.QuestionWire,
                                    rem.BaseAddr, rem.DnsHandle, null, suppressOnFailure: false,
                                    triggerReason: "drop");
                            }
                        }
                    }
                    else
                    {
                        long remMs = Math.Max(50, (triggerTicks - age) / TimeSpan.TicksPerMillisecond);
                        if (remMs < minRemainingMs) minRemainingMs = remMs;
                    }
                }

                if (_running && !_pendingDnsQueries.IsEmpty)
                {
                    lock (_dnsTimerLock)
                    {
                        if (_running && !_pendingDnsQueries.IsEmpty && !_dnsSilentDropTimerArmed && _dnsSilentDropTimer != null)
                        {
                            _dnsSilentDropTimerArmed = true;
                            int dueMs = (minRemainingMs < long.MaxValue)
                                ? (int)Math.Min(DnsSilentDropTriggerMs, Math.Max(50, minRemainingMs))
                                : DnsSilentDropTriggerMs;
                            try { _dnsSilentDropTimer.Change(dueMs, Timeout.Infinite); } catch { }
                        }
                    }
                }
            }
            catch { }
        }

        internal static bool ShouldEmitDnsRescueReply(LocalAuthResult res, bool suppressOnFailure)
        {
            bool rescueFailed = (res == null || res.Status == LocalAuthStatus.Failed);
            return !rescueFailed || suppressOnFailure;
        }

        private void EmitDnsFailureFallbackForWaiter(DnsRescueWaiter w, byte[] replyScratch)
        {
            if (w == null) return;
            WinDivertAddress bAddr = w.BaseAddr;
            if (w.FallbackToNoErrorOnFailure)
            {
                if (w.FallbackOriginalInboundPkt != null && w.FallbackOriginalInboundPkt.Length >= 28)
                {
                    TrySendDnsRaw(w.DnsHandle, w.FallbackOriginalInboundPkt, (uint)w.FallbackOriginalInboundPkt.Length, ref bAddr);
                    return;
                }
                byte[] emptyWire = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(w.QuestionWire, 0, w.QuestionWire.Length);
                InjectWireReplyForQuery(w.DnsHandle, w.OrigQueryPkt, w.QueryMeta, emptyWire, w.TxId, ref bAddr, replyScratch);
                return;
            }
            if (w.SuppressOnFailure)
            {
                byte[] sfWire = PacketDesyncCodec.BuildDnsServFailWire(w.QuestionWire, 0, w.QuestionWire.Length);
                InjectWireReplyForQuery(w.DnsHandle, w.OrigQueryPkt, w.QueryMeta, sfWire, w.TxId, ref bAddr, replyScratch);
            }
        }

        private void TriggerDnsRescueForWaiter(
            string qname, ushort qtype, ushort txId,
            byte[] origQueryPkt, in ParsedPacket queryMeta, byte[] questionWire,
            WinDivertAddress baseAddr, IntPtr hDns, byte[] replyScratch, bool suppressOnFailure,
            bool fallbackToNoErrorOnFailure = false, byte[] fallbackOriginalInboundPkt = null, int failedRetryMinAgeMs = 0,
            string triggerReason = null)
        {
            if (!_running || string.IsNullOrEmpty(qname) || origQueryPkt == null || questionWire == null) return;

            // Fast-path: HTTPS(65), SVCB(64), or AAAA(28) on IPv4-only -> <0.1ms empty NOERROR+SOA
            if (ShouldFastEmptyNoError(qtype))
            {
                byte[] emptyWire = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(questionWire, 0, questionWire.Length);
                InjectWireReplyForQuery(hDns, origQueryPkt, queryMeta, emptyWire, txId, ref baseAddr, replyScratch);
                return;
            }

            // Fast-path: cached rescue hit by (qname, qtype)
            LocalAuthResult cached;
            if (LocalAuthoritativeDns.TryGetCachedRescue(qname, qtype, out cached, failedRetryMinAgeMs) && cached != null)
            {
                bool rescueFailed = cached.Status == LocalAuthStatus.Failed;
                if (rescueFailed)
                {
                    if (fallbackToNoErrorOnFailure)
                    {
                        var fbWaiter = new DnsRescueWaiter
                        {
                            TxId = txId,
                            OrigQueryPkt = origQueryPkt,
                            QueryMeta = queryMeta,
                            QuestionWire = questionWire,
                            BaseAddr = baseAddr,
                            DnsHandle = hDns,
                            SuppressOnFailure = false,
                            FallbackToNoErrorOnFailure = true,
                            FallbackOriginalInboundPkt = fallbackOriginalInboundPkt
                        };
                        EmitDnsFailureFallbackForWaiter(fbWaiter, replyScratch);
                        return;
                    }
                    if (!ShouldEmitDnsRescueReply(cached, suppressOnFailure))
                        return; // Silent-drop during Failed cooldown: let slow healthy ISP reply arrive undisturbed
                }
                if (qtype == 1 && cached.Status == LocalAuthStatus.SuccessIps &&
                    cached.Addresses != null && cached.Addresses.Length > 0 &&
                    PacketDesyncCodec.IsGoogleVideoOrCdnHost(qname))
                {
                    TryProactivelyPrePromoteGgcFromAuthAddresses(qname, cached.Addresses, CurrentUtcTicks());
                }
                byte[] wire = BuildWireReplyForAuthResult(cached, questionWire, qtype, txId);
                InjectWireReplyForQuery(hDns, origQueryPkt, queryMeta, wire, txId, ref baseAddr, replyScratch);
                return;
            }

            string qLower = qname.ToLowerInvariant();
            var key = new DnsRescueKey(qLower, qtype);
            var waiter = new DnsRescueWaiter
            {
                TxId = txId,
                OrigQueryPkt = origQueryPkt,
                QueryMeta = queryMeta,
                QuestionWire = questionWire,
                BaseAddr = baseAddr,
                DnsHandle = hDns,
                SuppressOnFailure = suppressOnFailure,
                FallbackToNoErrorOnFailure = fallbackToNoErrorOnFailure,
                FallbackOriginalInboundPkt = fallbackOriginalInboundPkt,
                TriggerReason = triggerReason
            };

            for (int attempt = 0; attempt < 2; attempt++)
            {
                InFlightDnsRescue existing;
                if (_inFlightDnsRescues.TryGetValue(key, out existing))
                {
                    bool joined = false;
                    lock (existing.Sync)
                    {
                        if (!existing.Completed)
                        {
                            if (suppressOnFailure) existing.HasSuppressedWaiter = true;
                            if (fallbackToNoErrorOnFailure) existing.HasEmptyNoErrorWaiter = true;
                            if (string.IsNullOrEmpty(existing.TriggerReason) && !string.IsNullOrEmpty(triggerReason))
                                existing.TriggerReason = triggerReason;
                            if (existing.Waiters.Count < MaxInFlightDnsWaiters)
                            {
                                existing.Waiters.Add(waiter);
                            }
                            joined = true;
                        }
                    }
                    if (joined) return;
                    // Completed concurrently -> re-check cache immediately
                    if (LocalAuthoritativeDns.TryGetCachedRescue(qLower, qtype, out cached, failedRetryMinAgeMs) && cached != null)
                    {
                        if (cached.Status == LocalAuthStatus.Failed)
                        {
                            if (fallbackToNoErrorOnFailure)
                            {
                                EmitDnsFailureFallbackForWaiter(waiter, replyScratch);
                                return;
                            }
                            if (!ShouldEmitDnsRescueReply(cached, suppressOnFailure))
                                return;
                        }
                        if (qtype == 1 && cached.Status == LocalAuthStatus.SuccessIps &&
                            cached.Addresses != null && cached.Addresses.Length > 0 &&
                            PacketDesyncCodec.IsGoogleVideoOrCdnHost(qLower))
                        {
                            TryProactivelyPrePromoteGgcFromAuthAddresses(qLower, cached.Addresses, CurrentUtcTicks());
                        }
                        byte[] wire = BuildWireReplyForAuthResult(cached, questionWire, qtype, txId);
                        InjectWireReplyForQuery(hDns, origQueryPkt, queryMeta, wire, txId, ref baseAddr, replyScratch);
                        return;
                    }
                }

                if ((Interlocked.Increment(ref _hotMapInsertTick) & 63) == 0 && _inFlightDnsRescues.Count >= MaxInFlightDnsRescues)
                {
                    EmitDnsFailureFallbackForWaiter(waiter, replyScratch);
                    return;
                }

                var fresh = new InFlightDnsRescue
                {
                    HasSuppressedWaiter = suppressOnFailure,
                    HasEmptyNoErrorWaiter = fallbackToNoErrorOnFailure,
                    FailedRetryMinAgeMs = failedRetryMinAgeMs,
                    TriggerReason = triggerReason
                };
                fresh.Waiters.Add(waiter);
                InFlightDnsRescue actual = _inFlightDnsRescues.GetOrAdd(key, fresh);
                if (ReferenceEquals(actual, fresh))
                {
                    DispatchAuthoritativeRescueAsync(key, fresh);
                    return;
                }
            }

            // Extremely rare double-race fallback
            EmitDnsFailureFallbackForWaiter(waiter, replyScratch);
        }

        private void DispatchAuthoritativeRescueAsync(DnsRescueKey key, InFlightDnsRescue rescue)
        {
            CancellationTokenSource stopCtsSnap = Volatile.Read(ref _stopCts);
            CancellationToken stopToken = stopCtsSnap != null ? stopCtsSnap.Token : CancellationToken.None;
            Task _ = RunAuthoritativeRescueBoundedAsync(key, rescue, stopToken);
        }

        private async Task RunAuthoritativeRescueBoundedAsync(DnsRescueKey key, InFlightDnsRescue rescue, CancellationToken stopToken)
        {
            bool acquired = false;
            LocalAuthResult res = null;
            try
            {
                acquired = await _dnsRescueConcurrency.WaitAsync(DnsRescueQueueWaitTimeoutMs, stopToken).ConfigureAwait(false);
                if (!acquired || !_running || stopToken.IsCancellationRequested)
                    return;
                res = await Task.Run(() =>
                    LocalAuthoritativeDns.Resolve(
                        key.QnameLower, key.Qtype, DnsRescueBudgetMs, rescue.FailedRetryMinAgeMs)).ConfigureAwait(false);
            }
            catch { }
            finally
            {
                if (acquired)
                {
                    try { _dnsRescueConcurrency.Release(); } catch { }
                }
                CompleteInFlightDnsRescue(key, rescue, res);
            }
        }

        private void CompleteInFlightDnsRescue(DnsRescueKey key, InFlightDnsRescue rescue, LocalAuthResult res)
        {
            List<DnsRescueWaiter> waitersSnapshot;
            lock (rescue.Sync)
            {
                rescue.Completed = true;
                waitersSnapshot = new List<DnsRescueWaiter>(rescue.Waiters);
                rescue.Waiters.Clear();
            }

            InFlightDnsRescue cur;
            if (_inFlightDnsRescues.TryGetValue(key, out cur) && ReferenceEquals(cur, rescue))
            {
                _inFlightDnsRescues.TryRemove(key, out cur);
            }

            if (!_running || waitersSnapshot.Count == 0) return;

            if (res != null && res.Status == LocalAuthStatus.SuccessIps && res.Addresses != null && res.Addresses.Length > 0)
            {
                Interlocked.Increment(ref _dnsRescuedCount);
                long nowTicks = DateTime.UtcNow.Ticks;
                if (key.Qtype == 1 && PacketDesyncCodec.IsGoogleVideoOrCdnHost(key.QnameLower))
                {
                    TryProactivelyPrePromoteGgcFromAuthAddresses(key.QnameLower, res.Addresses, nowTicks);
                }
                if (Interlocked.CompareExchange(ref _dnsRescueFirstLogEmitted, 1, 0) == 0)
                {
                    Log("Локальный резолвер активен (без сторонних DNS).");
                }
            }

            bool rescueFailed = (res == null || res.Status == LocalAuthStatus.Failed);
            byte[] replyScratch = new byte[2048];
            for (int i = 0; i < waitersSnapshot.Count; i++)
            {
                if (!_running) break;
                DnsRescueWaiter w = waitersSnapshot[i];
                if (rescueFailed)
                {
                    try
                    {
                        if (w.FallbackToNoErrorOnFailure || ShouldEmitDnsRescueReply(res, w.SuppressOnFailure))
                        {
                            EmitDnsFailureFallbackForWaiter(w, replyScratch);
                        }
                    }
                    catch { }
                    continue;
                }
                try
                {
                    byte[] wire = BuildWireReplyForAuthResult(res, w.QuestionWire, key.Qtype, w.TxId);
                    WinDivertAddress bAddr = w.BaseAddr;
                    InjectWireReplyForQuery(w.DnsHandle, w.OrigQueryPkt, w.QueryMeta, wire, w.TxId, ref bAddr, replyScratch);
                }
                catch { }
            }
        }

        /// <summary>
        /// Dedicated Reactive-Only DNS Rescue Plane loop (Handle 3, Priority 10):
        /// Zero-3rdParty local authoritative NSDI DNS bypass via official IANA Root -> TLD -> Auth NS.
        /// </summary>
        private void DnsCaptureLoop()
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            byte[] recvBuf = new byte[65536];
            byte[] replyScratch = new byte[2048];
            int errStreak = 0;
            int insBufStreak = 0;

            while (_running)
            {
                try
                {
                    IntPtr h;
                    lock (_dnsSendLock) { h = _dnsHandle; }
                    if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue) break;

                    WinDivertAddress addr = default(WinDivertAddress);
                    uint recvLen;
                    if (!WinDivertNative.WinDivertRecv(h, recvBuf, (uint)recvBuf.Length, out recvLen, ref addr))
                    {
                        int recvErr = Marshal.GetLastWin32Error();
                        if (!_running || IsFatalWinDivertError(recvErr))
                        {
                            if (_running && IsFatalWinDivertError(recvErr))
                            {
                                _dnsFatalExit = true;
                                _dnsNeedsSelfHeal = true;
                            }
                            break;
                        }
                        if (recvErr == 122) // ERROR_INSUFFICIENT_BUFFER — never trigger self-heal
                        {
                            if (++insBufStreak > 16) Thread.Sleep(1);
                            continue;
                        }
                        insBufStreak = 0;
                        if (++errStreak >= 64)
                        {
                            _dnsNeedsSelfHeal = true;
                            break;
                        }
                        if (errStreak > 16) Thread.Sleep(1);
                        continue;
                    }
                    errStreak = 0;
                    insBufStreak = 0;
                    Interlocked.Exchange(ref _dnsProcStartTicks, DateTime.UtcNow.Ticks);
                    try
                    {
                        NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
                        RefreshVpnSymbiosisIfNeeded(false);

                        int singleLen = (int)recvLen;
                        if (singleLen <= 0) continue;

                        if (ShouldPassthroughForVpn(addr.NetworkIfIdx))
                        {
                            TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                            continue;
                        }

                        ParsedPacket pkt;
                        if (!ParsedPacket.TryParse(recvBuf, singleLen, out pkt) || pkt.Protocol != 17)
                        {
                            TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                            continue;
                        }

                        if (addr.Outbound)
                        {
                            // Self-loop defense-in-depth alongside kernel TTL != 117
                            if (pkt.DstPort != 53 || LocalAuthoritativeDns.IsOwnResolverUdpPort(pkt.SrcPort))
                            {
                                TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            ushort txId, qtype, qclass;
                            string qname;
                            if (!PacketDesyncCodec.TryParseDnsQuery(recvBuf, pkt.PayloadOffset, pkt.PayloadLength,
                                    out txId, out qname, out qtype, out qclass) ||
                                qclass != 1 || !IsInterceptableDnsQtype(qtype) || IsAlwaysExcludedDnsDomain(qname))
                            {
                                TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            // Universal IPv4-only AAAA(28) fast-strip BEFORE IsPureDomesticDomain (V4.3.0):
                            // Eliminates +200..1054ms dead fe80:: IPv6 SYN_RETX stalls on domestic .ru sites when host has no global IPv6,
                            // while leaving domestic HTTPS(65)/SVCB(64) untouched so native HTTP/3 (e.g. ya.ru) stays fast!
                            if (qtype == 28 && !DohResolver.HasGlobalIpv6Connectivity())
                            {
                                byte[] emptyWire6 = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(recvBuf, pkt.PayloadOffset, pkt.PayloadLength);
                                if (InjectWireReplyForQuery(h, recvBuf, pkt, emptyWire6, txId, ref addr, replyScratch))
                                    continue;
                            }

                            if (PacketDesyncCodec.IsPureDomesticDomain(qname))
                            {
                                TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            // Outbound fast-path #1: (qname, qtype) cached rescue hit (<0.1ms)
                            // During 15s Failed cooldown, NEVER drop/SERVFAIL outbound — pass straight to ISP DNS (0ms) without re-arming silent-drop timer!
                            bool inFailureCooldown = false;
                            LocalAuthResult cached;
                            if (LocalAuthoritativeDns.TryGetCachedRescue(qname, qtype, out cached) && cached != null)
                            {
                                if (cached.Status != LocalAuthStatus.Failed)
                                {
                                    byte[] qWire;
                                    if (TryExtractCleanQuestionWire(recvBuf, pkt.PayloadOffset, pkt.PayloadLength, out qWire))
                                    {
                                        if (qtype == 1 && cached.Status == LocalAuthStatus.SuccessIps &&
                                            cached.Addresses != null && cached.Addresses.Length > 0 &&
                                            PacketDesyncCodec.IsGoogleVideoOrCdnHost(qname))
                                        {
                                            TryProactivelyPrePromoteGgcFromAuthAddresses(qname, cached.Addresses, CurrentUtcTicks());
                                        }
                                        byte[] wire = BuildWireReplyForAuthResult(cached, qWire, qtype, txId);
                                        if (InjectWireReplyForQuery(h, recvBuf, pkt, wire, txId, ref addr, replyScratch))
                                            continue;
                                    }
                                }
                                else
                                {
                                    inFailureCooldown = true;
                                }
                            }

                            // Outbound fast-path #2: Universal <0.1ms empty NOERROR+SOA for HTTPS(65)/SVCB(64) & IPv6-less AAAA(28)
                            // on ALL non-excluded foreign domains (zero alpn=h3 QUIC traps & zero dead IPv6 connects on cold hosts)
                            if (ShouldFastEmptyNoError(qtype))
                            {
                                byte[] emptyWire = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(recvBuf, pkt.PayloadOffset, pkt.PayloadLength);
                                if (InjectWireReplyForQuery(h, recvBuf, pkt, emptyWire, txId, ref addr, replyScratch))
                                    continue;
                            }

                            // Outbound fast-path #3: coalesce retries directly onto an active inbound-suppressed or ECS rescue
                            var rescueKey = new DnsRescueKey(qname.ToLowerInvariant(), qtype);
                            InFlightDnsRescue activeRescue;
                            if (!inFailureCooldown && _inFlightDnsRescues.TryGetValue(rescueKey, out activeRescue))
                            {
                                byte[] qWire;
                                if (TryExtractCleanQuestionWire(recvBuf, pkt.PayloadOffset, pkt.PayloadLength, out qWire))
                                {
                                    byte[] pktCopy = new byte[singleLen];
                                    Buffer.BlockCopy(recvBuf, 0, pktCopy, 0, singleLen);
                                    var waiter = new DnsRescueWaiter
                                    {
                                        TxId = txId,
                                        OrigQueryPkt = pktCopy,
                                        QueryMeta = pkt,
                                        QuestionWire = qWire,
                                        BaseAddr = addr,
                                        DnsHandle = h,
                                        SuppressOnFailure = true
                                    };
                                    bool joined = false;
                                    lock (activeRescue.Sync)
                                    {
                                        if (!activeRescue.Completed && (activeRescue.HasSuppressedWaiter || activeRescue.HasEmptyNoErrorWaiter))
                                        {
                                            if (!activeRescue.HasSuppressedWaiter && activeRescue.HasEmptyNoErrorWaiter)
                                            {
                                                waiter.SuppressOnFailure = false;
                                                waiter.FallbackToNoErrorOnFailure = true;
                                            }
                                            if (activeRescue.Waiters.Count < MaxInFlightDnsWaiters)
                                            {
                                                activeRescue.Waiters.Add(waiter);
                                            }
                                            joined = true;
                                        }
                                    }
                                    if (joined) continue;

                                    if (LocalAuthoritativeDns.TryGetCachedRescue(qname, qtype, out cached) &&
                                        cached != null && cached.Status != LocalAuthStatus.Failed)
                                    {
                                        byte[] wire = BuildWireReplyForAuthResult(cached, qWire, qtype, txId);
                                        if (InjectWireReplyForQuery(h, recvBuf, pkt, wire, txId, ref addr, replyScratch))
                                            continue;
                                    }
                                }
                            }

                            // Silent-drop tracking ONLY for local/link-local/active-OS-configured DNS servers (V4.3.0):
                            // prevents random dead external resolvers from polluting RescuedAnswerCache on healthy domains.
                            if (!inFailureCooldown && ShouldTrackSilentDropForDnsDst(pkt))
                            {
                                byte[] qWire;
                                if (TryExtractCleanQuestionWire(recvBuf, pkt.PayloadOffset, pkt.PayloadLength, out qWire))
                                {
                                    byte[] pktCopy = new byte[singleLen];
                                    Buffer.BlockCopy(recvBuf, 0, pktCopy, 0, singleLen);
                                    TrackPendingDnsQuery(pkt.SrcPort, txId, qname, qtype, pktCopy, pkt, qWire, addr, h);
                                }
                            }

                            // Reactive-only: pass uncached outbound query straight to system/router DNS (0ms)
                            TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                        }
                        else
                        {
                            // INBOUND UDP:53
                            if (pkt.SrcPort != 53 || LocalAuthoritativeDns.IsOwnResolverUdpPort(pkt.DstPort))
                            {
                                TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            ushort txId, flags, anCount, nsCount, arCount, qtype, qclass;
                            int rcode;
                            bool truncated;
                            string qname;
                            if (!PacketDesyncCodec.TryInspectDnsReplyHeaderEx(
                                    recvBuf, pkt.PayloadOffset, pkt.PayloadLength,
                                    out txId, out flags, out rcode, out truncated,
                                    out anCount, out nsCount, out arCount,
                                    out qname, out qtype, out qclass) ||
                                qclass != 1)
                            {
                                TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            // An inbound response arrived -> cancel silent-drop tracking for this (clientPort, txId)
                            PendingDnsEntry pending = PopPendingDnsQuery(pkt.DstPort, txId);

                            // Passively learn domestic IPv4s from healthy inbound A replies so cold domestic Chrome PQ Seg-1 stays 0ms untouched!
                            if (qtype == 1 && rcode == 0 && anCount > 0 && PacketDesyncCodec.IsPureDomesticDomain(qname))
                            {
                                RecordPassiveDomesticIpsFromDnsReply(recvBuf, pkt.PayloadOffset, pkt.PayloadLength, qname, CurrentUtcTicks());
                                TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            if (!IsInterceptableDnsQtype(qtype) || IsDnsRescueExcludedDomain(qname))
                            {
                                TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            bool isBareFakeNx = PacketDesyncCodec.IsBareFakeNxDomainReply(
                                recvBuf, pkt.PayloadOffset, pkt.PayloadLength, out _, out _, out _);
                            bool isSinkhole = !isBareFakeNx && rcode == 0 && anCount > 0 &&
                                PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(recvBuf, pkt.PayloadOffset, pkt.PayloadLength, qname);
                            bool isForeignServFailOrRefused = !isBareFakeNx && !isSinkhole && (rcode == 2 || rcode == 5);
                            bool isEmptyNoErrorA = !isBareFakeNx && !isSinkhole && !isForeignServFailOrRefused &&
                                qtype == 1 && rcode == 0 &&
                                ShouldTriggerEmptyNoErrorARescueForTest(qname, anCount, nsCount) &&
                                PacketDesyncCodec.HasNoMatchingAddressRecordsInDnsReply(
                                    recvBuf, pkt.PayloadOffset, pkt.PayloadLength, 1);

                            if (!isBareFakeNx && !isSinkhole && !isForeignServFailOrRefused && !isEmptyNoErrorA)
                            {
                                // Proactively pre-promote EU/Google-ASN GGC /24s BEFORE Chrome's first SYN (local ISP-GGCs stay 0ms direct!)
                                if (qtype == 1 && rcode == 0 && anCount > 0 && PacketDesyncCodec.IsGoogleVideoOrCdnHost(qname))
                                {
                                    TryProactivelyPrePromoteGgcFromDnsReply(recvBuf, pkt.PayloadOffset, pkt.PayloadLength, qname, CurrentUtcTicks());
                                }
                                // Healthy NOERROR (with valid A/AAAA records) or genuine NXDOMAIN (NS>=1 SOA) -> 0ms passthrough
                                TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            // HOLD/SUPPRESS forged/poisoned/empty-NODATA inbound reply before tcpip.sys/Dnscache sees it!
                            byte[] origQueryPkt;
                            ParsedPacket queryMeta;
                            byte[] questionWire;
                            if (pending != null && pending.OrigQueryPkt != null && pending.QuestionWire != null)
                            {
                                origQueryPkt = pending.OrigQueryPkt;
                                queryMeta = pending.QueryMeta;
                                questionWire = pending.QuestionWire;
                            }
                            else if (!TryBuildSyntheticOutboundQueryFromInbound(
                                         recvBuf, singleLen, pkt, txId,
                                         out origQueryPkt, out queryMeta, out questionWire))
                            {
                                // If empty NOERROR A couldn't reconstruct question, pass original reply cleanly; never release fake NXDOMAIN
                                if (isEmptyNoErrorA)
                                    TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            if (isEmptyNoErrorA)
                            {
                                byte[] origInboundCopy = new byte[singleLen];
                                Buffer.BlockCopy(recvBuf, 0, origInboundCopy, 0, singleLen);
                                TriggerDnsRescueForWaiter(
                                    qname, qtype, txId,
                                    origQueryPkt, queryMeta, questionWire,
                                    addr, h, replyScratch,
                                    suppressOnFailure: false,
                                    fallbackToNoErrorOnFailure: true,
                                    fallbackOriginalInboundPkt: origInboundCopy,
                                    failedRetryMinAgeMs: 0,
                                    triggerReason: "empty");
                            }
                            else
                            {
                                string dnsReason = isBareFakeNx ? "NX" : (isSinkhole ? "sink" : "SF");
                                TriggerDnsRescueForWaiter(
                                    qname, qtype, txId,
                                    origQueryPkt, queryMeta, questionWire,
                                    addr, h, replyScratch,
                                    suppressOnFailure: true,
                                    fallbackToNoErrorOnFailure: false,
                                    fallbackOriginalInboundPkt: null,
                                    failedRetryMinAgeMs: 0,
                                    triggerReason: dnsReason);
                            }
                        }
                    }
                    catch
                    {
                        try
                        {
                            TrySendDnsRaw(h, recvBuf, recvLen, ref addr);
                        }
                        catch { }
                    }
                    finally
                    {
                        long dnsDone = DateTime.UtcNow.Ticks;
                        Interlocked.Exchange(ref _dnsProcStartTicks, 0);
                        Interlocked.Exchange(ref _dnsHeartbeatTicks, dnsDone);
                    }
                }
                catch
                {
                    Interlocked.Exchange(ref _dnsProcStartTicks, 0);
                    if (!_running) break;
                    try { Thread.Sleep(1); } catch { }
                }
            }
        }

        /// <summary>
        /// High-Speed Main Data Plane loop (Handle 1, Priority 0):
        /// Batched WinDivertRecvEx + single-pass checksums + batched WinDivertSendEx,
        /// inbound ServerHello strategy locking, inbound Discord Voice reply tracking,
        /// and zero-alloc hot-path passthrough.
        /// </summary>
        private void FlushMainPassthroughBatch()
        {
            IntPtr h = _handle;
            if (h != IntPtr.Zero && h != WinDivertNative.InvalidHandleValue && _mainPassCount > 0 && _mainPassBytes > 0)
            {
                FlushPassthroughBatch(h, null, _mainPassBuf, ref _mainPassBytes, _mainPassAddrs, ref _mainPassCount, _mainPassFallbackScratch);
            }
        }

        private void PacketCaptureLoop()
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            byte[] recvBuf = new byte[131072];
            byte[] pktScratch = new byte[131072];
            byte[] passBuf = _mainPassBuf;
            byte[] passFallbackScratch = _mainPassFallbackScratch;
            WinDivertAddress[] recvAddrs = new WinDivertAddress[32];
            WinDivertAddress[] passAddrs = _mainPassAddrs;
            _mainPassBytes = 0;
            _mainPassCount = 0;
            bool useLegacyRecv = false;
            int singleRecvCountdown = 0;
            int errStreak = 0;
            int insBufStreak = 0;

            while (_running)
            {
                try
                {
                IntPtr h = _handle;
                if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue) break;

                uint recvLen;
                int pktCount;
                int recvErr;
                bool tempSingleRecv = useLegacyRecv || singleRecvCountdown > 0;
                bool permanentLegacy = useLegacyRecv;
                if (!ReceiveBatchWithFallback(h, recvBuf, recvAddrs, ref tempSingleRecv, out recvLen, out pktCount, out recvErr))
                {
                    if (!permanentLegacy && tempSingleRecv && recvErr == 87)
                    {
                        useLegacyRecv = true;
                    }
                    if (!_running || IsFatalWinDivertError(recvErr))
                    {
                        if (_running && IsFatalWinDivertError(recvErr))
                        {
                            _mainFatalExit = true;
                            _mainNeedsSelfHeal = true;
                        }
                        break;
                    }
                    if (recvErr == 122) // ERROR_INSUFFICIENT_BUFFER — never count toward self-heal teardown
                    {
                        if (++insBufStreak > 16) Thread.Sleep(1);
                        continue;
                    }
                    insBufStreak = 0;
                    if (++errStreak >= 64)
                    {
                        _mainNeedsSelfHeal = true;
                        break;
                    }
                    if (errStreak > 16) Thread.Sleep(1);
                    continue;
                }
                if (!permanentLegacy && tempSingleRecv && singleRecvCountdown == 0)
                {
                    // Win32 error 87 inside ReceiveBatchWithFallback permanently flipped tempSingleRecv -> latch useLegacyRecv
                    useLegacyRecv = true;
                }
                else if (singleRecvCountdown > 0)
                {
                    singleRecvCountdown--;
                }
                errStreak = 0;
                insBufStreak = 0;
                Interlocked.Exchange(ref _mainProcStartTicks, DateTime.UtcNow.Ticks);
                try
                {
                NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
                RefreshVpnSymbiosisIfNeeded(false);

                // V5.2.0 Zero-Copy Fast-Path Batch Passthrough for bulk outbound TLS data:
                // Checks _trueMultiSegPqFlows.IsEmpty (NOT _multiSegHelloEnds.IsEmpty!) so single-seg handshakes
                // never disable zero-copy bulk TLS globally for concurrent tabs!
                if (_trueMultiSegPqFlows.IsEmpty &&
                    CanZeroCopyFastPathBulkTlsBatch(recvBuf, (int)recvLen, recvAddrs, pktCount))
                {
                    uint fastSent;
                    bool fastOk = pktCount == 1
                        ? WinDivertNative.WinDivertSend(h, recvBuf, recvLen, out fastSent, ref recvAddrs[0])
                        : WinDivertNative.WinDivertSendEx(
                            h, recvBuf, recvLen, out fastSent, 0,
                            recvAddrs, (uint)(pktCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                    if (fastOk)
                    {
                        Interlocked.Add(ref _zeroCopyBulkPassthroughPackets, pktCount);
                        continue;
                    }
                }

                int offset = 0;
                _mainPassBytes = 0;
                _mainPassCount = 0;

                for (int pi = 0; pi < pktCount && offset < (int)recvLen; pi++)
                {
                    int remaining = (int)recvLen - offset;
                    bool isLast = (pi == pktCount - 1);
                    int singleLen = pktCount == 1
                        ? (int)recvLen
                        : PacketDesyncCodec.DetermineBatchPacketLength(recvBuf, offset, remaining, isLast);
                    if (singleLen <= 0 || singleLen > remaining)
                    {
                        bool lsoTransientFallback = false;
                        if (ShouldFallbackToSingleRecvOnBatchLen(pktCount, singleLen, ref lsoTransientFallback))
                        {
                            // Auto-recovering LSOv2 fallback: drain 32 single-packet receives then automatically resume WinDivertRecvEx batching!
                            singleRecvCountdown = LsoSingleRecvRecoveryPackets;
                            long fbCount = Interlocked.Increment(ref _lsoBatchFallbackCount);
                            if (fbCount == 1)
                            {
                                Log("WinDivert LSOv2 batch fallback: кратковременный одиночный WinDivertRecv (32 пакета с автовозвратом в batch).");
                            }
                            if (isLast && remaining >= 20)
                            {
                                singleLen = remaining;
                            }
                            else
                            {
                                FlushPassthroughBatch(h, null, passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                                break;
                            }
                        }
                        else
                        {
                            break;
                        }
                    }

                    int pktStart = offset;
                    WinDivertAddress addr = recvAddrs[pi];
                    offset += singleLen;

                    if (ShouldPassthroughForVpn(addr.NetworkIfIdx))
                    {
                        EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                            passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                        continue;
                    }

                    byte[] buf = recvBuf;
                    if (pktCount > 1)
                    {
                        Buffer.BlockCopy(recvBuf, pktStart, pktScratch, 0, singleLen);
                        buf = pktScratch;
                    }

                    try
                    {
                        ParsedPacket pkt;
                        if (!ParsedPacket.TryParse(buf, singleLen, out pkt))
                        {
                            EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                            continue;
                        }

                        // 1. Inbound TCP (SYN+ACK AutoTTL, RST instant rotation, TLS ServerHello strategy lock) -> pass untouched
                        if (!addr.Outbound && pkt.Protocol == 6)
                        {
                            if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
                            {
                                ObserveInboundTcpRst(pkt, DateTime.UtcNow.Ticks);
                            }
                            else if ((pkt.TcpFlags & (PacketDesyncCodec.TcpFlagSyn | PacketDesyncCodec.TcpFlagAck)) ==
                                     (PacketDesyncCodec.TcpFlagSyn | PacketDesyncCodec.TcpFlagAck))
                            {
                                ObserveInboundSynAck(pkt, CurrentUtcTicks());
                            }
                            else if (IsTlsServerHelloPacket(buf, singleLen, pkt))
                            {
                                ObserveInboundServerHello(pkt, CurrentUtcTicks());
                            }
                            else if (IsTlsFatalAlertPacket(buf, singleLen, pkt))
                            {
                                ObserveInboundTlsFatalAlert(buf, singleLen, pkt, CurrentUtcTicks());
                            }
                            else if (IsHttpResponseOnTlsPort(buf, singleLen, pkt))
                            {
                                int httpRstLen;
                                if (ObserveInboundHttpOnTlsPort(buf, singleLen, pkt, CurrentUtcTicks(), out httpRstLen))
                                {
                                    // Drop forged inbound HTTP/1.1 302 before app sees it; inject direction-preserving RST|ACK
                                    if (httpRstLen > 0)
                                    {
                                        FlushMainPassthroughBatch();
                                        InjectInboundPacket(h, null, _mainScratchRst, httpRstLen, pkt.IsIPv6, 6, ref addr);
                                    }
                                    continue;
                                }
                            }

                            EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                            continue;
                        }

                        // 1B. Inbound QUIC Long-Header Initial/Handshake learning (reject VN version==0 & Retry!)
                        if (!addr.Outbound && pkt.Protocol == 17)
                        {
                            if (!pkt.IsIPv6 && pkt.SrcPort == 443 && pkt.PayloadLength >= 120 &&
                                pkt.PayloadOffset + 5 <= singleLen &&
                                (buf[pkt.PayloadOffset] & 0xC0) == 0xC0)
                            {
                                ObserveInboundGgcQuicLongHeader(buf, singleLen, pkt, CurrentUtcTicks());
                                EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                    passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                                continue;
                            }
                            if (ObserveInboundDiscordVoicePacket(pkt, DateTime.UtcNow.Ticks))
                            {
                                FlushMainPassthroughBatch();
                                SendRaw(h, null, buf, (uint)singleLen, ref addr);
                                continue;
                            }
                            EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                            continue;
                        }

                        // 2. Zero-alloc passthrough for private/LAN/multicast destinations
                        if (PacketDesyncCodec.IsExcludedOrPrivateIp(buf, pkt))
                        {
                            EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                            continue;
                        }

                        // 3. Outbound TCP (TLS ClientHello / Strictly Tracked PQ Continuation / HTTP)
                        if (pkt.Protocol == 6 && addr.Outbound)
                        {
                            if (IsExcludedDohDest(pkt) || IsBypassOwnedFlow(pkt))
                            {
                                EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                    passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                                continue;
                            }

                            if (HandleOutboundTcp(buf, singleLen, pkt, ref addr))
                                continue;

                            EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                            continue;
                        }

                        // 4. Outbound UDP (QUIC :443 Version Negotiation + ICMP fallback, Adaptive Discord Voice)
                        if (pkt.Protocol == 17 && addr.Outbound)
                        {
                            if (IsBypassOwnedFlow(pkt))
                            {
                                EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                    passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                                continue;
                            }

                            if (HandleOutboundUdp(buf, singleLen, pkt, ref addr))
                                continue;

                            EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                            continue;
                        }

                        EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                            passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                    }
                    catch
                    {
                        try
                        {
                            FlushPassthroughBatch(h, null, passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                            SendRaw(h, null, buf, (uint)singleLen, ref addr);
                        }
                        catch { }
                    }
                }

                FlushPassthroughBatch(h, null, passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                }
                finally
                {
                    long mainDone = DateTime.UtcNow.Ticks;
                    Interlocked.Exchange(ref _mainProcStartTicks, 0);
                    Interlocked.Exchange(ref _mainHeartbeatTicks, mainDone);
                }
                }
                catch
                {
                    Interlocked.Exchange(ref _mainProcStartTicks, 0);
                    if (!_running) break;
                    try { Thread.Sleep(1); } catch { }
                }
            }
        }

        private static bool IsTlsServerHelloPacket(byte[] buf, int len, in ParsedPacket pkt)
        {
            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;
            if (plen < 11 || off + 6 > len) return false;
            return buf[off] == 0x16 && buf[off + 1] == 0x03 && buf[off + 5] == 0x02;
        }

        internal static bool CanZeroCopyFastPathBulkTlsBatch(
            byte[] recvBuf, int recvLen, WinDivertAddress[] recvAddrs, int pktCount)
        {
            if (recvBuf == null || recvAddrs == null || pktCount <= 0 || recvLen < 40 || pktCount > recvAddrs.Length)
                return false;

            int scanOff = 0;
            for (int i = 0; i < pktCount; i++)
            {
                if (!recvAddrs[i].Outbound) return false;
                int rem = recvLen - scanOff;
                int sLen = pktCount == 1
                    ? recvLen
                    : PacketDesyncCodec.DetermineBatchPacketLength(recvBuf, scanOff, rem, i == pktCount - 1);
                if (sLen <= 0 || sLen > rem) return false;

                int ver = (recvBuf[scanOff] >> 4) & 0x0F;
                int l4Off;
                int pktEnd;
                if (ver == 4)
                {
                    if (sLen < 40) return false;
                    // Reject IPv4 fragments (MF bit or non-zero fragment offset) so payload bytes are never parsed as TCP header
                    if (((recvBuf[scanOff + 6] & 0x3F) != 0) || recvBuf[scanOff + 7] != 0) return false;
                    int ihl = (recvBuf[scanOff] & 0x0F) * 4;
                    if (ihl < 20 || ihl + 20 > sLen) return false;
                    if (recvBuf[scanOff + 9] != 6) return false;
                    int ipTot = ((recvBuf[scanOff + 2] & 0xFF) << 8) | (recvBuf[scanOff + 3] & 0xFF);
                    if (ipTot < ihl + 20 || ipTot > sLen) return false;
                    l4Off = scanOff + ihl;
                    pktEnd = scanOff + ipTot;
                }
                else if (ver == 6)
                {
                    if (sLen < 60) return false;
                    if (recvBuf[scanOff + 6] != 6) return false;
                    int v6Pay = ((recvBuf[scanOff + 4] & 0xFF) << 8) | (recvBuf[scanOff + 5] & 0xFF);
                    if (v6Pay < 20 || 40 + v6Pay > sLen) return false;
                    l4Off = scanOff + 40;
                    pktEnd = scanOff + 40 + v6Pay;
                }
                else
                {
                    return false;
                }

                int dstPort = ((recvBuf[l4Off + 2] & 0xFF) << 8) | (recvBuf[l4Off + 3] & 0xFF);
                if (dstPort != 443 && dstPort != 2053 && dstPort != 2083 &&
                    dstPort != 2087 && dstPort != 2096 && dstPort != 8443)
                {
                    return false;
                }

                // Reject SYN (0x02), FIN (0x01), or RST (0x04) so RTT tracking & flow teardown always run
                if ((recvBuf[l4Off + 13] & 0x07) != 0)
                    return false;

                int tcpHdrLen = ((recvBuf[l4Off + 12] >> 4) & 0x0F) * 4;
                if (tcpHdrLen < 20 || l4Off + tcpHdrLen > pktEnd)
                    return false;

                int payOff = l4Off + tcpHdrLen;
                int payLen = pktEnd - payOff;
                if (payLen >= 6 &&
                    recvBuf[payOff] == 0x16 &&
                    recvBuf[payOff + 1] == 0x03 &&
                    recvBuf[payOff + 5] == 0x01)
                {
                    return false;
                }

                scanOff += sLen;
            }
            return scanOff == recvLen;
        }

        private static bool IsTlsFatalAlertPacket(byte[] buf, int len, ParsedPacket pkt)
        {
            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;
            if (plen < 7 || off + 7 > len) return false;
            return buf[off] == 0x15 && buf[off + 1] == 0x03 &&
                   buf[off + 3] == 0x00 && buf[off + 4] == 0x02 &&
                   buf[off + 5] == 0x02;
        }

        private static bool IsHttpResponseOnTlsPort(byte[] buf, int len, in ParsedPacket pkt)
        {
            if (pkt.SrcPort != 443) return false;
            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;
            if (plen < 12 || off + 5 > len) return false;
            return buf[off] == (byte)'H' &&
                   buf[off + 1] == (byte)'T' &&
                   buf[off + 2] == (byte)'T' &&
                   buf[off + 3] == (byte)'P' &&
                   buf[off + 4] == (byte)'/';
        }

        internal static bool ShouldFallbackToSingleRecvOnBatchLen(int pktCount, int singleLen, ref bool useLegacyRecv)
        {
            if (pktCount > 1 && singleLen == 0)
            {
                useLegacyRecv = true;
                return true;
            }
            return false;
        }

        internal static bool ShouldRetrySinglePacketRecv(int recvExWin32Error, ref bool useLegacyRecv)
        {
            if (recvExWin32Error == 87) // ERROR_INVALID_PARAMETER: permanently fall back to WinDivertRecv
            {
                useLegacyRecv = true;
                return true;
            }
            if (recvExWin32Error == 122) // ERROR_INSUFFICIENT_BUFFER: one-shot single-packet drain without self-heal teardown!
            {
                return true;
            }
            return false;
        }

        private static bool ReceiveBatchWithFallback(
            IntPtr h, byte[] recvBuf, WinDivertAddress[] addrs, ref bool useLegacyRecv,
            out uint recvLen, out int pktCount, out int win32Err)
        {
            win32Err = 0;
            if (!useLegacyRecv)
            {
                uint addrBytes = (uint)(addrs.Length * WinDivertNative.AddressSizeBytes);
                if (WinDivertNative.WinDivertRecvEx(h, recvBuf, (uint)recvBuf.Length, out recvLen, 0, addrs, ref addrBytes, IntPtr.Zero))
                {
                    int n = (int)(addrBytes / WinDivertNative.AddressSizeBytes);
                    pktCount = n > 0 ? n : 1;
                    return true;
                }
                win32Err = Marshal.GetLastWin32Error();
                if (!ShouldRetrySinglePacketRecv(win32Err, ref useLegacyRecv))
                {
                    pktCount = 0;
                    return false;
                }
            }

            WinDivertAddress singleAddr = default(WinDivertAddress);
            if (WinDivertNative.WinDivertRecv(h, recvBuf, (uint)recvBuf.Length, out recvLen, ref singleAddr))
            {
                addrs[0] = singleAddr;
                pktCount = 1;
                return true;
            }
            win32Err = Marshal.GetLastWin32Error();
            pktCount = 0;
            return false;
        }

        private void EnqueueOrSendPassthroughSlice(
            IntPtr h, object sendLock, byte[] srcBuf, int srcOffset, int pktLen, ref WinDivertAddress addr, int batchPktCount,
            byte[] passBuf, ref int passBytes, WinDivertAddress[] passAddrs, ref int passCount, byte[] singleCopyScratch)
        {
            if (batchPktCount <= 1 && passCount == 0 && srcOffset == 0)
            {
                SendRaw(h, sendLock, srcBuf, (uint)pktLen, ref addr);
                return;
            }

            if (passCount >= passAddrs.Length || passBytes + pktLen > passBuf.Length)
            {
                FlushPassthroughBatch(h, sendLock, passBuf, ref passBytes, passAddrs, ref passCount, singleCopyScratch);
            }

            if (pktLen > passBuf.Length)
            {
                if (srcOffset == 0)
                {
                    SendRaw(h, sendLock, srcBuf, (uint)pktLen, ref addr);
                }
                else
                {
                    byte[] exact = new byte[pktLen];
                    Buffer.BlockCopy(srcBuf, srcOffset, exact, 0, pktLen);
                    SendRaw(h, sendLock, exact, (uint)pktLen, ref addr);
                }
                return;
            }

            Buffer.BlockCopy(srcBuf, srcOffset, passBuf, passBytes, pktLen);
            passAddrs[passCount++] = addr;
            passBytes += pktLen;
        }

        private void FlushPassthroughBatch(
            IntPtr h, object sendLock, byte[] passBuf, ref int passBytes, WinDivertAddress[] passAddrs, ref int passCount, byte[] singleCopyScratch)
        {
            if (passCount <= 0 || passBytes <= 0)
            {
                passCount = 0;
                passBytes = 0;
                return;
            }

            uint sent;
            bool locked = false;
            try
            {
                if (sendLock != null) Monitor.Enter(sendLock, ref locked);
                if (passCount == 1)
                {
                    WinDivertAddress singleAddr = passAddrs[0];
                    WinDivertNative.WinDivertSend(h, passBuf, (uint)passBytes, out sent, ref singleAddr);
                }
                else if (!WinDivertNative.WinDivertSendEx(
                    h, passBuf, (uint)passBytes, out sent, 0,
                    passAddrs, (uint)(passCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero))
                {
                    int off = 0;
                    for (int i = 0; i < passCount && off < passBytes; i++)
                    {
                        int len = PacketDesyncCodec.DetermineBatchPacketLength(passBuf, off, passBytes - off, i == passCount - 1);
                        if (len <= 0) break;
                        WinDivertAddress singleAddr = passAddrs[i];
                        if (singleCopyScratch != null && len <= singleCopyScratch.Length)
                        {
                            Buffer.BlockCopy(passBuf, off, singleCopyScratch, 0, len);
                            WinDivertNative.WinDivertSend(h, singleCopyScratch, (uint)len, out sent, ref singleAddr);
                        }
                        else
                        {
                            byte[] oversized = new byte[len];
                            Buffer.BlockCopy(passBuf, off, oversized, 0, len);
                            WinDivertNative.WinDivertSend(h, oversized, (uint)len, out sent, ref singleAddr);
                        }
                        off += len;
                    }
                }
            }
            finally
            {
                if (locked) Monitor.Exit(sendLock);
            }

            passCount = 0;
            passBytes = 0;
        }

        private bool HandleTelegramOutboundNat(IntPtr h, byte[] buf, int recvLen, in ParsedPacket pkt, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.SrcPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4DstAddr);
            bool isSyn = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                         (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0;
            bool isFin = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0;

            // Decision 5B: Dead-DC1/3/5 Handle-2 bypass — fail-fast with SYN|ACK -> RST|ACK directly from Handle 2
            // without inserting into _telegramNatTable or churning :10810 SYN_RECEIVED (NEVER fires for DC2/DC4!).
            if (isSyn && _tgBridge.ShouldFastFailDeadDc135InHandle2(pkt.IPv4DstAddr))
            {
                int synAckLen, rstLen;
                if (PacketDesyncCodec.BuildInboundTcpSynAckAndRstForSynInto(
                        buf, pkt, _tgScratchSynAck, out synAckLen, _tgScratchRst, out rstLen) &&
                    InjectInboundPairBatch(h, null,
                        _tgScratchSynAck, synAckLen,
                        _tgScratchRst, rstLen,
                        false, ref addr, _tgFailFastBatchBuf, _tgFailFastBatchAddrs))
                {
                    Interlocked.Increment(ref _tgDeadDcFastFailsCount);
                    return true;
                }
            }
            // Drop stray post-SYN|ACK non-SYN packets (e.g. pure ACK before RST|ACK) cleanly without creating a phantom NAT entry
            if (!isSyn && !_telegramNatTable.ContainsKey(natKey) &&
                _tgBridge.ShouldFastFailDeadDc135InHandle2(pkt.IPv4DstAddr))
            {
                return true;
            }

            long nowTicks = CurrentUtcTicks();

            TelegramNatEntry entry;
            if (isSyn || !_telegramNatTable.TryGetValue(natKey, out entry))
            {
                if (isSyn)
                {
                    try { TelegramWssFront.MarkTelegramProxyActivity(); } catch { }
                }
                if (_telegramNatTable.Count > 4096) PruneTelegramNatTable();
                entry = new TelegramNatEntry
                {
                    OrigSrcIp = pkt.IPv4SrcAddr,
                    OrigDstIp = pkt.IPv4DstAddr,
                    OrigDstPort = pkt.DstPort,
                    LastActivityTicks = nowTicks,
                    FinSeenTicks = 0
                };
                _telegramNatTable[natKey] = entry;
            }
            else
            {
                Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
            }

            if (isFin && Interlocked.Read(ref entry.FinSeenTicks) == 0)
            {
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);
            }

            if (pkt.PayloadLength > MaxInboundNatTcpPayload)
            {
                PacketDesyncCodec.SegmentIpv4TcpNatPacketInto(buf, recvLen, pkt,
                    entry.OrigDstIp, clientPort,
                    entry.OrigSrcIp, (ushort)_tgBridge.Port,
                    MaxInboundNatTcpPayload, _tgPool);
                if (_tgPool.ActionList.Count == 0) return false;
                SendBatch(h, null, _tgPool.ActionList, false, 6, false, ref addr, _tgBatchBuf, _tgBatchAddrs);
            }
            else
            {
                int exactLen = pkt.TotalLength;
                if (!PacketDesyncCodec.RewriteIpv4TcpNat(buf, exactLen,
                    entry.OrigDstIp, clientPort,
                    entry.OrigSrcIp, (ushort)_tgBridge.Port))
                {
                    return false;
                }
                InjectInboundPacket(h, null, buf, exactLen, false, 6, ref addr, true);
            }

            if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
            {
                TelegramNatEntry current;
                if (_telegramNatTable.TryGetValue(natKey, out current) && ReferenceEquals(current, entry))
                {
                    TelegramNatEntry removed;
                    _telegramNatTable.TryRemove(natKey, out removed);
                }
            }
            return true;
        }

        private bool HandleTelegramBridgeReply(IntPtr h, byte[] buf, int recvLen, in ParsedPacket pkt, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.DstPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4DstAddr);
            TelegramNatEntry entry;
            if (!_telegramNatTable.TryGetValue(natKey, out entry))
                return false;

            long nowTicks = CurrentUtcTicks();
            Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
            if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0 && Interlocked.Read(ref entry.FinSeenTicks) == 0)
            {
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);
            }

            if (pkt.PayloadLength > MaxInboundNatTcpPayload)
            {
                PacketDesyncCodec.SegmentIpv4TcpNatPacketInto(buf, recvLen, pkt,
                    entry.OrigDstIp, entry.OrigDstPort,
                    entry.OrigSrcIp, clientPort,
                    MaxInboundNatTcpPayload, _tgPool);
                if (_tgPool.ActionList.Count == 0) return false;
                SendBatch(h, null, _tgPool.ActionList, false, 6, false, ref addr, _tgBatchBuf, _tgBatchAddrs);
            }
            else
            {
                int exactLen = pkt.TotalLength;
                if (!PacketDesyncCodec.RewriteIpv4TcpNat(buf, exactLen,
                    entry.OrigDstIp, entry.OrigDstPort,
                    entry.OrigSrcIp, clientPort))
                {
                    return false;
                }
                InjectInboundPacket(h, null, buf, exactLen, false, 6, ref addr, true);
            }

            if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
            {
                TelegramNatEntry current;
                if (_telegramNatTable.TryGetValue(natKey, out current) && ReferenceEquals(current, entry))
                {
                    TelegramNatEntry removed;
                    _telegramNatTable.TryRemove(natKey, out removed);
                }
            }
            return true;
        }

        private void PruneTelegramNatTable()
        {
            if (_telegramNatTable.IsEmpty) return;
            long now = CurrentUtcTicks();
            long idleCutoff = now - TimeSpan.FromMinutes(TelegramNatIdleEvictionMinutes).Ticks;
            long finGraceCutoff = now - TimeSpan.FromSeconds(TelegramNatFinGraceSeconds).Ticks;
            foreach (KeyValuePair<TelegramNatKey, TelegramNatEntry> kv in _telegramNatTable)
            {
                long lastAct = Interlocked.Read(ref kv.Value.LastActivityTicks);
                long finSeen = Interlocked.Read(ref kv.Value.FinSeenTicks);
                bool finExpired = (finSeen != 0 && finSeen < finGraceCutoff && lastAct < finGraceCutoff);
                if (finExpired || lastAct < idleCutoff)
                {
                    TelegramNatEntry ignored;
                    _telegramNatTable.TryRemove(kv.Key, out ignored);
                }
            }
        }

        internal static bool IsGgcRaceEligibleIpv4(uint ip)
        {
            // Legacy helper kept for SelfTest & IsProtectedFromCleanSplitOnly:
            // 74.125.0.0/16, 209.85.128.0/17, 173.194.0.0/16, 87.245.192.0/18
            return (ip & 0xFFFF0000u) == 0x4A7D0000u ||
                   (ip & 0xFFFF8000u) == 0xD1558000u ||
                   (ip & 0xFFFF0000u) == 0xADC20000u ||
                   (ip & 0xFFFFC000u) == 0x57F5C000u;
        }

        private void ClearAllGgcPromotionState()
        {
            _ggcPromotedSlash24s.Clear();
            _ggcWatchdogOnlySlash24s.Clear();
            _ggcRaceRequiredSlash24s.Clear();
            _seenHealthyGgcSlash24s.Clear();
            _ggcDegradedFastRstSlash24s.Clear();
            _ggcSilenceStreakBySlash24.Clear();
            _trackedDirectGgcFlows.Clear();
            // v5.2.0: Never clear _localIspGgcIpv4s / _quicAliveGgcSlash24s / _knownGgcQuicSlash24s here
            // so Start / ForceRefresh / PowerResume never cold-poison H3 Alt-Svc!
        }

        private void SeedQuicAliveGgcSlash24sFromPersistence(long nowTicks)
        {
            try
            {
                uint[] persisted = IspStrategyCore.GetPersistedQuicAliveGgcSlash24s();
                if (persisted == null || persisted.Length == 0) return;
                long until = nowTicks + TimeSpan.FromMinutes(GgcQuicAliveExpiryMinutes).Ticks;
                for (int i = 0; i < persisted.Length; i++)
                {
                    uint slash24 = persisted[i] & 0xFFFFFF00u;
                    if (slash24 == 0u || IsPrivateOrReservedIpv4(slash24)) continue;
                    _quicAliveGgcSlash24s[slash24] = until;
                    _knownGgcQuicSlash24s[slash24] = until;
                }
            }
            catch { }
        }

        private void RecordGgcQuicCandidateIpv4(uint ipHostOrder, long nowTicks)
        {
            if (ipHostOrder == 0u || IsPrivateOrReservedIpv4(ipHostOrder))
                return;
            long ts = nowTicks > 0 ? nowTicks : CurrentUtcTicks();
            uint slash24 = ipHostOrder & 0xFFFFFF00u;
            long until = ts + TimeSpan.FromMinutes(GgcQuicAliveExpiryMinutes).Ticks;
            if (_knownGgcQuicSlash24s.Count >= MaxKnownGgcQuicSlash24Subnets && !_knownGgcQuicSlash24s.ContainsKey(slash24))
            {
                foreach (KeyValuePair<uint, long> kv in _knownGgcQuicSlash24s)
                {
                    if (kv.Value <= ts)
                    {
                        long ig;
                        _knownGgcQuicSlash24s.TryRemove(kv.Key, out ig);
                    }
                }
                if (_knownGgcQuicSlash24s.Count >= MaxKnownGgcQuicSlash24Subnets)
                {
                    EvictHalf(_knownGgcQuicSlash24s);
                }
            }
            _knownGgcQuicSlash24s[slash24] = until;
            _localIspGgcIpv4s.Put(IpAddrKey.FromIPv4(ipHostOrder), until, ts);
        }

        internal static bool IsValidInboundQuicHandshakeLongHeader(byte[] buf, int bufLen, in ParsedPacket pkt)
        {
            if (buf == null || pkt.IsIPv6 || pkt.Protocol != 17 || pkt.SrcPort != 443 || pkt.PayloadLength < 120)
                return false;
            int off = pkt.PayloadOffset;
            if (off < 0 || off + 5 > bufLen)
                return false;
            byte b0 = buf[off];
            if ((b0 & 0xC0) != 0xC0)
                return false;
            uint qver = ((uint)buf[off + 1] << 24) | ((uint)buf[off + 2] << 16) |
                        ((uint)buf[off + 3] << 8) | buf[off + 4];
            if (qver == 0u)
                return false; // Reject QUIC Version Negotiation (0x00000000)
            // Exclude Retry packets (QUIC v1 type 0x3, QUIC v2 RFC 9369 type 0x0)
            int lht = (b0 & 0x30);
            if (qver == 1u && lht == 0x30)
                return false;
            if (qver == 0x6b3343cfu && lht == 0x00)
                return false;
            return true;
        }

        internal void ObserveInboundGgcQuicLongHeader(byte[] buf, int bufLen, in ParsedPacket pkt, long nowTicks)
        {
            if (!IsValidInboundQuicHandshakeLongHeader(buf, bufLen, pkt))
                return;
            uint srcIp = pkt.IPv4SrcAddr;
            if (srcIp == 0u || IsPrivateOrReservedIpv4(srcIp))
                return;
            uint slash24 = srcIp & 0xFFFFFF00u;
            bool relevant = _knownGgcQuicSlash24s.ContainsKey(slash24) ||
                            _quicAliveGgcSlash24s.ContainsKey(slash24) ||
                            _quicProbeFailBySlash24.ContainsKey(slash24) ||
                            _quicBlockedGgcSlash24s.ContainsKey(slash24);
            if (!relevant)
                return;

            long prevAliveExp;
            bool wasAlive = _quicAliveGgcSlash24s.TryGetValue(slash24, out prevAliveExp) && prevAliveExp > nowTicks;
            long until = nowTicks + TimeSpan.FromMinutes(GgcQuicAliveExpiryMinutes).Ticks;
            _quicAliveGgcSlash24s[slash24] = until;
            _knownGgcQuicSlash24s[slash24] = until;
            long igBlk;
            _quicBlockedGgcSlash24s.TryRemove(slash24, out igBlk);
            QuicProbeFailState igProbe;
            _quicProbeFailBySlash24.TryRemove(slash24, out igProbe);
            if (!wasAlive)
            {
                try { IspStrategyCore.RecordPersistedQuicAliveGgcSlash24(slash24); } catch { }
            }
        }

        internal QuicGgcAction EvaluateOutboundGgcQuicAction(uint dstIpHostOrder, long nowTicks)
        {
            if (dstIpHostOrder == 0u || IsPrivateOrReservedIpv4(dstIpHostOrder))
                return QuicGgcAction.NotGgc;
            uint slash24 = dstIpHostOrder & 0xFFFFFF00u;

            long aliveExp;
            if (!_quicAliveGgcSlash24s.IsEmpty && _quicAliveGgcSlash24s.TryGetValue(slash24, out aliveExp) && aliveExp > nowTicks)
            {
                // Sliding 60m TTL is refreshed strictly on inbound QUIC Long-Header replies (ObserveInboundGgcQuicLongHeader)
                // so a /24 whose UDP:443 later gets blocked naturally expires after 60m of zero inbound H3 instead of self-locking!
                return QuicGgcAction.SendFakeAndReal;
            }

            long blockedExp;
            if (!_quicBlockedGgcSlash24s.IsEmpty && _quicBlockedGgcSlash24s.TryGetValue(slash24, out blockedExp) && blockedExp > nowTicks)
            {
                return QuicGgcAction.BlockVnIcmp;
            }

            long knownExp;
            if (_knownGgcQuicSlash24s.IsEmpty || !_knownGgcQuicSlash24s.TryGetValue(slash24, out knownExp) || knownExp <= nowTicks)
            {
                return QuicGgcAction.NotGgc;
            }

            QuicProbeFailState st = _quicProbeFailBySlash24.GetOrAdd(slash24, _ => new QuicProbeFailState());
            bool shouldBlock = false;
            lock (st)
            {
                long minGapTicks = TimeSpan.FromMilliseconds(GgcQuicProbeMinGapMs).Ticks;
                long minSpanTicks = TimeSpan.FromMilliseconds(GgcQuicProbeMinSpanMs).Ticks;
                if (st.FirstAttemptTicks == 0 || (nowTicks - st.LastAttemptTicks) > TimeSpan.FromSeconds(15).Ticks)
                {
                    st.Attempts = 1;
                    st.FirstAttemptTicks = nowTicks;
                    st.LastAttemptTicks = nowTicks;
                }
                else if ((nowTicks - st.LastAttemptTicks) >= minGapTicks)
                {
                    st.Attempts++;
                    st.LastAttemptTicks = nowTicks;
                }
                if (st.Attempts >= GgcQuicProbeMinAttempts && (nowTicks - st.FirstAttemptTicks) >= minSpanTicks)
                {
                    shouldBlock = true;
                }
            }
            if (shouldBlock)
            {
                _quicBlockedGgcSlash24s[slash24] = nowTicks + TimeSpan.FromMinutes(GgcQuicBlockedExpiryMinutes).Ticks;
                QuicProbeFailState igProbe;
                _quicProbeFailBySlash24.TryRemove(slash24, out igProbe);
                return QuicGgcAction.BlockVnIcmp;
            }
            return QuicGgcAction.SendFakeAndReal;
        }

        private bool IsQuicAliveGgcIpv4(uint ipHostOrder, long nowTicks)
        {
            if (ipHostOrder == 0u || _quicAliveGgcSlash24s.IsEmpty) return false;
            long exp;
            return _quicAliveGgcSlash24s.TryGetValue(ipHostOrder & 0xFFFFFF00u, out exp) && exp > nowTicks;
        }

        private bool IsQuicBlockedGgcIpv4(uint ipHostOrder, long nowTicks)
        {
            if (ipHostOrder == 0u || _quicBlockedGgcSlash24s.IsEmpty) return false;
            long exp;
            return _quicBlockedGgcSlash24s.TryGetValue(ipHostOrder & 0xFFFFFF00u, out exp) && exp > nowTicks;
        }

        private bool IsKnownGgcQuicCandidateIpv4(uint ipHostOrder, long nowTicks)
        {
            if (ipHostOrder == 0u || _knownGgcQuicSlash24s.IsEmpty) return false;
            long exp;
            return _knownGgcQuicSlash24s.TryGetValue(ipHostOrder & 0xFFFFFF00u, out exp) && exp > nowTicks;
        }

        internal static bool IsLocalIspGgcCandidate(string host, uint ipHostOrder)
        {
            if (ipHostOrder == 0u || string.IsNullOrEmpty(host) || IsPrivateOrReservedIpv4(ipHostOrder))
                return false;
            return PacketDesyncCodec.IsGoogleVideoOrCdnHost(host);
        }

        private void RecordLocalIspGgcIpv4(uint ipHostOrder, long nowTicks)
        {
            RecordGgcQuicCandidateIpv4(ipHostOrder, nowTicks);
        }

        private bool IsLocalIspGgcIpv4(uint ipHostOrder, long nowTicks)
        {
            if (ipHostOrder == 0u) return false;
            if (IsQuicAliveGgcIpv4(ipHostOrder, nowTicks)) return true;
            if (IsQuicBlockedGgcIpv4(ipHostOrder, nowTicks)) return false;
            if (IsKnownGgcQuicCandidateIpv4(ipHostOrder, nowTicks)) return true;
            if (_localIspGgcIpv4s.Count == 0) return false;
            long exp;
            return _localIspGgcIpv4s.TryGet(IpAddrKey.FromIPv4(ipHostOrder), out exp, out _) && exp > nowTicks;
        }

        internal void RecordLocalIspGgcIpv4ForTest(uint ipHostOrder, long nowTicks)
        {
            RecordLocalIspGgcIpv4(ipHostOrder, nowTicks);
        }

        internal bool IsLocalIspGgcIpv4ForTest(uint ipHostOrder, long nowTicks)
        {
            return IsLocalIspGgcIpv4(ipHostOrder, nowTicks);
        }

        internal void RecordMeasuredHopsForTest(uint ipHostOrder, byte measuredHops, long nowTicks)
        {
            if (ipHostOrder == 0u || measuredHops == 0) return;
            long ts = nowTicks > 0 ? nowTicks : CurrentUtcTicks();
            _measuredHopsCache.Put(IpAddrKey.FromIPv4(ipHostOrder), measuredHops, ts);
        }

        private bool IsGgcHappyEyeballsIp(uint dstIpHostOrder, long nowTicks)
        {
            if (dstIpHostOrder == 0u) return false;
            uint slash24 = dstIpHostOrder & 0xFFFFFF00u;
            long subnetExp;
            if (!_ggcPromotedSlash24s.IsEmpty && _ggcPromotedSlash24s.TryGetValue(slash24, out subnetExp) && subnetExp > nowTicks)
                return true;
            if (_ggcHappyEyeballsIps.Count == 0) return false;
            long exp;
            return _ggcHappyEyeballsIps.TryGet(IpAddrKey.FromIPv4(dstIpHostOrder), out exp, out _) && exp > nowTicks;
        }

        private bool IsGgcWatchdogOnlyIpv4(uint dstIpHostOrder, long nowTicks)
        {
            if (dstIpHostOrder == 0u || !IsGgcRaceEligibleIpv4(dstIpHostOrder) || _ggcWatchdogOnlySlash24s.IsEmpty) return false;
            uint slash24 = dstIpHostOrder & 0xFFFFFF00u;
            long raceExp;
            if (!_ggcRaceRequiredSlash24s.IsEmpty && _ggcRaceRequiredSlash24s.TryGetValue(slash24, out raceExp) && raceExp > nowTicks)
                return false;
            long wdExp;
            return _ggcWatchdogOnlySlash24s.TryGetValue(slash24, out wdExp) && wdExp > nowTicks;
        }

        private bool IsGgcDegradedFastRstIpv4(uint dstIpHostOrder, long nowTicks)
        {
            // v5.1.0: Disabled self-reinforcing 10-minute 0ms fast-RST blackout.
            // Never blacklist any GGC /24 before dialing; EU-GGCs use Handle 4 K=6+4+4 + 2200ms silence abort.
            return false;
        }

        private void RecordSeenHealthyGgcSlash24(uint dstIpHostOrder, long nowTicks)
        {
            if (dstIpHostOrder == 0u || IsPrivateOrReservedIpv4(dstIpHostOrder)) return;
            uint slash24 = dstIpHostOrder & 0xFFFFFF00u;
            if (_seenHealthyGgcSlash24s.Count >= 64 && !_seenHealthyGgcSlash24s.ContainsKey(slash24))
            {
                EvictHalf(_seenHealthyGgcSlash24s);
            }
            _seenHealthyGgcSlash24s[slash24] = nowTicks + TimeSpan.FromMinutes(SeenHealthyGgcSlash24ExpiryMinutes).Ticks;
        }

        private void RecordGgcSilenceAbortForIpv4(uint dstIpHostOrder, long nowTicks)
        {
            // v5.1.0: Safe no-op — never enter a 10-minute 0ms fast-RST blackout for any GGC /24.
            return;
        }

        private void RecordGgcHealthyReplyForIpv4(uint dstIpHostOrder, long nowTicks)
        {
            if (dstIpHostOrder == 0u || IsPrivateOrReservedIpv4(dstIpHostOrder)) return;
            uint slash24 = dstIpHostOrder & 0xFFFFFF00u;
            RecordSeenHealthyGgcSlash24(dstIpHostOrder, nowTicks);
            GgcSilenceStreakState st;
            if (_ggcSilenceStreakBySlash24.TryGetValue(slash24, out st))
            {
                lock (st)
                {
                    st.ConsecutiveCount = 0;
                    st.WindowStartTicks = 0;
                }
            }
            long ignoredDeg;
            _ggcDegradedFastRstSlash24s.TryRemove(slash24, out ignoredDeg);
        }

        private void RefreshPromotedGgcSubnetTtl(uint dstIpHostOrder)
        {
            if (dstIpHostOrder == 0u) return;
            long nowTicks = CurrentUtcTicks();
            long until = nowTicks + TimeSpan.FromMinutes(GgcHappyEyeballsMinutes).Ticks;
            uint slash24 = dstIpHostOrder & 0xFFFFFF00u;
            long cur;
            if (_ggcPromotedSlash24s.TryGetValue(slash24, out cur))
            {
                _ggcPromotedSlash24s[slash24] = until;
            }
            if (_ggcWatchdogOnlySlash24s.TryGetValue(slash24, out cur))
            {
                _ggcWatchdogOnlySlash24s[slash24] = until;
            }
            if (_ggcRaceRequiredSlash24s.TryGetValue(slash24, out cur))
            {
                _ggcRaceRequiredSlash24s[slash24] = until;
            }
            if (_ggcHappyEyeballsIps.Count > 0 && _ggcHappyEyeballsIps.TryGet(IpAddrKey.FromIPv4(dstIpHostOrder), out cur, out _))
            {
                _ggcHappyEyeballsIps.Put(IpAddrKey.FromIPv4(dstIpHostOrder), until, nowTicks);
            }
        }

        private bool PromoteGgcHappyEyeballsIpIfEligible(
            string host, IpAddrKey dstIp, long nowTicks,
            bool watchdogOnly = false, bool synchronousSwap = false, bool deferHandleSwap = false)
        {
            if (dstIp.IsIPv6 || dstIp.Lo == 0UL) return false;
            uint ip4 = (uint)dstIp.Lo;
            if (IsPrivateOrReservedIpv4(ip4)) return false;
            // v5.1.0: Strictly Google-ASN EU-GGCs (74.125/16, 209.85.128/17, 173.194/16, 87.245.192/18);
            // local ISP-hosted GGCs stay 100% direct 0ms on Handle 1 (plus native HTTP/3 FAKE_QUIC_BADSUM)!
            if (!IsGgcRaceEligibleIpv4(ip4)) return false;
            if (!PacketDesyncCodec.IsGoogleVideoOrCdnHost(host)) return false;

            uint slash24 = ip4 & 0xFFFFFF00u;
            long until = nowTicks + TimeSpan.FromMinutes(GgcHappyEyeballsMinutes).Ticks;
            long prevExp;
            bool subnetAlreadyActive = _ggcPromotedSlash24s.TryGetValue(slash24, out prevExp) && prevExp > nowTicks;

            // Enforce MaxPromotedGgcSlash24Subnets cap (evict oldest/expired if full)
            if (!subnetAlreadyActive && _ggcPromotedSlash24s.Count >= MaxPromotedGgcSlash24Subnets)
            {
                uint oldestKey = 0u;
                long oldestExp = long.MaxValue;
                foreach (KeyValuePair<uint, long> kv in _ggcPromotedSlash24s)
                {
                    if (kv.Value <= nowTicks)
                    {
                        long ig;
                        _ggcPromotedSlash24s.TryRemove(kv.Key, out ig);
                        _ggcWatchdogOnlySlash24s.TryRemove(kv.Key, out ig);
                        _ggcRaceRequiredSlash24s.TryRemove(kv.Key, out ig);
                    }
                    else if (kv.Value < oldestExp)
                    {
                        oldestExp = kv.Value;
                        oldestKey = kv.Key;
                    }
                }
                if (_ggcPromotedSlash24s.Count >= MaxPromotedGgcSlash24Subnets && oldestKey != 0u)
                {
                    long ig;
                    _ggcPromotedSlash24s.TryRemove(oldestKey, out ig);
                    _ggcWatchdogOnlySlash24s.TryRemove(oldestKey, out ig);
                    _ggcRaceRequiredSlash24s.TryRemove(oldestKey, out ig);
                }
            }

            _ggcPromotedSlash24s[slash24] = until;
            _ggcHappyEyeballsIps.Put(dstIp, until, nowTicks);
            if (watchdogOnly)
            {
                // Never downgrade an existing race-required subnet back to WatchdogOnly
                long existingRaceExp;
                if (!_ggcRaceRequiredSlash24s.TryGetValue(slash24, out existingRaceExp) || existingRaceExp <= nowTicks)
                {
                    _ggcWatchdogOnlySlash24s[slash24] = until;
                }
            }
            else
            {
                // Handshake failure upgrades this /24 to full K=6+4+4 race (clears WatchdogOnly + degraded fast-RST)
                _ggcRaceRequiredSlash24s[slash24] = until;
                long ig;
                _ggcWatchdogOnlySlash24s.TryRemove(slash24, out ig);
                _ggcDegradedFastRstSlash24s.TryRemove(slash24, out ig);
            }

            bool handleMissing = _running && _ggcBridge.IsRunning &&
                (_ggcHandle == IntPtr.Zero || _ggcHandle == WinDivertNative.InvalidHandleValue);
            bool needsHandleSwap = !subnetAlreadyActive || handleMissing;

            if (!subnetAlreadyActive)
            {
                if (watchdogOnly)
                {
                    Log("GGC Watchdog-Only: промотирована локальная подсеть " +
                        FormatFlowIpKey(IpAddrKey.FromIPv4(slash24)) + "/24 (" + host +
                        ") — K=1 контроль тишины POST (1500ms).");
                }
                else
                {
                    Log("GGC Happy-Eyeballs: промотирована подсеть " +
                        FormatFlowIpKey(IpAddrKey.FromIPv4(slash24)) + "/24 (" + host +
                        ") — K=3+3 параллельная гонка портов (1400ms watchdog).");
                }
            }

            if (needsHandleSwap && !deferHandleSwap)
            {
                if (synchronousSwap)
                {
                    if (_running && _ggcBridge.IsRunning)
                    {
                        EnsureOrSwapGgcHandleLocked();
                    }
                }
                else
                {
                    ScheduleEnsureOrSwapGgcHandle();
                }
            }
            return needsHandleSwap;
        }

        internal bool IsGgcHappyEyeballsIpv4ForTest(uint dstIpHostOrder, long nowTicks)
        {
            return IsGgcHappyEyeballsIp(dstIpHostOrder, nowTicks);
        }

        internal bool IsGgcWatchdogOnlyForTest(uint dstIpHostOrder, long nowTicks)
        {
            return IsGgcWatchdogOnlyIpv4(dstIpHostOrder, nowTicks);
        }

        internal bool IsGgcDegradedFastRstForTest(uint dstIpHostOrder, long nowTicks)
        {
            return IsGgcDegradedFastRstIpv4(dstIpHostOrder, nowTicks);
        }

        internal int TrackedDirectGgcFlowCountForTest => _trackedDirectGgcFlows.Count;

        internal void RecordSeenHealthyGgcSlash24ForTest(uint dstIpHostOrder, long nowTicks)
        {
            RecordSeenHealthyGgcSlash24(dstIpHostOrder, nowTicks);
        }

        internal void RecordGgcSilenceAbortForTest(uint dstIpHostOrder, long nowTicks)
        {
            RecordGgcSilenceAbortForIpv4(dstIpHostOrder, nowTicks);
        }

        internal void RecordGgcHealthyReplyForTest(uint dstIpHostOrder, long nowTicks)
        {
            RecordGgcHealthyReplyForIpv4(dstIpHostOrder, nowTicks);
        }

        internal void ObserveTrackedDirectGgcOutboundForTest(in ParsedPacket pkt, long nowTicks)
        {
            bool isFinOrRst = (pkt.TcpFlags & (PacketDesyncCodec.TcpFlagFin | PacketDesyncCodec.TcpFlagRst)) != 0;
            if (isFinOrRst)
            {
                ObserveTrackedDirectGgcFinOrRst(BuildFlowKey(pkt), pkt, nowTicks);
            }
            else if (pkt.PayloadLength >= 1)
            {
                ObserveTrackedDirectGgcPayload(BuildFlowKey(pkt), pkt, nowTicks);
            }
        }

        internal int PromotedGgcSlash24CountForTest => _ggcPromotedSlash24s.Count;

        internal string BuildActiveDynamicGgcFilterForTest(int bridgePort, long nowTicks)
        {
            return BuildDynamicGgcRaceCaptureFilter(bridgePort, SnapshotPromotedGgcSlash24Prefixes(nowTicks));
        }

        internal bool PromoteGgcHappyEyeballsIpIfEligibleForTest(string host, uint dstIpHostOrder, long nowTicks, bool watchdogOnly = false)
        {
            return PromoteGgcHappyEyeballsIpIfEligible(
                host, IpAddrKey.FromIPv4(dstIpHostOrder), nowTicks,
                watchdogOnly: watchdogOnly, synchronousSwap: false, deferHandleSwap: true);
        }

        internal void PromoteGgcHappyEyeballsIpv4ForTest(uint dstIpHostOrder, long nowTicks, bool watchdogOnly = false)
        {
            if (dstIpHostOrder == 0u || IsPrivateOrReservedIpv4(dstIpHostOrder)) return;
            uint slash24 = dstIpHostOrder & 0xFFFFFF00u;
            long until = nowTicks + TimeSpan.FromMinutes(GgcHappyEyeballsMinutes).Ticks;
            _ggcPromotedSlash24s[slash24] = until;
            _ggcHappyEyeballsIps.Put(IpAddrKey.FromIPv4(dstIpHostOrder), until, nowTicks);
            if (watchdogOnly)
            {
                _ggcWatchdogOnlySlash24s[slash24] = until;
                long ig;
                _ggcRaceRequiredSlash24s.TryRemove(slash24, out ig);
            }
            else
            {
                _ggcRaceRequiredSlash24s[slash24] = until;
                long ig;
                _ggcWatchdogOnlySlash24s.TryRemove(slash24, out ig);
            }
        }

        private void ObserveTrackedDirectGgcPayload(ulong flowKey, in ParsedPacket pkt, long nowTicks)
        {
            TrackedDirectGgcFlow flow;
            if (!_trackedDirectGgcFlows.TryGetValue(flowKey, out flow)) return;
            ObserveTrackedDirectGgcPayloadFlow(flow, pkt, nowTicks);
        }

        private static void ObserveTrackedDirectGgcPayloadFlow(TrackedDirectGgcFlow flow, in ParsedPacket pkt, long nowTicks)
        {
            long pendingTicks = Interlocked.Read(ref flow.PendingPostTicks);
            if (pendingTicks != 0)
            {
                uint ackDelta = unchecked(pkt.TcpAck - flow.PendingPostAck);
                if (ackDelta >= DirectGgcStallMaxAckAdvanceBytes && ackDelta < 0x80000000u)
                {
                    // Server advanced TcpAck by >= 512B (real response bytes, not NewSessionTicket/SETTINGS) -> disarm!
                    Interlocked.Exchange(ref flow.PendingPostTicks, 0);
                    pendingTicks = 0;
                }
            }
            if (pkt.PayloadLength >= 512 && pendingTicks == 0)
            {
                flow.PendingPostAck = pkt.TcpAck;
                Interlocked.Exchange(ref flow.PendingPostTicks, nowTicks);
            }
        }

        private void ObserveTrackedDirectGgcFinOrRst(ulong flowKey, in ParsedPacket pkt, long nowTicks)
        {
            // v5.2.0: Retired Handle-4 promotion — no-op.
            TrackedDirectGgcFlow ignored;
            _trackedDirectGgcFlows.TryRemove(flowKey, out ignored);
        }

        internal bool ShouldNatOutboundGgcPacketForTest(in ParsedPacket pkt, long nowTicks)
        {
            if (pkt.IsIPv6 || pkt.Protocol != 6 || pkt.DstPort != 443) return false;
            if (GgcRaceBridge.IsOwnedUpstreamPort(pkt.SrcPort) ||
                IsBypassOwnedFlow(pkt))
            {
                return false;
            }
            bool isSyn = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                         (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0;
            if (isSyn)
            {
                return IsGgcHappyEyeballsIp(pkt.IPv4DstAddr, nowTicks);
            }
            return _ggcNatTable.ContainsKey(new TelegramNatKey(pkt.SrcPort, pkt.IPv4DstAddr));
        }

        /// <summary>
        /// Dedicated Lazy Exact-Promoted /24 GGC Happy-Eyeballs NAT Plane loop (Handle 4, Priority 3/4 overlapping swap):
        /// Single-packet WinDivertRecv (128KB LSOv2-safe) isolating promoted failing googlevideo.com /24 subnets from Handle 2 Telegram!
        /// </summary>
        private void GgcCaptureLoopForHandle(IntPtr boundHandle)
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            byte[] recvBuf = new byte[131072];
            // Exclusive per-thread NAT segmentation buffers (zero mutable sharing during overlapping Handle 4 swap!)
            var ggcPool = new ThreadBufferPool(96, 2048);
            byte[] ggcBatchBuf = new byte[163840];
            WinDivertAddress[] ggcBatchAddrs = new WinDivertAddress[96];
            int errStreak = 0;
            int insBufStreak = 0;

            while (_running)
            {
                try
                {
                    IntPtr h = boundHandle;
                    if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue) break;

                    WinDivertAddress addr = default(WinDivertAddress);
                    uint recvLen;
                    if (!WinDivertNative.WinDivertRecv(h, recvBuf, (uint)recvBuf.Length, out recvLen, ref addr))
                    {
                        int recvErr = Marshal.GetLastWin32Error();
                        bool isCurrentHandle = (_ggcHandle == h);
                        if (!_running || !isCurrentHandle || IsFatalWinDivertError(recvErr))
                        {
                            if (_running && isCurrentHandle && IsFatalWinDivertError(recvErr))
                            {
                                _ggcFatalExit = true;
                                _ggcNeedsSelfHeal = true;
                            }
                            break;
                        }
                        if (recvErr == 122)
                        {
                            if (++insBufStreak > 16) Thread.Sleep(1);
                            continue;
                        }
                        insBufStreak = 0;
                        if (++errStreak >= 64)
                        {
                            if (isCurrentHandle) _ggcNeedsSelfHeal = true;
                            break;
                        }
                        if (errStreak > 16) Thread.Sleep(1);
                        continue;
                    }
                    errStreak = 0;
                    insBufStreak = 0;
                    Interlocked.Exchange(ref _ggcProcStartTicks, DateTime.UtcNow.Ticks);
                    try
                    {
                        NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
                        RefreshVpnSymbiosisIfNeeded(false);

                        int singleLen = (int)recvLen;
                        if (singleLen <= 0) continue;

                        if (ShouldPassthroughForVpn(addr.NetworkIfIdx))
                        {
                            SendRaw(h, null, recvBuf, recvLen, ref addr);
                            continue;
                        }

                        try
                        {
                            ParsedPacket pkt;
                            if (!ParsedPacket.TryParse(recvBuf, singleLen, out pkt) || pkt.IsIPv6 || pkt.Protocol != 6 || !addr.Outbound)
                            {
                                SendRaw(h, null, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            // 1. Outbound replies from local GGC race bridge -> rewrite back to browser
                            if (pkt.SrcPort == _ggcBridge.Port)
                            {
                                if (HandleGgcBridgeReply(h, recvBuf, singleLen, pkt, ggcPool, ggcBatchBuf, ggcBatchAddrs, ref addr))
                                    continue;
                                SendRaw(h, null, recvBuf, recvLen, ref addr);
                                continue;
                            }

                            // 2. Outbound IPv4 TCP:443 to promoted GGC /24 subnet -> Transparent NAT into :10815
                            //    Skip GgcRaceBridge.OwnedUpstreamPorts -> SendRaw straight into Handle 1 Phantom-Shift L4!
                            if (_ggcBridge.IsRunning &&
                                pkt.DstPort == 443 &&
                                !GgcRaceBridge.IsOwnedUpstreamPort(pkt.SrcPort) &&
                                !IsBypassOwnedFlow(pkt))
                            {
                                if (HandleGgcOutboundNat(h, recvBuf, singleLen, pkt, ggcPool, ggcBatchBuf, ggcBatchAddrs, ref addr))
                                    continue;
                            }

                            SendRaw(h, null, recvBuf, recvLen, ref addr);
                        }
                        catch
                        {
                            try { SendRaw(h, null, recvBuf, recvLen, ref addr); } catch { }
                        }
                    }
                    finally
                    {
                        long ggcDone = DateTime.UtcNow.Ticks;
                        Interlocked.Exchange(ref _ggcHeartbeatTicks, ggcDone);
                        Interlocked.Exchange(ref _ggcProcStartTicks, 0);
                    }
                }
                catch
                {
                    if (!_running || _ggcHandle != boundHandle) break;
                    Thread.Sleep(5);
                }
            }
        }

        private bool HandleGgcOutboundNat(IntPtr h, byte[] buf, int recvLen, in ParsedPacket pkt,
            ThreadBufferPool ggcPool, byte[] ggcBatchBuf, WinDivertAddress[] ggcBatchAddrs, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.SrcPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4DstAddr);
            bool isSyn = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                         (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0;
            bool isFin = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0;
            long nowTicks = CurrentUtcTicks();

            TelegramNatEntry entry;
            if (isSyn)
            {
                if (!IsGgcHappyEyeballsIp(pkt.IPv4DstAddr, nowTicks))
                    return false;
                if ((Interlocked.Increment(ref _hotMapInsertTick) & 63) == 0 && _ggcNatTable.Count > 2048) PruneGgcNatTable();
                entry = new TelegramNatEntry
                {
                    OrigSrcIp = pkt.IPv4SrcAddr,
                    OrigDstIp = pkt.IPv4DstAddr,
                    OrigDstPort = pkt.DstPort,
                    LastActivityTicks = nowTicks,
                    FinSeenTicks = 0
                };
                _ggcNatTable[natKey] = entry;
            }
            else
            {
                // Zero mid-stream disruption: NEVER hijack an already-established direct socket!
                if (!_ggcNatTable.TryGetValue(natKey, out entry))
                    return false;
                Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
            }

            if (isFin && Interlocked.Read(ref entry.FinSeenTicks) == 0)
            {
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);
            }

            if (pkt.PayloadLength > MaxInboundNatTcpPayload)
            {
                PacketDesyncCodec.SegmentIpv4TcpNatPacketInto(buf, recvLen, pkt,
                    entry.OrigDstIp, clientPort,
                    entry.OrigSrcIp, (ushort)_ggcBridge.Port,
                    MaxInboundNatTcpPayload, ggcPool);
                if (ggcPool.ActionList.Count == 0) return false;
                SendBatch(h, null, ggcPool.ActionList, false, 6, false, ref addr, ggcBatchBuf, ggcBatchAddrs);
            }
            else
            {
                int exactLen = pkt.TotalLength;
                if (!PacketDesyncCodec.RewriteIpv4TcpNat(buf, exactLen,
                    entry.OrigDstIp, clientPort,
                    entry.OrigSrcIp, (ushort)_ggcBridge.Port))
                {
                    return false;
                }
                InjectInboundPacket(h, null, buf, exactLen, false, 6, ref addr, true);
            }

            if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
            {
                TelegramNatEntry current;
                if (_ggcNatTable.TryGetValue(natKey, out current) && ReferenceEquals(current, entry))
                {
                    TelegramNatEntry removed;
                    _ggcNatTable.TryRemove(natKey, out removed);
                }
            }
            return true;
        }

        private bool HandleGgcBridgeReply(IntPtr h, byte[] buf, int recvLen, in ParsedPacket pkt,
            ThreadBufferPool ggcPool, byte[] ggcBatchBuf, WinDivertAddress[] ggcBatchAddrs, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.DstPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4DstAddr);
            TelegramNatEntry entry;
            if (!_ggcNatTable.TryGetValue(natKey, out entry))
                return false;

            long nowTicks = CurrentUtcTicks();
            Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
            if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0 && Interlocked.Read(ref entry.FinSeenTicks) == 0)
            {
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);
            }

            if (pkt.PayloadLength > MaxInboundNatTcpPayload)
            {
                PacketDesyncCodec.SegmentIpv4TcpNatPacketInto(buf, recvLen, pkt,
                    entry.OrigDstIp, entry.OrigDstPort,
                    entry.OrigSrcIp, clientPort,
                    MaxInboundNatTcpPayload, ggcPool);
                if (ggcPool.ActionList.Count == 0) return false;
                SendBatch(h, null, ggcPool.ActionList, false, 6, false, ref addr, ggcBatchBuf, ggcBatchAddrs);
            }
            else
            {
                int exactLen = pkt.TotalLength;
                if (!PacketDesyncCodec.RewriteIpv4TcpNat(buf, exactLen,
                    entry.OrigDstIp, entry.OrigDstPort,
                    entry.OrigSrcIp, clientPort))
                {
                    return false;
                }
                InjectInboundPacket(h, null, buf, exactLen, false, 6, ref addr, true);
            }

            if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
            {
                TelegramNatEntry current;
                if (_ggcNatTable.TryGetValue(natKey, out current) && ReferenceEquals(current, entry))
                {
                    TelegramNatEntry removed;
                    _ggcNatTable.TryRemove(natKey, out removed);
                }
            }
            return true;
        }

        private void PruneGgcNatTable()
        {
            if (_ggcNatTable.IsEmpty) return;
            long now = CurrentUtcTicks();
            long idleCutoff = now - TimeSpan.FromMinutes(GgcNatIdleEvictionMinutes).Ticks;
            long finGraceCutoff = now - TimeSpan.FromSeconds(GgcNatFinGraceSeconds).Ticks;
            foreach (KeyValuePair<TelegramNatKey, TelegramNatEntry> kv in _ggcNatTable)
            {
                long lastAct = Interlocked.Read(ref kv.Value.LastActivityTicks);
                long finSeen = Interlocked.Read(ref kv.Value.FinSeenTicks);
                bool finExpired = (finSeen != 0 && finSeen < finGraceCutoff && lastAct < finGraceCutoff);
                if (finExpired || lastAct < idleCutoff)
                {
                    TelegramNatEntry ignored;
                    _ggcNatTable.TryRemove(kv.Key, out ignored);
                }
            }
        }

        internal static bool IsPrivateOrReservedIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFFu;
            uint b1 = (ip >> 16) & 0xFFu;
            if (b0 == 0u || b0 == 10u || b0 == 25u || b0 == 26u || b0 == 127u) return true;
            if (b0 == 100u && b1 >= 64u && b1 <= 127u) return true;
            if (b0 == 169u && b1 == 254u) return true;
            if (b0 == 172u && b1 >= 16u && b1 <= 31u) return true;
            if (b0 == 192u && b1 == 168u) return true;
            if (b0 == 198u && (b1 == 18u || b1 == 19u)) return true;
            if (b0 >= 224u) return true;
            return false;
        }

        private static bool IsExcludedDohDest(in ParsedPacket pkt)
        {
            return !pkt.IsIPv6
                ? IsExcludedDoHIpv4(pkt.IPv4DstAddr)
                : IsExcludedDoHIpv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo);
        }

        private byte LookupAutoTtl(in ParsedPacket pkt)
        {
            byte learned;
            if (!pkt.IsIPv6)
            {
                if (_autoTtlCache.TryGetIPv4(pkt.IPv4DstAddr, out learned))
                    return learned;
            }
            else
            {
                if (_autoTtlCache.TryGetIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo, out learned))
                    return learned;
            }
            return 10;
        }

        private void LookupAutoTtlAndHops(in ParsedPacket pkt, out byte autoTtl, out byte measuredHops)
        {
            autoTtl = LookupAutoTtl(pkt);
            IpAddrKey key = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
            if (!_measuredHopsCache.TryGet(key, out measuredHops, out _))
            {
                measuredHops = 0;
            }
        }

        private byte LookupMeasuredHops(in ParsedPacket pkt)
        {
            IpAddrKey key = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
            byte hops;
            return _measuredHopsCache.TryGet(key, out hops, out _) ? hops : (byte)0;
        }

        internal static bool IsStandardNonDiscordGameUdpPort(ushort dstPort)
        {
            return PacketDesyncCodec.IsKnownGameUdpPort(dstPort);
        }

        internal int DiscordCacheSyncCountForTest => Volatile.Read(ref _discordCacheSyncCountForTest);

        internal void ResetSyncStateForTest()
        {
            _discordVoiceIps.Clear();
            _antiCheatIps.Clear();
            _pureDomesticIps.Clear();
            _measuredRttMsCache.Clear();
            _synSentTicksByFlow.Clear();
            _autoLearnedBlockedIps.Clear();
            _autoLearnedBlockedHosts.Clear();
            _cleanSplitOnlyIps.Clear();
            _cleanSplitOnlyHosts.Clear();
            _cleanSplitAlertTrack.Clear();
            _recentUnknownHellos.Clear();
            DisarmEcmpDeadlineTimer();
            _establishedTlsFlows.Clear();
            _ecmpRehashIpWindows.Clear();
            _ecmpRehashedFlows.Clear();
            _ecmpConsecutiveDeadlineByIp.Clear();
            _ggcHappyEyeballsIps.Clear();
            ClearAllGgcPromotionState();
            _knownGgcQuicSlash24s.Clear();
            _quicAliveGgcSlash24s.Clear();
            _quicBlockedGgcSlash24s.Clear();
            _quicProbeFailBySlash24.Clear();
            _localIspGgcIpv4s.Clear();
            _ggcNatTable.Clear();
            CloseGgcHandleLocked();
            RefreshActiveOsDnsServersSnapshot();
            _multiSegHelloEnds.Clear();
            _trueMultiSegPqFlows.Clear();
            _voiceFlowStates.Clear();
            _gameUdpHandshakeStates.Clear();
            _lastClientHelloSeqByFlow.Clear();
            _synAckAliveIps.Clear();
            _telegramNatTable.Clear();
            Volatile.Write(ref _lastFastFailRstLenForTest, 0);
            Interlocked.Exchange(ref _ecmpRehashFastFailsCount, 0);
            Interlocked.Exchange(ref _ecmpActiveDeadlineFastFailsCount, 0);
            Interlocked.Exchange(ref _failedInboundInjections, 0);
            Interlocked.Exchange(ref _lastFailedInboundLogTicks, 0);
            Interlocked.Exchange(ref _lsoBatchFallbackCount, 0);
            Interlocked.Exchange(ref _tlsFatalAlertsObserved, 0);
            Interlocked.Exchange(ref _cleanSplitLearnedCount, 0);
            Interlocked.Exchange(ref _inboundHttpOn443DroppedCount, 0);
            Interlocked.Exchange(ref _localGgcQuicBadSumInjectedCount, 0);
            Interlocked.Exchange(ref _quicFakeInitialInjectedCount, 0);
            Interlocked.Exchange(ref _zeroCopyBulkPassthroughPackets, 0);
            Interlocked.Exchange(ref _tgDeadDcFastFailsCount, 0);
            _recentRstHostWindows.Clear();
            _ispGameThrottlingSetUtcTicks = 0;
            GameBypassAutoTriggered = false;
            Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
            Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
            Interlocked.Exchange(ref _lastDiscordActivityTicks, 0);
            Interlocked.Exchange(ref _discordCacheSyncCountForTest, 0);
            Interlocked.Exchange(ref _vpnResumeFlushCountForTest, 0);
            Interlocked.Exchange(ref _gameUdpPunchedFlowCount, 0);
            Interlocked.Exchange(ref _autoLearnedDpiCount, 0);
            Interlocked.Exchange(ref _serverHelloLockedCount, 0);
            Interlocked.Exchange(ref _strategyRotationsCount, 0);
            Interlocked.Exchange(ref _quicFastFallbacksCount, 0);
            Interlocked.Exchange(ref _voiceSilentRepunchCount, 0);
            Interlocked.Exchange(ref _universalUdpEscalations, 0);
            Volatile.Write(ref _lastEvaluatedStrategy, 0);
        }

        internal bool InspectOutboundUdpForTest(byte[] buf, int recvLen, in ParsedPacket pkt)
        {
            WinDivertAddress dummyAddr = default(WinDivertAddress);
            VoiceUdpActionKind ignoredAction;
            return HandleOutboundUdpCore(buf, recvLen, pkt, 0, null, 0L, out ignoredAction, ref dummyAddr);
        }

        internal VoiceUdpActionKind InspectDiscordVoiceUdpDecisionForTest(byte[] buf, int recvLen, in ParsedPacket pkt, long nowTicks)
        {
            WinDivertAddress dummyAddr = default(WinDivertAddress);
            VoiceUdpActionKind action;
            HandleOutboundUdpCore(buf, recvLen, pkt, 0, null, nowTicks, out action, ref dummyAddr);
            return action;
        }

        internal bool ObserveInboundDiscordVoiceForTest(in ParsedPacket pkt, long nowTicks)
        {
            return ObserveInboundDiscordVoicePacket(pkt, nowTicks);
        }

        internal bool InspectGameUdpAntiThrottleForTest(byte[] buf, int recvLen, in ParsedPacket pkt, byte measuredHops, out List<byte[]> decoysEmitted)
        {
            decoysEmitted = new List<byte[]>(4);
            WinDivertAddress dummyAddr = default(WinDivertAddress);
            VoiceUdpActionKind ignoredAction;
            HandleOutboundUdpCore(buf, recvLen, pkt, measuredHops, decoysEmitted, 0L, out ignoredAction, ref dummyAddr);
            return decoysEmitted.Count > 0;
        }

        private static void EvictHalf<TKey, TVal>(ConcurrentDictionary<TKey, TVal> dict)
        {
            if (dict == null) return;
            int target = Math.Max(1, dict.Count / 2);
            foreach (var kv in dict)
            {
                if (target-- <= 0) break;
                TVal ignored;
                dict.TryRemove(kv.Key, out ignored);
            }
        }

        internal void RunBackgroundReaper()
        {
            if (!_running) return;
            try
            {
                if (_telegramNatTable.IsEmpty && _ggcNatTable.IsEmpty && _ggcPromotedSlash24s.IsEmpty &&
                    _ggcWatchdogOnlySlash24s.IsEmpty && _ggcRaceRequiredSlash24s.IsEmpty &&
                    _seenHealthyGgcSlash24s.IsEmpty && _ggcDegradedFastRstSlash24s.IsEmpty &&
                    _ggcSilenceStreakBySlash24.IsEmpty && _trackedDirectGgcFlows.IsEmpty &&
                    _knownGgcQuicSlash24s.IsEmpty && _quicAliveGgcSlash24s.IsEmpty &&
                    _quicBlockedGgcSlash24s.IsEmpty && _quicProbeFailBySlash24.IsEmpty &&
                    _autoLearnedBlockedHosts.IsEmpty &&
                    _cleanSplitOnlyHosts.IsEmpty && _cleanSplitAlertTrack.IsEmpty && _synSentTicksByFlow.IsEmpty &&
                    _multiSegHelloEnds.IsEmpty && _trueMultiSegPqFlows.IsEmpty && _lastClientHelloSeqByFlow.IsEmpty &&
                    _voiceFlowStates.IsEmpty && _gameUdpHandshakeStates.IsEmpty &&
                    _recentUnknownHellos.IsEmpty && _establishedTlsFlows.IsEmpty &&
                    _ecmpRehashIpWindows.IsEmpty && _ecmpRehashedFlows.IsEmpty && _recentRstHostWindows.IsEmpty &&
                    _pendingDnsQueries.IsEmpty && !IspGameThrottlingDetected)
                {
                    IspStrategyCore.PruneStaleEntries();
                    try { LocalAuthoritativeDns.PruneCaches(); } catch { }
                    Interlocked.Increment(ref _lastReaperRunCountForTest);
                    return;
                }

                long nowTicks = CurrentUtcTicks();
                if (!_telegramNatTable.IsEmpty)
                {
                    PruneTelegramNatTable();
                    if (_telegramNatTable.Count > 4096)
                    {
                        EvictOldestHalfBy(_telegramNatTable, e => e.LastActivityTicks, 2048);
                    }
                }
                if (!_autoLearnedBlockedHosts.IsEmpty)
                {
                    foreach (var kv in _autoLearnedBlockedHosts)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long rem;
                            _autoLearnedBlockedHosts.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_autoLearnedBlockedHosts.Count > 1024) EvictHalf(_autoLearnedBlockedHosts);
                }
                if (!_multiSegHelloEnds.IsEmpty)
                {
                    foreach (var kv in _multiSegHelloEnds)
                    {
                        if (kv.Value.ExpiresAtTicks <= nowTicks)
                        {
                            MultiSegHelloState rem;
                            _multiSegHelloEnds.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_multiSegHelloEnds.Count > 1024) EvictHalf(_multiSegHelloEnds);
                }
                if (!_trueMultiSegPqFlows.IsEmpty)
                {
                    foreach (var kv in _trueMultiSegPqFlows)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long rem;
                            _trueMultiSegPqFlows.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_trueMultiSegPqFlows.Count > 1024) EvictHalf(_trueMultiSegPqFlows);
                }
                if (!_knownGgcQuicSlash24s.IsEmpty)
                {
                    foreach (var kv in _knownGgcQuicSlash24s)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long rem;
                            _knownGgcQuicSlash24s.TryRemove(kv.Key, out rem);
                        }
                    }
                }
                if (!_quicAliveGgcSlash24s.IsEmpty)
                {
                    foreach (var kv in _quicAliveGgcSlash24s)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long rem;
                            _quicAliveGgcSlash24s.TryRemove(kv.Key, out rem);
                        }
                    }
                }
                if (!_quicBlockedGgcSlash24s.IsEmpty)
                {
                    foreach (var kv in _quicBlockedGgcSlash24s)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long rem;
                            _quicBlockedGgcSlash24s.TryRemove(kv.Key, out rem);
                        }
                    }
                }
                if (!_quicProbeFailBySlash24.IsEmpty)
                {
                    long probeCutoff = nowTicks - TimeSpan.FromSeconds(30).Ticks;
                    foreach (var kv in _quicProbeFailBySlash24)
                    {
                        long lastTs;
                        lock (kv.Value) { lastTs = kv.Value.LastAttemptTicks; }
                        if (lastTs < probeCutoff)
                        {
                            QuicProbeFailState rem;
                            _quicProbeFailBySlash24.TryRemove(kv.Key, out rem);
                        }
                    }
                }
                if (!_lastClientHelloSeqByFlow.IsEmpty)
                {
                    long seqCutoff = nowTicks - TimeSpan.FromMinutes(5).Ticks;
                    foreach (var kv in _lastClientHelloSeqByFlow)
                    {
                        if (kv.Value.SeenTicks < seqCutoff)
                        {
                            LastHelloSeqEntry rem;
                            _lastClientHelloSeqByFlow.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_lastClientHelloSeqByFlow.Count > MaxLastHelloSeqEntries)
                    {
                        EvictOldestHalfBy(_lastClientHelloSeqByFlow, e => e.SeenTicks, MaxLastHelloSeqEntries / 2);
                    }
                }
                if (!_voiceFlowStates.IsEmpty)
                {
                    long vCutoff = nowTicks - (_voiceFlowStates.Count > 512
                        ? TimeSpan.FromSeconds(60).Ticks
                        : TimeSpan.FromMinutes(3).Ticks);
                    foreach (var kv in _voiceFlowStates)
                    {
                        if (Interlocked.Read(ref kv.Value.LastSeenTicks) < vCutoff)
                        {
                            VoiceFlowState rem;
                            _voiceFlowStates.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_voiceFlowStates.Count > 2048)
                    {
                        EvictOldestHalfBy(_voiceFlowStates, v => Interlocked.Read(ref v.LastSeenTicks), 1024);
                    }
                }
                if (!_gameUdpHandshakeStates.IsEmpty)
                {
                    long gCutoff = nowTicks - TimeSpan.FromMinutes(5).Ticks;
                    foreach (var kv in _gameUdpHandshakeStates)
                    {
                        if (Interlocked.Read(ref kv.Value.LastSeenTicks) < gCutoff)
                        {
                            GameUdpFlowState rem;
                            _gameUdpHandshakeStates.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_gameUdpHandshakeStates.Count > 1024)
                    {
                        EvictOldestHalfBy(_gameUdpHandshakeStates, g => Interlocked.Read(ref g.LastSeenTicks), 768);
                    }
                }
                if (!_synSentTicksByFlow.IsEmpty)
                {
                    long synCutoff = nowTicks - TimeSpan.FromSeconds(10).Ticks;
                    foreach (var kv in _synSentTicksByFlow)
                    {
                        if (kv.Value < synCutoff)
                        {
                            long rem;
                            _synSentTicksByFlow.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_synSentTicksByFlow.Count > 1024) EvictHalf(_synSentTicksByFlow);
                }
                if (!_recentUnknownHellos.IsEmpty)
                {
                    long helloCutoff = nowTicks - TimeSpan.FromSeconds(12).Ticks;
                    foreach (var kv in _recentUnknownHellos)
                    {
                        if (kv.Value.SentTicks < helloCutoff)
                        {
                            PendingUnknownHello rem;
                            _recentUnknownHellos.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_recentUnknownHellos.Count > 512) EvictHalf(_recentUnknownHellos);
                }
                if (!_establishedTlsFlows.IsEmpty)
                {
                    long estCutoff = nowTicks - TimeSpan.FromSeconds(30).Ticks;
                    foreach (var kv in _establishedTlsFlows)
                    {
                        if (kv.Value.EstablishedTicks < estCutoff)
                        {
                            EstablishedTlsFlow rem;
                            _establishedTlsFlows.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_establishedTlsFlows.Count > 1024) EvictHalf(_establishedTlsFlows);
                }
                if (!_ecmpRehashIpWindows.IsEmpty)
                {
                    long rehashCutoff = nowTicks - TimeSpan.FromSeconds(30).Ticks;
                    foreach (var kv in _ecmpRehashIpWindows)
                    {
                        if (kv.Value.WindowStartTicks < rehashCutoff)
                        {
                            EcmpIpWindow rem;
                            _ecmpRehashIpWindows.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_ecmpRehashIpWindows.Count > 512) EvictHalf(_ecmpRehashIpWindows);
                }
                if (!_ecmpRehashedFlows.IsEmpty)
                {
                    long flowCutoff = nowTicks - TimeSpan.FromSeconds(30).Ticks;
                    foreach (var kv in _ecmpRehashedFlows)
                    {
                        if (kv.Value < flowCutoff)
                        {
                            long rem;
                            _ecmpRehashedFlows.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_ecmpRehashedFlows.Count > 1024) EvictHalf(_ecmpRehashedFlows);
                }
                if (!_cleanSplitOnlyHosts.IsEmpty)
                {
                    foreach (var kv in _cleanSplitOnlyHosts)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long rem;
                            _cleanSplitOnlyHosts.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_cleanSplitOnlyHosts.Count > MaxCleanSplitOnlyHosts) EvictHalf(_cleanSplitOnlyHosts);
                }
                if (!_cleanSplitAlertTrack.IsEmpty)
                {
                    long alertCutoff = nowTicks - TimeSpan.FromSeconds(CleanSplitAlertConfirmWindowSeconds * 2).Ticks;
                    foreach (var kv in _cleanSplitAlertTrack)
                    {
                        if (kv.Value.WindowStartTicks < alertCutoff)
                        {
                            CleanSplitAlertState rem;
                            _cleanSplitAlertTrack.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_cleanSplitAlertTrack.Count > 512) EvictHalf(_cleanSplitAlertTrack);
                }
                if (!_ggcNatTable.IsEmpty)
                {
                    PruneGgcNatTable();
                    if (_ggcNatTable.Count > 2048)
                    {
                        EvictOldestHalfBy(_ggcNatTable, e => e.LastActivityTicks, 1024);
                    }
                }
                if (!_ggcPromotedSlash24s.IsEmpty)
                {
                    foreach (KeyValuePair<uint, long> kv in _ggcPromotedSlash24s)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long ig;
                            _ggcPromotedSlash24s.TryRemove(kv.Key, out ig);
                            _ggcWatchdogOnlySlash24s.TryRemove(kv.Key, out ig);
                            _ggcRaceRequiredSlash24s.TryRemove(kv.Key, out ig);
                        }
                    }
                    if (_ggcPromotedSlash24s.IsEmpty && _ggcNatTable.IsEmpty &&
                        _ggcHandle != IntPtr.Zero && _ggcHandle != WinDivertNative.InvalidHandleValue)
                    {
                        CloseGgcHandleLocked();
                    }
                }
                if (!_ggcWatchdogOnlySlash24s.IsEmpty)
                {
                    foreach (KeyValuePair<uint, long> kv in _ggcWatchdogOnlySlash24s)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long ig;
                            _ggcWatchdogOnlySlash24s.TryRemove(kv.Key, out ig);
                        }
                    }
                }
                if (!_ggcRaceRequiredSlash24s.IsEmpty)
                {
                    foreach (KeyValuePair<uint, long> kv in _ggcRaceRequiredSlash24s)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long ig;
                            _ggcRaceRequiredSlash24s.TryRemove(kv.Key, out ig);
                        }
                    }
                }
                if (!_seenHealthyGgcSlash24s.IsEmpty)
                {
                    foreach (KeyValuePair<uint, long> kv in _seenHealthyGgcSlash24s)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long ig;
                            _seenHealthyGgcSlash24s.TryRemove(kv.Key, out ig);
                        }
                    }
                }
                if (!_ggcDegradedFastRstSlash24s.IsEmpty)
                {
                    foreach (KeyValuePair<uint, long> kv in _ggcDegradedFastRstSlash24s)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long ig;
                            _ggcDegradedFastRstSlash24s.TryRemove(kv.Key, out ig);
                        }
                    }
                }
                if (!_ggcSilenceStreakBySlash24.IsEmpty)
                {
                    long streakCutoff = nowTicks - TimeSpan.FromMinutes(GgcSilenceStreakWindowMinutes * 2).Ticks;
                    foreach (KeyValuePair<uint, GgcSilenceStreakState> kv in _ggcSilenceStreakBySlash24)
                    {
                        bool expired;
                        lock (kv.Value)
                        {
                            expired = kv.Value.ConsecutiveCount <= 0 || kv.Value.WindowStartTicks < streakCutoff;
                        }
                        if (expired)
                        {
                            GgcSilenceStreakState ig;
                            _ggcSilenceStreakBySlash24.TryRemove(kv.Key, out ig);
                        }
                    }
                }
                if (!_trackedDirectGgcFlows.IsEmpty)
                {
                    long directCutoff = nowTicks - TimeSpan.FromMinutes(DirectGgcTrackedFlowExpiryMinutes).Ticks;
                    foreach (KeyValuePair<ulong, TrackedDirectGgcFlow> kv in _trackedDirectGgcFlows)
                    {
                        if (kv.Value.EstablishedTicks < directCutoff)
                        {
                            TrackedDirectGgcFlow ig;
                            _trackedDirectGgcFlows.TryRemove(kv.Key, out ig);
                        }
                    }
                    if (_trackedDirectGgcFlows.Count > DirectGgcTrackedFlowMaxCount)
                    {
                        EvictOldestHalfBy(_trackedDirectGgcFlows, f => f.EstablishedTicks, DirectGgcTrackedFlowMaxCount / 2);
                    }
                }
                if (!_recentRstHostWindows.IsEmpty)
                {
                    long rstCutoff = nowTicks - TimeSpan.FromSeconds(30).Ticks;
                    foreach (var kv in _recentRstHostWindows)
                    {
                        if (kv.Value.WindowStartTicks < rstCutoff)
                        {
                            RstBurstState rem;
                            _recentRstHostWindows.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_recentRstHostWindows.Count > 1024) EvictHalf(_recentRstHostWindows);
                }
                if (!_pendingDnsQueries.IsEmpty)
                {
                    PrunePendingDnsQueries(nowTicks);
                }
                MaybeDecayIspGameThrottling(nowTicks);
                IspStrategyCore.PruneStaleEntries();
                try { LocalAuthoritativeDns.PruneCaches(); } catch { }
                Interlocked.Increment(ref _lastReaperRunCountForTest);
            }
            catch { }
        }

        private static void EvictOldestHalfBy<TKey, TVal>(
            ConcurrentDictionary<TKey, TVal> dict, Func<TVal, long> ticksSelector, int keepCount)
        {
            if (dict == null || dict.Count <= keepCount) return;
            var snapshot = new List<KeyValuePair<TKey, long>>(dict.Count);
            foreach (var kv in dict)
            {
                snapshot.Add(new KeyValuePair<TKey, long>(kv.Key, ticksSelector(kv.Value)));
            }
            if (snapshot.Count <= keepCount) return;
            snapshot.Sort((a, b) => a.Value.CompareTo(b.Value));
            int toRemove = snapshot.Count - keepCount;
            for (int i = 0; i < toRemove; i++)
            {
                TVal rem;
                dict.TryRemove(snapshot[i].Key, out rem);
            }
        }

        private bool IsKnownDiscordVoiceDestination(in ParsedPacket pkt, long nowTicks)
        {
            if (!pkt.IsIPv6 && PacketDesyncCodec.IsDiscordVoiceRangeIPv4(pkt.IPv4DstAddr, pkt.DstPort))
                return true;

            IpAddrKey key = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);

            long expires;
            if (_discordVoiceIps.TryGet(key, out expires, out _) && expires >= nowTicks)
                return true;

            // Sync from DohResolver.AddressCache ONLY when DohResolver.DiscordAddressVersion changed
            // AND at most once per >=5s cooldown so game STUN/DTLS packets never scan AddressCache!
            long ver = DohResolver.DiscordAddressVersion;
            if (ver != Interlocked.Read(ref _lastSyncedDiscordVersion))
            {
                long prevSync = Interlocked.Read(ref _lastDiscordIpSyncTicks);
                if (nowTicks - prevSync >= TimeSpan.FromSeconds(5).Ticks &&
                    Interlocked.CompareExchange(ref _lastDiscordIpSyncTicks, nowTicks, prevSync) == prevSync)
                {
                    Interlocked.Exchange(ref _lastSyncedDiscordVersion, ver);
                    SyncDiscordVoiceIpsFromDohCache(nowTicks);
                    if (_discordVoiceIps.TryGet(key, out expires, out _) && expires >= nowTicks)
                        return true;
                }
            }

            return false;
        }

        private void SyncDiscordVoiceIpsFromDohCache(long nowTicks)
        {
            Interlocked.Increment(ref _discordCacheSyncCountForTest);
            try
            {
                long expires = nowTicks + TimeSpan.FromMinutes(VoiceFlowIdleEvictionMinutes).Ticks;
                foreach (var kv in DohResolver.DiscordAddressCache)
                {
                    if (!PacketDesyncCodec.IsDiscordHost(kv.Key) || kv.Value == null) continue;
                    var ips = kv.Value;
                    for (int i = 0; i < ips.Length; i++)
                    {
                        var ip = ips[i];
                        if (ip == null) continue;
                        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            byte[] b = ip.GetAddressBytes();
                            uint v4 = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                            _discordVoiceIps.Put(IpAddrKey.FromIPv4(v4), expires, nowTicks);
                        }
                        else if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                        {
                            byte[] b = ip.GetAddressBytes();
                            ulong hi = ParsedPacket.ReadUInt64Be(b, 0);
                            ulong lo = ParsedPacket.ReadUInt64Be(b, 8);
                            _discordVoiceIps.Put(IpAddrKey.FromIPv6(hi, lo), expires, nowTicks);
                        }
                    }
                }
            }
            catch { }
        }

        private void PruneExpiredMultiSegHellosIfNeeded(long nowTicks)
        {
            if (_multiSegHelloEnds.IsEmpty && _trueMultiSegPqFlows.IsEmpty) return;
            long prevPrune = Interlocked.Read(ref _lastMultiSegPruneTicks);
            if (nowTicks - prevPrune < TimeSpan.FromSeconds(2).Ticks) return;
            if (Interlocked.CompareExchange(ref _lastMultiSegPruneTicks, nowTicks, prevPrune) != prevPrune) return;

            foreach (var kv in _multiSegHelloEnds)
            {
                if (nowTicks > kv.Value.ExpiresAtTicks)
                {
                    MultiSegHelloState ignored;
                    _multiSegHelloEnds.TryRemove(kv.Key, out ignored);
                }
            }
            if (!_trueMultiSegPqFlows.IsEmpty)
            {
                foreach (var kv in _trueMultiSegPqFlows)
                {
                    if (nowTicks > kv.Value)
                    {
                        long ignoredPq;
                        _trueMultiSegPqFlows.TryRemove(kv.Key, out ignoredPq);
                    }
                }
            }
        }

        internal string GetPendingHelloHostForTest(in ParsedPacket pkt)
        {
            PendingUnknownHello h;
            return _recentUnknownHellos.TryGetValue(BuildFlowKey(pkt), out h) ? h.Host : null;
        }

        internal bool InspectOutboundTcpForTest(byte[] buf, int recvLen, in ParsedPacket pkt)
        {
            WinDivertAddress dummyAddr = default(WinDivertAddress);
            return HandleOutboundTcp(buf, recvLen, pkt, ref dummyAddr);
        }

        internal List<DesyncPacketAction> InspectOutboundTcpActionsForTest(byte[] buf, int recvLen, in ParsedPacket pkt)
        {
            _mainPool.Reset();
            WinDivertAddress dummyAddr = default(WinDivertAddress);
            bool handled = HandleOutboundTcp(buf, recvLen, pkt, ref dummyAddr);
            var snapshot = new List<DesyncPacketAction>(_mainPool.ActionList.Count);
            if (!handled) return snapshot;
            for (int i = 0; i < _mainPool.ActionList.Count; i++)
            {
                DesyncPacketAction act = _mainPool.ActionList[i];
                int len = act.PacketLength > 0 ? act.PacketLength : (act.PacketBytes != null ? act.PacketBytes.Length : 0);
                byte[] copy = new byte[len];
                if (len > 0 && act.PacketBytes != null)
                {
                    Buffer.BlockCopy(act.PacketBytes, 0, copy, 0, len);
                }
                snapshot.Add(new DesyncPacketAction
                {
                    PacketBytes = copy,
                    PacketLength = len,
                    IsFake = act.IsFake
                });
            }
            return snapshot;
        }

        internal static List<byte[]> BuildEscalatedVoiceBurstForTest(
            byte[] origBuf, int origLen, in ParsedPacket pkt, UdpDesyncEscalationLevel level, byte measuredServerHops = 0)
        {
            var list = new List<byte[]>(10);
            if (origBuf == null || origLen < pkt.IpHdrLength + 8) return list;
            byte[] ttlSet = IspStrategyCore.GetEscalatedUdpDecoyTtls(level, measuredServerHops);
            int idDelta = 1;
            for (int i = 0; i < ttlSet.Length; i++)
            {
                byte[] decoy = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(level);
                list.Add(PacketDesyncCodec.BuildUdpPacketFromOriginal(origBuf, pkt, decoy, ttlSet[i], idDelta++, false));
            }
            if (level == UdpDesyncEscalationLevel.PostRealAndPad)
            {
                for (int i = 0; i < 2; i++)
                {
                    byte[] postDecoy = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(level);
                    list.Add(PacketDesyncCodec.BuildUdpPacketFromOriginal(origBuf, pkt, postDecoy, 128, idDelta++, false));
                }
            }
            return list;
        }

        internal static List<byte[]> BuildDiscordVoiceBurstForTest(byte[] origBuf, int origLen, in ParsedPacket pkt, byte measuredServerHops, bool isRepunch)
        {
            var list = new List<byte[]>(8);
            if (origBuf == null || origLen < pkt.IpHdrLength + 8) return list;
            byte[] ttlSet = IspStrategyCore.GetCalibratedVoiceDecoyTtls(measuredServerHops);
            if (ttlSet == null || ttlSet.Length == 0) ttlSet = VoiceDecoyTtls;
            int maxAllowedTtl = measuredServerHops > 0 ? Math.Min(Math.Max(2, measuredServerHops - 2), 10) : 6;
            int idDelta = 1;
            for (int i = 0; i < 4; i++)
            {
                byte ttl = ttlSet[i % ttlSet.Length];
                if (isRepunch)
                {
                    int shifted = ttl + (i < 2 ? 1 : 2);
                    ttl = (byte)Math.Max(2, shifted);
                }
                if (ttl > maxAllowedTtl) ttl = (byte)Math.Max(2, maxAllowedTtl);
                byte[] decoy = PolymorphicStealthCodec.BuildPolymorphicVoiceUdpDecoy();
                list.Add(PacketDesyncCodec.BuildUdpPacketFromOriginal(origBuf, pkt, decoy, ttl, idDelta++, false));
            }
            byte fullTtl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            int badSumCount = isRepunch ? 3 : 2;
            for (int i = 0; i < badSumCount; i++)
            {
                byte[] decoy = PolymorphicStealthCodec.BuildPolymorphicVoiceUdpDecoy();
                list.Add(PacketDesyncCodec.BuildUdpPacketFromOriginal(origBuf, pkt, decoy, fullTtl, idDelta++, true));
            }
            return list;
        }

        internal int InspectOutboundTcpTierForTest(byte[] buf, int recvLen, in ParsedPacket pkt, out int fakeCount, out int segCount)
        {
            fakeCount = 0;
            segCount = 0;
            _mainPool.Reset();
            WinDivertAddress dummyAddr = default(WinDivertAddress);
            bool handled = HandleOutboundTcp(buf, recvLen, pkt, ref dummyAddr);
            if (!handled) return 0;
            for (int i = 0; i < _mainPool.ActionList.Count; i++)
            {
                if (_mainPool.ActionList[i].IsFake) fakeCount++;
                else segCount++;
            }
            return fakeCount > 0 ? 2 : 1;
        }

        internal KernelTlsStrategy InspectOutboundTcpStrategyForTest(byte[] buf, int recvLen, in ParsedPacket pkt, out int fakeCount, out int segCount)
        {
            fakeCount = 0;
            segCount = 0;
            _mainPool.Reset();
            Volatile.Write(ref _lastEvaluatedStrategy, 0);
            WinDivertAddress dummyAddr = default(WinDivertAddress);
            HandleOutboundTcp(buf, recvLen, pkt, ref dummyAddr);
            for (int i = 0; i < _mainPool.ActionList.Count; i++)
            {
                if (_mainPool.ActionList[i].IsFake) fakeCount++;
                else segCount++;
            }
            return (KernelTlsStrategy)Volatile.Read(ref _lastEvaluatedStrategy);
        }

        internal int InspectGameAdaptiveTlsForTest(byte[] buf, int recvLen, in ParsedPacket pkt, out int fakeCount, out int segCount, out bool autoTriggered)
        {
            int tier = InspectOutboundTcpTierForTest(buf, recvLen, pkt, out fakeCount, out segCount);
            autoTriggered = GameBypassAutoTriggered;
            return tier;
        }

        internal int GameUdpPunchedFlowCountForTest => Volatile.Read(ref _gameUdpPunchedFlowCount);

        internal void ObserveInboundSynAckForTest(in ParsedPacket pkt, long nowTicks)
        {
            ObserveInboundSynAck(pkt, nowTicks);
        }

        internal int GetMeasuredRttMsForIpv4ForTest(uint ipv4HostOrder)
        {
            int rtt;
            return _measuredRttMsCache.TryGet(IpAddrKey.FromIPv4(ipv4HostOrder), out rtt, out _) ? rtt : 0;
        }

        internal int RunActiveServerHelloDeadlineSweepForTest()
        {
            return ProcessActiveServerHelloDeadlines(forTest: true);
        }

        internal bool IsEcmpDeadlineTimerArmedForTest
        {
            get { lock (_ecmpDeadlineTimerLock) { return _ecmpDeadlineTimerArmed; } }
        }

        private void ArmEcmpDeadlineTimerIfNeeded()
        {
            if (!_running || _recentUnknownHellos.IsEmpty) return;
            lock (_ecmpDeadlineTimerLock)
            {
                if (!_running || _recentUnknownHellos.IsEmpty || _ecmpDeadlineTimerArmed) return;
                _ecmpDeadlineTimerArmed = true;
                if (_ecmpDeadlineTimer == null)
                {
                    _ecmpDeadlineTimer = new Timer(_ => OnEcmpDeadlineTimerFired(), null, EcmpRehashDeadlineTickMs, Timeout.Infinite);
                }
                else
                {
                    try { _ecmpDeadlineTimer.Change(EcmpRehashDeadlineTickMs, Timeout.Infinite); } catch { }
                }
            }
        }

        private void DisarmEcmpDeadlineTimer()
        {
            lock (_ecmpDeadlineTimerLock)
            {
                _ecmpDeadlineTimerArmed = false;
                if (_ecmpDeadlineTimer != null)
                {
                    try { _ecmpDeadlineTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                }
            }
        }

        private void DisposeEcmpDeadlineTimer()
        {
            lock (_ecmpDeadlineTimerLock)
            {
                _ecmpDeadlineTimerArmed = false;
                if (_ecmpDeadlineTimer != null)
                {
                    try { _ecmpDeadlineTimer.Dispose(); } catch { }
                    _ecmpDeadlineTimer = null;
                }
            }
        }

        private void OnEcmpDeadlineTimerFired()
        {
            try
            {
                ProcessActiveServerHelloDeadlines(forTest: false);
            }
            catch { }
            finally
            {
                lock (_ecmpDeadlineTimerLock)
                {
                    if (_running && !_recentUnknownHellos.IsEmpty && _ecmpDeadlineTimer != null)
                    {
                        _ecmpDeadlineTimerArmed = true;
                        try { _ecmpDeadlineTimer.Change(EcmpRehashDeadlineTickMs, Timeout.Infinite); } catch { _ecmpDeadlineTimerArmed = false; }
                    }
                    else
                    {
                        _ecmpDeadlineTimerArmed = false;
                    }
                }
            }
        }

        private int ProcessActiveServerHelloDeadlines(bool forTest)
        {
            if (_recentUnknownHellos.IsEmpty) return 0;
            IntPtr hLive = _handle;
            if (!forTest && (!_running || hLive == IntPtr.Zero || hLive == WinDivertNative.InvalidHandleValue))
                return 0;

            long nowTicks = CurrentUtcTicks();
            int fired = 0;
            byte[] localRstBuf = null;

            foreach (var kv in _recentUnknownHellos)
            {
                PendingUnknownHello snap = kv.Value;
                if (!snap.ActiveDeadlineEligible || snap.IsUnescalatedGame || snap.DeadlineTicks <= 0 || nowTicks < snap.DeadlineTicks)
                    continue;
                if (!string.IsNullOrEmpty(snap.Host) &&
                    (PacketDesyncCodec.IsPureDomesticDomain(snap.Host) ||
                     PacketDesyncCodec.IsAntiCheatDomain(snap.Host)))
                    continue;

                ulong fKey = kv.Key;
                PendingUnknownHello removed;
                if (!_recentUnknownHellos.TryRemove(fKey, out removed))
                    continue;

                if (!removed.ActiveDeadlineEligible || removed.IsUnescalatedGame ||
                    removed.DeadlineTicks <= 0 || nowTicks < removed.DeadlineTicks)
                    continue;

                long prevFlowRehash;
                bool alreadyRehashedFlow = _ecmpRehashedFlows.TryGetValue(fKey, out prevFlowRehash) &&
                    nowTicks >= prevFlowRehash &&
                    (nowTicks - prevFlowRehash) < TimeSpan.FromSeconds(15).Ticks;
                if (alreadyRehashedFlow || !TryConsumeEcmpRehashIpBudget(removed.DstIp, nowTicks))
                    continue;

                if (localRstBuf == null) localRstBuf = new byte[128];
                int rstLen = PacketDesyncCodec.BuildInboundTcpRstFromTupleInto(
                    removed.IsIPv6,
                    removed.IPv4SrcAddr,
                    removed.IsIPv6 ? 0u : (uint)removed.DstIp.Lo,
                    removed.IPv6SrcAddrHi, removed.IPv6SrcAddrLo,
                    removed.IsIPv6 ? removed.DstIp.Hi : 0UL,
                    removed.IsIPv6 ? removed.DstIp.Lo : 0UL,
                    removed.SrcPort, removed.DstPort,
                    removed.ServerNextSeq, removed.ClientNextSeq,
                    localRstBuf);
                if (rstLen <= 0) continue;

                if (_ecmpRehashedFlows.Count > 1024) EvictHalf(_ecmpRehashedFlows);
                _ecmpRehashedFlows[fKey] = nowTicks;
                int prevConsec;
                int nextConsec = (_ecmpConsecutiveDeadlineByIp.TryGet(removed.DstIp, out prevConsec, out _) && prevConsec > 0)
                    ? Math.Min(prevConsec + 1, 16)
                    : 1;
                _ecmpConsecutiveDeadlineByIp.Put(removed.DstIp, nextConsec, nowTicks);
                ClearCleanSplitOnly(removed.Host, removed.DstIp);
                Volatile.Write(ref _lastFastFailRstLenForTest, rstLen);
                Interlocked.Increment(ref _ecmpRehashFastFailsCount);
                Interlocked.Increment(ref _ecmpActiveDeadlineFastFailsCount);
                MultiSegHelloState igMs; _multiSegHelloEnds.TryRemove(fKey, out igMs);
                if (!_trueMultiSegPqFlows.IsEmpty) { long igPq; _trueMultiSegPqFlows.TryRemove(fKey, out igPq); }
                LastHelloSeqEntry igSq; _lastClientHelloSeqByFlow.TryRemove(fKey, out igSq);

                if (!forTest)
                {
                    lock (_mainHandleLock)
                    {
                        IntPtr hSend = _handle;
                        if (_running && hSend != IntPtr.Zero && hSend != WinDivertNative.InvalidHandleValue)
                        {
                            WinDivertAddress clonedAddr = removed.BaseAddr;
                            InjectInboundPacket(hSend, null, localRstBuf, rstLen, removed.IsIPv6, 6, ref clonedAddr);
                        }
                    }
                }

                fired++;
            }
            return fired;
        }

        private void ObserveInboundSynAck(in ParsedPacket pkt, long nowTicks)
        {
            byte learned = PacketDesyncCodec.ComputeAutoTtl(pkt.Ttl);
            byte measuredHops = PacketDesyncCodec.ComputeMeasuredHops(pkt.Ttl);
            long synAliveUntil = nowTicks + TimeSpan.FromMinutes(30).Ticks;
            IpAddrKey synKey = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4SrcAddr);
            if (!pkt.IsIPv6)
            {
                _autoTtlCache.PutIPv4(pkt.IPv4SrcAddr, learned);
            }
            else
            {
                _autoTtlCache.PutIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo, learned);
            }
            _synAckAliveIps.Put(synKey, synAliveUntil, nowTicks);
            if (measuredHops > 0)
            {
                _measuredHopsCache.Put(synKey, measuredHops, nowTicks);
            }

            ulong revKey = BuildReverseFlowKey(pkt);
            if (!_synSentTicksByFlow.IsEmpty)
            {
                long synSentTicks;
                if (_synSentTicksByFlow.TryRemove(revKey, out synSentTicks) && nowTicks >= synSentTicks)
                {
                    long rttMsLong = (nowTicks - synSentTicks) / TimeSpan.TicksPerMillisecond;
                    if (rttMsLong >= 1 && rttMsLong <= 10000)
                    {
                        int clampedRtt = (int)Math.Max(15L, Math.Min(3000L, rttMsLong));
                        int prevRtt;
                        int nextRtt = (_measuredRttMsCache.TryGet(synKey, out prevRtt, out _) && prevRtt > 0)
                            ? ((prevRtt * 3 + clampedRtt) / 4)
                            : clampedRtt;
                        _measuredRttMsCache.Put(synKey, nextRtt, nowTicks);
                    }
                }
            }
            if (!_multiSegHelloEnds.IsEmpty)
            {
                MultiSegHelloState ignored;
                _multiSegHelloEnds.TryRemove(revKey, out ignored);
            }
        }

        internal void ObserveInboundServerHelloForTest(in ParsedPacket pkt, long nowTicks)
        {
            ObserveInboundServerHello(pkt, nowTicks);
        }

        internal bool EvaluateVoiceSilenceRepunchForTest(
            long firstSeenTicks, long lastInboundReplyTicks, int outboundCount, long lastRepunchTicks, long nowTicks)
        {
            return ShouldTriggerVoiceSilenceRepunch(
                firstSeenTicks, lastInboundReplyTicks, outboundCount, lastRepunchTicks, nowTicks, false);
        }

        internal void ObserveInboundTcpRstForTest(in ParsedPacket pkt, long nowTicks)
        {
            ObserveInboundTcpRst(pkt, nowTicks);
        }

        internal void ObserveInboundTlsFatalAlertForTest(byte[] buf, int len, ParsedPacket pkt, long nowTicks)
        {
            ObserveInboundTlsFatalAlert(buf, len, pkt, nowTicks);
        }

        internal bool ObserveInboundHttpOnTlsPortForTest(byte[] buf, int len, in ParsedPacket pkt, long nowTicks, out byte[] rstPacket)
        {
            rstPacket = null;
            int rstLen;
            bool dropped = ObserveInboundHttpOnTlsPort(buf, len, pkt, nowTicks, out rstLen);
            if (dropped && rstLen > 0)
            {
                rstPacket = new byte[rstLen];
                Buffer.BlockCopy(_mainScratchRst, 0, rstPacket, 0, rstLen);
            }
            return dropped;
        }

        internal bool IsCleanSplitOnlyIpv4ForTest(string host, uint dstIpHostOrder, long nowTicks)
        {
            return IsCleanSplitOnly(host, IpAddrKey.FromIPv4(dstIpHostOrder), nowTicks);
        }

        private static bool IsCloudflareAnycastIpv4(uint ip)
        {
            return (ip & 0xFFF00000u) == 0x68100000u || // 104.16.0.0/12
                   (ip & 0xFFFE0000u) == 0xA29E0000u || // 162.158.0.0/15
                   (ip & 0xFFF80000u) == 0xAC400000u || // 172.64.0.0/13
                   (ip & 0xFFFFF000u) == 0xBC726000u || // 188.114.96.0/20
                   (ip & 0xFFFFF000u) == 0xBE5DF000u || // 190.93.240.0/20
                   (ip & 0xFFFF8000u) == 0xC6298000u || // 198.41.128.0/17
                   (ip & 0xFFFFC000u) == 0x6CA2C000u || // 108.162.192.0/18
                   (ip & 0xFFFFC000u) == 0x8D654000u;   // 141.101.64.0/18
        }

        private static bool HostMatchesSuffix(string host, string suffix)
        {
            if (host.Length == suffix.Length)
                return host.Equals(suffix, StringComparison.OrdinalIgnoreCase);
            return host.Length > suffix.Length &&
                   host[host.Length - suffix.Length - 1] == '.' &&
                   host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase);
        }

        private static readonly string[] ProtectedCleanSplitHostSuffixes = new string[]
        {
            "cloudflare.com", "cloudflareinsights.com",
            "rutracker.org", "rutracker.net", "rutor.info", "nnmclub.to", "ntc.party",
            "roblox.com", "rbxcdn.com",
            "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net",
            "twitter.com", "x.com", "twimg.com",
            "ytimg.com", "ggpht.com", "googleapis.com",
            "openai.com", "chatgpt.com", "claude.ai", "anthropic.com",
            "spotify.com", "twitch.tv"
        };

        internal bool IsProtectedFromCleanSplitOnly(string host, IpAddrKey dstIp, long nowTicks)
        {
            if (!string.IsNullOrEmpty(host))
            {
                if (PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(host) ||
                    PacketDesyncCodec.IsDiscordHost(host) ||
                    PacketDesyncCodec.IsSoundCloudHost(host) ||
                    IsAutoLearnedHost(host, nowTicks))
                {
                    return true;
                }
                for (int i = 0; i < ProtectedCleanSplitHostSuffixes.Length; i++)
                {
                    if (HostMatchesSuffix(host, ProtectedCleanSplitHostSuffixes[i]))
                        return true;
                }
            }

            if (!dstIp.IsIPv6 && dstIp.Lo != 0UL)
            {
                uint ip4 = (uint)dstIp.Lo;
                if (IsKnownGoogleOrDiscordQuicIpv4(ip4) ||
                    IsCloudflareAnycastIpv4(ip4) ||
                    WintunHybridEngine.IsRobloxSubnetIpv4(ip4) ||
                    IsGgcRaceEligibleIpv4(ip4))
                {
                    return true;
                }
            }
            else if (dstIp.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv6(dstIp.Hi, dstIp.Lo))
            {
                return true;
            }

            long alExp;
            if (_autoLearnedBlockedIps.Count > 0 && _autoLearnedBlockedIps.TryGet(dstIp, out alExp, out _) && alExp > nowTicks)
                return true;

            return false;
        }

        private void ClearCleanSplitOnly(string host, IpAddrKey dstIp)
        {
            if (!string.IsNullOrEmpty(host))
            {
                long rem;
                _cleanSplitOnlyHosts.TryRemove(host, out rem);
                CleanSplitAlertState remAlert;
                _cleanSplitAlertTrack.TryRemove(host, out remAlert);
            }
            if (dstIp.IsIPv6 || dstIp.Lo != 0UL)
            {
                if (_cleanSplitOnlyIps.Count > 0)
                {
                    _cleanSplitOnlyIps.Put(dstIp, 0L, 0L);
                }
                string ipKey = FormatFlowIpKey(dstIp);
                if (!string.IsNullOrEmpty(ipKey))
                {
                    CleanSplitAlertState remIpAlert;
                    _cleanSplitAlertTrack.TryRemove(ipKey, out remIpAlert);
                }
            }
        }

        private void RecordCleanSplitOnly(string host, IpAddrKey dstIp, long nowTicks)
        {
            if (IsProtectedFromCleanSplitOnly(host, dstIp, nowTicks))
                return;
            long until = nowTicks + TimeSpan.FromMinutes(CleanSplitOnlyMinutes).Ticks;
            if (!string.IsNullOrEmpty(host))
            {
                if (_cleanSplitOnlyHosts.Count >= MaxCleanSplitOnlyHosts) EvictHalf(_cleanSplitOnlyHosts);
                _cleanSplitOnlyHosts[host] = until;
            }
            bool isSharedCdnIp = !dstIp.IsIPv6 && IspStrategyCore.IsSharedAnycastCdnIpv4((uint)dstIp.Lo);
            if (!isSharedCdnIp && (dstIp.IsIPv6 || dstIp.Lo != 0UL))
            {
                _cleanSplitOnlyIps.Put(dstIp, until, nowTicks);
            }
            Interlocked.Increment(ref _cleanSplitLearnedCount);
        }

        private bool IsCleanSplitOnly(string host, IpAddrKey dstIp, long nowTicks)
        {
            if (IsProtectedFromCleanSplitOnly(host, dstIp, nowTicks))
                return false;
            if (!string.IsNullOrEmpty(host) && !_cleanSplitOnlyHosts.IsEmpty)
            {
                long exp;
                if (_cleanSplitOnlyHosts.TryGetValue(host, out exp))
                {
                    if (exp > nowTicks) return true;
                    long rem;
                    _cleanSplitOnlyHosts.TryRemove(host, out rem);
                }
            }
            if (_cleanSplitOnlyIps.Count > 0)
            {
                long exp;
                if (_cleanSplitOnlyIps.TryGet(dstIp, out exp, out _) && exp > nowTicks)
                    return true;
            }
            return false;
        }

        private bool ObserveInboundHttpOnTlsPort(byte[] buf, int len, in ParsedPacket pkt, long nowTicks, out int rstLen)
        {
            rstLen = 0;
            if (!IsHttpResponseOnTlsPort(buf, len, pkt) || _recentUnknownHellos.IsEmpty) return false;
            ulong revKey = BuildReverseFlowKey(pkt);
            PendingUnknownHello pending;
            if (!_recentUnknownHellos.TryRemove(revKey, out pending)) return false;

            if (!string.IsNullOrEmpty(pending.Host) &&
                (PacketDesyncCodec.IsPureDomesticDomain(pending.Host) ||
                 PacketDesyncCodec.IsAntiCheatDomain(pending.Host)))
            {
                return false;
            }

            if (!_multiSegHelloEnds.IsEmpty)
            {
                MultiSegHelloState ignoredSeg;
                _multiSegHelloEnds.TryRemove(revKey, out ignoredSeg);
            }
            if (!_trueMultiSegPqFlows.IsEmpty)
            {
                long ignoredPq;
                _trueMultiSegPqFlows.TryRemove(revKey, out ignoredPq);
            }
            if (!_lastClientHelloSeqByFlow.IsEmpty)
            {
                LastHelloSeqEntry ignoredSeq;
                _lastClientHelloSeqByFlow.TryRemove(revKey, out ignoredSeq);
            }

            bool protectedDst = IsProtectedFromCleanSplitOnly(pending.Host, pending.DstIp, nowTicks);
            if (!protectedDst)
            {
                RecordCleanSplitOnly(pending.Host, pending.DstIp, nowTicks);
            }
            Interlocked.Increment(ref _inboundHttpOn443DroppedCount);
            rstLen = PacketDesyncCodec.BuildInboundTcpRstPreserveDirectionInto(buf, pkt, _mainScratchRst);
            string ipStr = FormatFlowIpKey(pending.DstIp);
            long prevHttpLog = Interlocked.Read(ref _lastHttp443InterceptLogTicks);
            if ((nowTicks - prevHttpLog) >= TimeSpan.FromSeconds(60).Ticks &&
                Interlocked.CompareExchange(ref _lastHttp443InterceptLogTicks, nowTicks, prevHttpLog) == prevHttpLog)
            {
                Log("Порт 443 HTTP-перехват от " +
                    (string.IsNullOrEmpty(pending.Host) ? ipStr : pending.Host) +
                    (protectedDst ? " — пакет сброшен (защищённый домен, decoys сохранены)." : " — пакет сброшен, включён чистый split (0 decoys, Rot=0)."));
            }
            return true;
        }

        private void ObserveInboundTlsFatalAlert(byte[] buf, int len, ParsedPacket pkt, long nowTicks)
        {
            Interlocked.Increment(ref _tlsFatalAlertsObserved);
            ulong revKey = BuildReverseFlowKey(pkt);
            if (!_synSentTicksByFlow.IsEmpty)
            {
                long ignoredSyn;
                _synSentTicksByFlow.TryRemove(revKey, out ignoredSyn);
            }
            if (!_multiSegHelloEnds.IsEmpty)
            {
                MultiSegHelloState ignoredSeg;
                _multiSegHelloEnds.TryRemove(revKey, out ignoredSeg);
            }
            if (!_lastClientHelloSeqByFlow.IsEmpty)
            {
                LastHelloSeqEntry ignoredSeq;
                _lastClientHelloSeqByFlow.TryRemove(revKey, out ignoredSeq);
            }
            if (!_trackedDirectGgcFlows.IsEmpty)
            {
                TrackedDirectGgcFlow ignoredGgc;
                _trackedDirectGgcFlows.TryRemove(revKey, out ignoredGgc);
            }

            if (_recentUnknownHellos.IsEmpty) return;
            PendingUnknownHello pending;
            if (!_recentUnknownHellos.TryRemove(revKey, out pending)) return;

            if (!string.IsNullOrEmpty(pending.Host) &&
                (PacketDesyncCodec.IsPureDomesticDomain(pending.Host) ||
                 PacketDesyncCodec.IsAntiCheatDomain(pending.Host)))
            {
                return;
            }

            byte alertDesc = (buf != null && pkt.PayloadOffset + 6 < len) ? buf[pkt.PayloadOffset + 6] : (byte)0;
            bool eligibleAlert = alertDesc == 0x0A || alertDesc == 0x28 || alertDesc == 0x2F || alertDesc == 0x32;
            string ipStr = FormatFlowIpKey(pending.DstIp);
            bool learnedNow = false;
            if (eligibleAlert && !IsProtectedFromCleanSplitOnly(pending.Host, pending.DstIp, nowTicks))
            {
                string alertKey = !string.IsNullOrEmpty(pending.Host) ? pending.Host : ipStr;
                long confirmWinTicks = TimeSpan.FromSeconds(CleanSplitAlertConfirmWindowSeconds).Ticks;
                if (_cleanSplitAlertTrack.Count > 512) EvictHalf(_cleanSplitAlertTrack);
                CleanSplitAlertState st = _cleanSplitAlertTrack.GetOrAdd(alertKey, _ => new CleanSplitAlertState());
                bool confirmedTwoDistinct = false;
                lock (st)
                {
                    if (st.Count == 0 || nowTicks < st.WindowStartTicks || (nowTicks - st.WindowStartTicks) > confirmWinTicks)
                    {
                        st.WindowStartTicks = nowTicks;
                        st.LastFlowKey = revKey;
                        st.Count = 1;
                    }
                    else if (st.LastFlowKey != revKey)
                    {
                        st.LastFlowKey = revKey;
                        st.Count++;
                        if (st.Count >= 2)
                        {
                            confirmedTwoDistinct = true;
                            st.Count = 0;
                        }
                    }
                }
                if (confirmedTwoDistinct)
                {
                    RecordCleanSplitOnly(pending.Host, pending.DstIp, nowTicks);
                    learnedNow = true;
                }
            }
            long prevAlertLog = Interlocked.Read(ref _lastTlsFatalAlertLogTicks);
            if ((nowTicks - prevAlertLog) >= TimeSpan.FromSeconds(60).Ticks &&
                Interlocked.CompareExchange(ref _lastTlsFatalAlertLogTicks, nowTicks, prevAlertLog) == prevAlertLog)
            {
                Log("TLS Fatal Alert (0x" + alertDesc.ToString("X2") + ") от " +
                    (string.IsNullOrEmpty(pending.Host) ? ipStr : pending.Host) +
                    (learnedNow ? " — подтверждено (2x), включён чистый split (" + CleanSplitOnlyMinutes + "m, Rot=0)." : "."));
            }
        }

        private void ObserveInboundServerHello(in ParsedPacket pkt, long nowTicks)
        {
            long shAliveUntil = nowTicks + TimeSpan.FromMinutes(30).Ticks;
            IpAddrKey shKey = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4SrcAddr);
            if (!pkt.IsIPv6 && pkt.IPv4SrcAddr != 0u)
            {
                _synAckAliveIps.Put(shKey, shAliveUntil, nowTicks);
                _ecmpConsecutiveDeadlineByIp.Put(shKey, 0, nowTicks);
            }
            else if (pkt.IsIPv6)
            {
                _synAckAliveIps.Put(shKey, shAliveUntil, nowTicks);
                _ecmpConsecutiveDeadlineByIp.Put(shKey, 0, nowTicks);
            }

            byte measuredHops = PacketDesyncCodec.ComputeMeasuredHops(pkt.Ttl);
            if (measuredHops > 0)
            {
                byte learned = PacketDesyncCodec.ComputeAutoTtl(pkt.Ttl);
                if (!pkt.IsIPv6)
                {
                    _autoTtlCache.PutIPv4(pkt.IPv4SrcAddr, learned);
                    _measuredHopsCache.Put(IpAddrKey.FromIPv4(pkt.IPv4SrcAddr), measuredHops, nowTicks);
                }
                else
                {
                    _autoTtlCache.PutIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo, learned);
                    _measuredHopsCache.Put(IpAddrKey.FromIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo), measuredHops, nowTicks);
                }
            }

            ulong revKey = BuildReverseFlowKey(pkt);
            if (!_synSentTicksByFlow.IsEmpty)
            {
                long ignoredSyn;
                _synSentTicksByFlow.TryRemove(revKey, out ignoredSyn);
            }
            if (!_multiSegHelloEnds.IsEmpty)
            {
                MultiSegHelloState ignoredSeg;
                _multiSegHelloEnds.TryRemove(revKey, out ignoredSeg);
            }
            if (!_trueMultiSegPqFlows.IsEmpty)
            {
                long ignoredPq;
                _trueMultiSegPqFlows.TryRemove(revKey, out ignoredPq);
            }
            if (!_lastClientHelloSeqByFlow.IsEmpty)
            {
                LastHelloSeqEntry ignoredSeq;
                _lastClientHelloSeqByFlow.TryRemove(revKey, out ignoredSeq);
            }

            if (_recentUnknownHellos.IsEmpty) return;

            PendingUnknownHello pending;
            if (_recentUnknownHellos.TryRemove(revKey, out pending))
            {
                if (pending.IsUnescalatedGame)
                {
                    return;
                }
                if (!string.IsNullOrEmpty(pending.Host) &&
                    (PacketDesyncCodec.IsPureDomesticDomain(pending.Host) ||
                     PacketDesyncCodec.IsAntiCheatDomain(pending.Host)))
                {
                    return;
                }

                if ((Interlocked.Increment(ref _hotMapInsertTick) & 63) == 0 && _establishedTlsFlows.Count >= 1024) EvictHalf(_establishedTlsFlows);
                _establishedTlsFlows[revKey] = new EstablishedTlsFlow
                {
                    Host = pending.Host,
                    DstIp = pending.DstIp,
                    EstablishedTicks = nowTicks
                };
                if (!pkt.IsIPv6 && PacketDesyncCodec.IsGoogleVideoOrCdnHost(pending.Host))
                {
                    uint dstIp4 = (uint)pending.DstIp.Lo;
                    if (dstIp4 != 0u && !IsPrivateOrReservedIpv4(dstIp4))
                    {
                        // v5.2.0: Learn ALL googlevideo.com / c.youtube.com IPv4s (local + Google-ASN) for adaptive HTTP/3 unlock;
                        // ZERO Handle-4 /24 NAT promotion or _trackedDirectGgcFlows overhead!
                        RecordGgcQuicCandidateIpv4(dstIp4, nowTicks);
                    }
                }
                if (!_cleanSplitAlertTrack.IsEmpty)
                {
                    CleanSplitAlertState remAlert;
                    if (!string.IsNullOrEmpty(pending.Host))
                        _cleanSplitAlertTrack.TryRemove(pending.Host, out remAlert);
                    string shIpStr = FormatFlowIpKey(pending.DstIp);
                    if (!string.IsNullOrEmpty(shIpStr))
                        _cleanSplitAlertTrack.TryRemove(shIpStr, out remAlert);
                }
                Interlocked.Increment(ref _serverHelloLockedCount);
            }
        }

        private bool ObserveInboundDiscordVoicePacket(in ParsedPacket pkt, long nowTicks)
        {
            VoiceFlowState vState = null;
            bool hasActiveFlow = !_voiceFlowStates.IsEmpty && _voiceFlowStates.TryGetValue(BuildReverseFlowKey(pkt), out vState);
            bool isCidr = !pkt.IsIPv6 &&
                (PacketDesyncCodec.IsDiscordVoiceRangeIPv4(pkt.IPv4SrcAddr, pkt.SrcPort) ||
                 PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(pkt.IPv4SrcAddr, pkt.SrcPort));
            if (!hasActiveFlow && !isCidr)
            {
                long exp;
                IpAddrKey srcKey = pkt.IsIPv6
                    ? IpAddrKey.FromIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo)
                    : IpAddrKey.FromIPv4(pkt.IPv4SrcAddr);
                if (!_discordVoiceIps.TryGet(srcKey, out exp, out _) || exp <= nowTicks)
                    return false;
            }

            byte hops = PacketDesyncCodec.ComputeMeasuredHops(pkt.Ttl);
            if (hops > 0)
            {
                IpAddrKey hopsKey = pkt.IsIPv6
                    ? IpAddrKey.FromIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo)
                    : IpAddrKey.FromIPv4(pkt.IPv4SrcAddr);
                _measuredHopsCache.Put(hopsKey, hops, nowTicks);
            }

            if (hasActiveFlow && vState != null)
            {
                Interlocked.Exchange(ref vState.LastInboundReplyTicks, nowTicks);
                Interlocked.Exchange(ref vState.LastSeenTicks, nowTicks);
                Interlocked.Exchange(ref vState.SilenceStartTicks, 0);
                if (hops > 0 && vState.MeasuredServerHops == 0)
                {
                    vState.MeasuredServerHops = hops;
                }
            }
            return true;
        }

        private int RecordRstBurstAndGetCount(string rstKey, long nowTicks)
        {
            if (string.IsNullOrEmpty(rstKey)) return 1;
            long windowTicks = TimeSpan.FromSeconds(30).Ticks;
            if (_recentRstHostWindows.Count > 1024)
            {
                foreach (var kv in _recentRstHostWindows)
                {
                    if ((nowTicks - kv.Value.WindowStartTicks) > windowTicks)
                    {
                        RstBurstState rem;
                        _recentRstHostWindows.TryRemove(kv.Key, out rem);
                    }
                }
                if (_recentRstHostWindows.Count > 1024) EvictHalf(_recentRstHostWindows);
            }
            RstBurstState st = _recentRstHostWindows.GetOrAdd(
                rstKey, _ => new RstBurstState { WindowStartTicks = nowTicks, Count = 0 });
            lock (st)
            {
                if (nowTicks < st.WindowStartTicks || (nowTicks - st.WindowStartTicks) > windowTicks)
                {
                    st.WindowStartTicks = nowTicks;
                    st.Count = 1;
                }
                else
                {
                    st.Count++;
                }
                return st.Count;
            }
        }

        private void MarkIspGameThrottlingDetected(long nowTicks)
        {
            Volatile.Write(ref _ispGameThrottlingSetUtcTicks, nowTicks);
            IspGameThrottlingDetected = true;
        }

        internal bool MaybeDecayIspGameThrottling(long nowTicks)
        {
            if (!IspGameThrottlingDetected) return false;
            long setTicks = Volatile.Read(ref _ispGameThrottlingSetUtcTicks);
            if (setTicks <= 0)
            {
                Interlocked.CompareExchange(ref _ispGameThrottlingSetUtcTicks, nowTicks, 0);
                return false;
            }
            if ((nowTicks - setTicks) < TimeSpan.FromMinutes(30).Ticks) return false;
            IspGameThrottlingDetected = false;
            Volatile.Write(ref _ispGameThrottlingSetUtcTicks, 0);
            GameBypassAutoTriggered = false;
            Interlocked.Exchange(ref _gameProbeLogEmitted, 0);
            return true;
        }

        internal void SetIspGameThrottlingTimestampForTest(long setUtcTicks)
        {
            Volatile.Write(ref _ispGameThrottlingSetUtcTicks, setUtcTicks);
            IspGameThrottlingDetected = true;
        }

        internal static bool IsConfirmedDpiRst(in ParsedPacket pkt, bool hasSynAckHops, byte synAckHops)
        {
            byte rstHops = PacketDesyncCodec.ComputeMeasuredHops(pkt.Ttl);
            bool ttlMismatch = hasSynAckHops && synAckHops > 0 && rstHops > 0 && Math.Abs((int)rstHops - (int)synAckHops) >= 3;
            bool bareRstNoAck = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0 &&
                                (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0;
            return ttlMismatch || bareRstNoAck;
        }

        private void ObserveInboundTcpRst(in ParsedPacket pkt, long nowTicks)
        {
            if (pkt.DstPort > 0)
            {
                if (!pkt.IsIPv6)
                {
                    PolymorphicStealthCodec.NotifyExternalPortReuseOrRst(pkt.DstPort, pkt.IPv4SrcAddr, pkt.SrcPort);
                }
                else
                {
                    PolymorphicStealthCodec.NotifyExternalPortReuseOrRstV6(pkt.DstPort, pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo, pkt.SrcPort);
                }
            }
            ulong revKey = BuildReverseFlowKey(pkt);
            if (!_synSentTicksByFlow.IsEmpty)
            {
                long ignoredSyn;
                _synSentTicksByFlow.TryRemove(revKey, out ignoredSyn);
            }
            if (!_multiSegHelloEnds.IsEmpty)
            {
                MultiSegHelloState ignored;
                _multiSegHelloEnds.TryRemove(revKey, out ignored);
            }
            if (!_trueMultiSegPqFlows.IsEmpty)
            {
                long ignoredPq;
                _trueMultiSegPqFlows.TryRemove(revKey, out ignoredPq);
            }
            if (!_lastClientHelloSeqByFlow.IsEmpty)
            {
                LastHelloSeqEntry ignoredSeq;
                _lastClientHelloSeqByFlow.TryRemove(revKey, out ignoredSeq);
            }

            if (_recentUnknownHellos.IsEmpty)
            {
                EstablishedTlsFlow estFlow;
                if (!_establishedTlsFlows.IsEmpty && _establishedTlsFlows.TryRemove(revKey, out estFlow))
                {
                    HandleMidStreamEstablishedRst(pkt, estFlow, nowTicks);
                }
                return;
            }

            PendingUnknownHello pending;
            if (_recentUnknownHellos.TryRemove(revKey, out pending))
            {
                long elapsedTicks = nowTicks - pending.SentTicks;
                if (elapsedTicks >= 0 && elapsedTicks <= TimeSpan.FromMilliseconds(AutoDpiRstWindowMs).Ticks)
                {
                    if (!string.IsNullOrEmpty(pending.Host) &&
                        (PacketDesyncCodec.IsPureDomesticDomain(pending.Host) ||
                         PacketDesyncCodec.IsAntiCheatDomain(pending.Host)))
                    {
                        return;
                    }

                    byte synAckHops;
                    long ignoredHopsTs;
                    bool hasSynAckHops = _measuredHopsCache.TryGet(pending.DstIp, out synAckHops, out ignoredHopsTs);
                    bool confirmedDpiRst = IsConfirmedDpiRst(pkt, hasSynAckHops, synAckHops);
                    if (confirmedDpiRst)
                    {
                        ClearCleanSplitOnly(pending.Host, pending.DstIp);
                    }

                    string ipStr = FormatFlowIpKey(pending.DstIp);
                    string rstKey = !string.IsNullOrEmpty(pending.Host) ? pending.Host : ipStr;
                    int rstCountInWindow = RecordRstBurstAndGetCount(rstKey, nowTicks);
                    if (!confirmedDpiRst && rstCountInWindow < 2)
                    {
                        return;
                    }

                    long learnUntil = nowTicks + TimeSpan.FromMinutes(AutoDpiLearnMinutes).Ticks;
                    _autoLearnedBlockedIps.Put(pending.DstIp, learnUntil, nowTicks);
                    if (!string.IsNullOrEmpty(pending.Host))
                    {
                        if (_autoLearnedBlockedHosts.Count > 1024) EvictHalf(_autoLearnedBlockedHosts);
                        _autoLearnedBlockedHosts[pending.Host] = learnUntil;
                        if (PacketDesyncCodec.IsPassthroughGameDomain(pending.Host))
                        {
                            GameBypassAutoTriggered = true;
                            if (_running && !IspGameThrottlingDetected)
                            {
                                MarkIspGameThrottlingDetected(nowTicks);
                            }
                        }
                    }
                    Interlocked.Increment(ref _autoLearnedDpiCount);
                    Interlocked.Increment(ref _globalAutoLearnedDpiCount);
                }
            }
            else if (!_establishedTlsFlows.IsEmpty)
            {
                EstablishedTlsFlow estFlow;
                if (_establishedTlsFlows.TryRemove(revKey, out estFlow))
                {
                    HandleMidStreamEstablishedRst(pkt, estFlow, nowTicks);
                }
            }
        }

        private void HandleMidStreamEstablishedRst(in ParsedPacket pkt, in EstablishedTlsFlow est, long nowTicks)
        {
            long elapsedTicks = nowTicks - est.EstablishedTicks;
            if (elapsedTicks < 0 || elapsedTicks > TimeSpan.FromSeconds(25).Ticks) return;
            if (!string.IsNullOrEmpty(est.Host) &&
                (PacketDesyncCodec.IsPureDomesticDomain(est.Host) ||
                 PacketDesyncCodec.IsAntiCheatDomain(est.Host) ||
                 PacketDesyncCodec.IsPassthroughGameDomain(est.Host)))
            {
                return;
            }

            byte synAckHops;
            long ignoredHopsTs;
            bool hasSynAckHops = _measuredHopsCache.TryGet(est.DstIp, out synAckHops, out ignoredHopsTs);
            if (!IsConfirmedDpiRst(pkt, hasSynAckHops, synAckHops)) return;
            string rstKey = !string.IsNullOrEmpty(est.Host) ? est.Host : FormatFlowIpKey(est.DstIp);
            RecordRstBurstAndGetCount(rstKey, nowTicks);
        }

        private static string FormatFlowIpKey(in IpAddrKey key)
        {
            if (!key.IsIPv6)
            {
                return PacketDesyncCodec.FormatIPv4((uint)key.Lo);
            }
            byte[] b = new byte[16];
            ulong hi = key.Hi;
            ulong lo = key.Lo;
            for (int i = 0; i < 8; i++)
            {
                b[i] = (byte)((hi >> ((7 - i) * 8)) & 0xFF);
                b[8 + i] = (byte)((lo >> ((7 - i) * 8)) & 0xFF);
            }
            return new IPAddress(b).ToString();
        }

        private static string BuildIpHostKey(in ParsedPacket pkt)
        {
            return pkt.IsIPv6
                ? ("ip6:" + pkt.IPv6DstAddrHi.ToString("X16") + ":" + pkt.IPv6DstAddrLo.ToString("X16"))
                : ("ip4:" + pkt.IPv4DstAddr.ToString("X8"));
        }

        private void PruneRecentUnknownHellosIfNeeded(long nowTicks)
        {
            if (_recentUnknownHellos.Count <= 128) return;
            long prev = Interlocked.Read(ref _lastUnknownHelloPruneTicks);
            if (nowTicks - prev < TimeSpan.FromSeconds(4).Ticks) return;
            if (Interlocked.CompareExchange(ref _lastUnknownHelloPruneTicks, nowTicks, prev) != prev) return;

            long cutoff = nowTicks - TimeSpan.FromSeconds(12).Ticks;
            foreach (var kv in _recentUnknownHellos)
            {
                if (kv.Value.SentTicks < cutoff)
                {
                    PendingUnknownHello ignored;
                    _recentUnknownHellos.TryRemove(kv.Key, out ignored);
                }
            }
            if (_recentUnknownHellos.Count > 512) EvictHalf(_recentUnknownHellos);
        }

        private bool IsAutoLearnedHost(string host, long nowTicks)
        {
            if (string.IsNullOrEmpty(host) || _autoLearnedBlockedHosts.IsEmpty) return false;
            long expiresAt;
            if (_autoLearnedBlockedHosts.TryGetValue(host, out expiresAt))
            {
                if (expiresAt > nowTicks) return true;
                long removed;
                _autoLearnedBlockedHosts.TryRemove(host, out removed);
            }
            return false;
        }

        private bool IsAutoLearnedIp(in ParsedPacket pkt, long nowTicks)
        {
            IpAddrKey key = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
            long expiresAt;
            return _autoLearnedBlockedIps.TryGet(key, out expiresAt, out _) && expiresAt > nowTicks;
        }

        internal static bool IsKnownGoogleOrDiscordQuicIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFF;
            uint b1 = (ip >> 16) & 0xFF;
            uint b2 = (ip >> 8) & 0xFF;
            // Google / YouTube / Shorts GGC subnets (172.253.*, 192.178.*, 216.239.32/19, 208.117.224/19, etc.; local ISP-GGCs are dynamically learned!)
            if (b0 == 142 && (b1 == 250 || b1 == 251)) return true;
            if (b0 == 172 && (b1 == 217 || b1 == 253)) return true;
            if (b0 == 192 && b1 == 178) return true;
            if (b0 == 173 && b1 == 194) return true;
            if (b0 == 216 && b1 == 58 && b2 >= 192 && b2 <= 223) return true;
            if (b0 == 216 && b1 == 239 && b2 >= 32 && b2 <= 63) return true;
            if (b0 == 208 && b1 == 117 && b2 >= 224) return true;
            if (b0 == 199 && b1 == 36 && b2 >= 153 && b2 <= 157) return true;
            if (b0 == 74 && b1 == 125) return true;
            if (b0 == 64 && b1 == 233 && b2 >= 160 && b2 <= 191) return true;
            if (b0 == 209 && b1 == 85 && b2 >= 128) return true;
            if (b0 == 108 && b1 == 177) return true;
            // Cloudflare & Discord edge subnets (QUIC HTTP/3 -> instant fallback to TCP)
            if (b0 == 162 && (b1 == 158 || b1 == 159)) return true;
            if (b0 == 104 && b1 >= 16 && b1 <= 31) return true;
            if (b0 == 172 && b1 >= 64 && b1 <= 71) return true;
            if (b0 == 188 && b1 == 114 && b2 >= 96 && b2 <= 111) return true;
            if (b0 == 141 && b1 == 101 && b2 >= 64 && b2 <= 127) return true;
            if (b0 == 198 && b1 == 41 && b2 >= 128) return true;
            // Meta / Instagram edge subnets
            if (b0 == 57 && b1 >= 144 && b1 <= 147) return true;
            if (b0 == 157 && b1 == 240) return true;
            if (b0 == 31 && b1 == 13 && b2 >= 64 && b2 <= 127) return true;
            if (b0 == 179 && b1 == 60 && b2 >= 192 && b2 <= 195) return true;
            return false;
        }

        internal static bool IsKnownGoogleOrDiscordQuicIpv6(ulong hi, ulong lo)
        {
            uint top32 = (uint)(hi >> 32);
            return top32 == 0x2A001450u || // Google / YouTube / Shorts / GGC (2a00:1450::/32)
                   top32 == 0x2607F8B0u || // Google US (2607:f8b0::/32)
                   top32 == 0x20014860u || // Google / YouTube API & GGC IPv6 /32 prefix
                   top32 == 0x26064700u || // Cloudflare / Discord IPv6 /32 prefix
                   top32 == 0x2A032880u;   // Meta / Instagram (2a03:2880::/32)
        }

        private bool IsPureDomesticIp(in ParsedPacket pkt, long nowTicks)
        {
            if (_pureDomesticIps.Count == 0) return false;
            IpAddrKey key = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
            long exp;
            return _pureDomesticIps.TryGet(key, out exp, out _) && exp > nowTicks;
        }

        private void RecordPureDomesticIp(in ParsedPacket pkt, long nowTicks)
        {
            IpAddrKey key = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
            _pureDomesticIps.Put(key, nowTicks + TimeSpan.FromMinutes(30).Ticks, nowTicks);
        }

        private bool IsCachedPureDomesticAddress(in ParsedPacket pkt)
        {
            // Passing ispGameThrottlingDetected=true inspects ONLY CachedDomesticOrAntiCheatIpv4s/v6s (never game IPs)
            return !pkt.IsIPv6
                ? DohResolver.IsCachedDomesticOrGameIpv4Fast(pkt.IPv4DstAddr, true)
                : DohResolver.IsCachedDomesticOrGameIpv6Fast(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo, true);
        }

        private bool IsCachedDomesticOrGameAddressReadOnly(in ParsedPacket pkt)
        {
            // Read-only lookup: NEVER promotes CachedPassthroughGameIpv4s into _pureDomesticIps!
            return !pkt.IsIPv6
                ? DohResolver.IsCachedDomesticOrGameIpv4Fast(pkt.IPv4DstAddr, IspGameThrottlingDetected)
                : DohResolver.IsCachedDomesticOrGameIpv6Fast(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo, IspGameThrottlingDetected);
        }

        private bool TryConsumeEcmpRehashIpBudget(IpAddrKey dstIpKey, long nowTicks)
        {
            if (_ecmpRehashIpWindows.Count > 512) EvictHalf(_ecmpRehashIpWindows);
            EcmpIpWindow cur;
            if (!_ecmpRehashIpWindows.TryGetValue(dstIpKey, out cur) ||
                nowTicks < cur.WindowStartTicks ||
                (nowTicks - cur.WindowStartTicks) >= EcmpRehashPerIpWindowTicks)
            {
                _ecmpRehashIpWindows[dstIpKey] = new EcmpIpWindow
                {
                    WindowStartTicks = nowTicks,
                    Count = 1
                };
                return true;
            }
            if (cur.Count >= EcmpRehashMaxPerIpPerWindow)
                return false;
            cur.Count++;
            _ecmpRehashIpWindows[dstIpKey] = cur;
            return true;
        }

        internal static bool IsKnownRussianDomesticQuicIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFF;
            uint b1 = (ip >> 16) & 0xFF;
            uint b2 = (ip >> 8) & 0xFF;
            // Yandex (77.88.0.0/18, 5.255.255.0/24, 37.9.64.0/18, 87.250.224.0/19, 93.158.128.0/18, 141.8.134.0/24, 213.180.193.0/24)
            if (b0 == 77 && b1 == 88 && b2 <= 63) return true;
            if (b0 == 5 && b1 == 255 && b2 == 255) return true;
            if (b0 == 37 && b1 == 9 && b2 >= 64 && b2 <= 127) return true;
            if (b0 == 87 && b1 == 250 && b2 >= 224) return true;
            if (b0 == 93 && b1 == 158 && b2 >= 128 && b2 <= 191) return true;
            if (b0 == 141 && b1 == 8 && b2 == 134) return true;
            if (b0 == 213 && b1 == 180 && b2 == 193) return true;
            // VK (87.240.128.0/18, 95.142.192.0/20)
            if (b0 == 87 && b1 == 240 && b2 >= 128 && b2 <= 191) return true;
            if (b0 == 95 && b1 == 142 && b2 >= 192 && b2 <= 207) return true;
            // Mail.ru / VK Group (217.69.128.0/20, 94.100.180.0/24)
            if (b0 == 217 && b1 == 69 && b2 >= 128 && b2 <= 143) return true;
            if (b0 == 94 && b1 == 100 && b2 == 180) return true;
            return false;
        }

        internal bool ShouldBlockQuicForDestinationForTest(byte[] buf, int recvLen, in ParsedPacket pkt)
        {
            return ShouldBlockQuicForDestination(buf, recvLen, pkt);
        }

        private bool ShouldBlockQuicForDestination(byte[] buf, int recvLen, in ParsedPacket pkt)
        {
            long nowTicks = CurrentUtcTicks();
            if (IsAntiCheatIp(pkt, nowTicks))
                return false;
            // v5.2.0: Adaptive GGC HTTP/3 unlock — never block QUIC-alive or newly learned GGC /24s;
            // fast-fallback (<0.2ms VN+ICMP) only on proven QUIC-blocked GGC /24s (30m TTL) or non-GGC foreign hosts!
            if (!pkt.IsIPv6)
            {
                if (IsQuicAliveGgcIpv4(pkt.IPv4DstAddr, nowTicks))
                    return false;
                if (IsQuicBlockedGgcIpv4(pkt.IPv4DstAddr, nowTicks))
                    return true;
                if (IsKnownGgcQuicCandidateIpv4(pkt.IPv4DstAddr, nowTicks) ||
                    IsLocalIspGgcIpv4(pkt.IPv4DstAddr, nowTicks))
                    return false;
            }
            // Known Google/Discord/strict-TSPU non-GGC QUIC destinations (e.g. www.youtube.com 142.250/15) get <0.2ms VN+ICMP!
            if (!pkt.IsIPv6 && IsGgcRaceEligibleIpv4(pkt.IPv4DstAddr))
                return true;
            if (DohResolver.IsStrictTspuDestination(buf, recvLen, pkt.IsIPv6))
                return true;
            if (DohResolver.IsBypassTargetDestination(buf, recvLen, pkt.IsIPv6))
                return true;
            if (IsAutoLearnedIp(pkt, nowTicks))
                return true;
            if (!pkt.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv4(pkt.IPv4DstAddr))
                return true;
            if (pkt.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo))
                return true;
            if (IsPureDomesticIp(pkt, nowTicks))
                return false;

            // v4.2 Ultra-Low-Latency QUIC Fast-Fallback: block QUIC Initial (<0.2ms batched VN + ICMP fallback to TCP)
            // for ALL non-domestic, non-anti-cheat, non-dedicated-game foreign destinations on any non-clean TSPU ISP!
            IspTopologyProfile prof = IspStrategyCore.ActiveProfile;
            if (prof == null || prof.DirectQuicBlocked || !prof.IsCleanIsp)
            {
                if (!pkt.IsIPv6 && IsKnownRussianDomesticQuicIpv4(pkt.IPv4DstAddr))
                    return false;
                if (IsCachedPureDomesticAddress(pkt))
                    return false;
                bool isSharedAnycast = !pkt.IsIPv6 && IspStrategyCore.IsSharedAnycastCdnIpv4(pkt.IPv4DstAddr);
                if (!isSharedAnycast && IsCachedDomesticOrGameAddressReadOnly(pkt))
                    return false;
                return true;
            }
            return false;
        }

        private static bool IsBypassOwnedFlow(in ParsedPacket pkt)
        {
            if (!pkt.IsIPv6)
            {
                return PolymorphicStealthCodec.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IPv4DstAddr, pkt.DstPort) ||
                       TelegramWssFront.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IPv4DstAddr, pkt.DstPort);
            }
            return PolymorphicStealthCodec.IsBypassOwnedLocalPortV6(pkt.SrcPort, pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo, pkt.DstPort) ||
                   TelegramWssFront.IsBypassOwnedLocalPortV6(pkt.SrcPort, pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo, pkt.DstPort);
        }

        private bool HandleOutboundTcp(byte[] buf, int recvLen, in ParsedPacket pkt, ref WinDivertAddress addr)
        {
            if (IsBypassOwnedFlow(pkt))
            {
                return false;
            }
            if ((pkt.TcpFlags & (PacketDesyncCodec.TcpFlagSyn | PacketDesyncCodec.TcpFlagAck)) == PacketDesyncCodec.TcpFlagSyn)
            {
                long synNow = CurrentUtcTicks();
                if ((Interlocked.Increment(ref _hotMapInsertTick) & 63) == 0 && _synSentTicksByFlow.Count >= 1024) EvictHalf(_synSentTicksByFlow);
                _synSentTicksByFlow[BuildFlowKey(pkt)] = synNow;
                return false; // 0ms passthrough after recording outbound SYN timestamp for RTT calibration
            }

            if ((pkt.TcpFlags & (PacketDesyncCodec.TcpFlagFin | PacketDesyncCodec.TcpFlagRst)) != 0)
            {
                ulong finKey = BuildFlowKey(pkt);
                if (!_trackedDirectGgcFlows.IsEmpty)
                {
                    ObserveTrackedDirectGgcFinOrRst(finKey, pkt, CurrentUtcTicks());
                }
                if (!_synSentTicksByFlow.IsEmpty)
                {
                    long ignoredSyn;
                    _synSentTicksByFlow.TryRemove(finKey, out ignoredSyn);
                }
                if (!_multiSegHelloEnds.IsEmpty)
                {
                    MultiSegHelloState ignored;
                    _multiSegHelloEnds.TryRemove(finKey, out ignored);
                }
                if (!_trueMultiSegPqFlows.IsEmpty)
                {
                    long ignoredPq;
                    _trueMultiSegPqFlows.TryRemove(finKey, out ignoredPq);
                }
                if (!_lastClientHelloSeqByFlow.IsEmpty)
                {
                    LastHelloSeqEntry ignoredSeq;
                    _lastClientHelloSeqByFlow.TryRemove(finKey, out ignoredSeq);
                }
                return false;
            }

            if (pkt.PayloadLength <= 0) return false;
            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;
            byte b0 = buf[off];

            bool isClientHello = plen >= 11 && b0 == 0x16 && buf[off + 1] == 0x03 && buf[off + 5] == 0x01;
            ulong flowKey = 0;
            bool flowKeyComputed = false;
            bool isContinuation = false;
            MultiSegHelloState segState = default(MultiSegHelloState);
            bool hasSegState = false;
            long nowTicks = 0;

            if (!isClientHello)
            {
                if (_multiSegHelloEnds.IsEmpty)
                {
                    if (pkt.DstPort != 80 && pkt.DstPort != 8080 && pkt.DstPort != 8880) return false;
                }
                else
                {
                    flowKey = BuildFlowKey(pkt);
                    flowKeyComputed = true;
                    MultiSegHelloState state;
                    if (_multiSegHelloEnds.TryGetValue(flowKey, out state))
                    {
                        if (nowTicks == 0) nowTicks = CurrentUtcTicks();
                        PruneExpiredMultiSegHellosIfNeeded(nowTicks);
                        if (nowTicks <= state.ExpiresAtTicks &&
                            !SeqLessThan(pkt.TcpSeq, state.StartSeq) &&
                            SeqLessThan(pkt.TcpSeq, state.EndSeq))
                        {
                            isContinuation = true;
                            segState = state;
                            hasSegState = true;
                        }
                        else if (nowTicks > state.ExpiresAtTicks)
                        {
                            MultiSegHelloState ignored;
                            _multiSegHelloEnds.TryRemove(flowKey, out ignored);
                        }
                    }
                    else if (pkt.DstPort != 80 && pkt.DstPort != 8080 && pkt.DstPort != 8880)
                    {
                        return false;
                    }
                }
            }

            if (isClientHello || isContinuation)
            {
                if (nowTicks == 0) nowTicks = CurrentUtcTicks();

                int[] sniAbs = null;
                string sni = null;
                if (isClientHello)
                {
                    sniAbs = TlsDpiSplitter.FindTlsSniSpan(buf, off, plen);
                    if (sniAbs != null && sniAbs[1] > sniAbs[0])
                    {
                        sni = System.Text.Encoding.ASCII.GetString(buf, sniAbs[0], sniAbs[1] - sniAbs[0]).ToLowerInvariant();
                    }
                }
                else
                {
                    if (hasSegState &&
                        segState.RemainingSniBytes > 0 &&
                        pkt.TcpSeq == segState.Seg1EndSeq &&
                        plen >= segState.RemainingSniBytes)
                    {
                        int rem = segState.RemainingSniBytes;
                        bool validTail = true;
                        for (int k = 0; k < rem; k++)
                        {
                            int c = buf[off + k] & 0xFF;
                            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                      (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
                            if (!ok) { validTail = false; break; }
                        }
                        if (validTail)
                        {
                            string tail = System.Text.Encoding.ASCII.GetString(buf, off, rem);
                            string reconstructed = ((segState.PartialSniPrefix ?? string.Empty) + tail).ToLowerInvariant();
                            if (reconstructed.Length >= 4 && reconstructed.IndexOf('.') > 0)
                            {
                                sni = reconstructed;
                                sniAbs = new int[] { off, off + rem };
                            }
                        }
                    }
                    if (sniAbs == null)
                    {
                        sniAbs = PacketDesyncCodec.FindSniSpanInContinuation(buf, off, plen, out sni);
                    }
                }

                if (!string.IsNullOrEmpty(sni) && PacketDesyncCodec.IsDiscordHost(sni))
                {
                    Interlocked.Exchange(ref _lastDiscordActivityTicks, nowTicks);
                    IpAddrKey dcKey = pkt.IsIPv6
                        ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                        : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
                    _discordVoiceIps.Put(dcKey, nowTicks + TimeSpan.FromMinutes(VoiceFlowIdleEvictionMinutes).Ticks, nowTicks);
                }

                bool isAntiCheat = !string.IsNullOrEmpty(sni) && PacketDesyncCodec.IsAntiCheatDomain(sni);
                bool isPureDomestic = !isAntiCheat && !string.IsNullOrEmpty(sni) && PacketDesyncCodec.IsPureDomesticDomain(sni);
                if (isPureDomestic)
                {
                    if (!flowKeyComputed) flowKey = BuildFlowKey(pkt);
                    RecordPureDomesticIp(pkt, nowTicks);
                    if (isContinuation || !_multiSegHelloEnds.IsEmpty)
                    {
                        MultiSegHelloState ignored;
                        _multiSegHelloEnds.TryRemove(flowKey, out ignored);
                    }
                    if (!_trueMultiSegPqFlows.IsEmpty)
                    {
                        long ignoredPq;
                        _trueMultiSegPqFlows.TryRemove(flowKey, out ignoredPq);
                    }
                    if (!_synSentTicksByFlow.IsEmpty)
                    {
                        long ignoredSyn;
                        _synSentTicksByFlow.TryRemove(flowKey, out ignoredSyn);
                    }
                    if (!_recentUnknownHellos.IsEmpty)
                    {
                        PendingUnknownHello ignoredHello;
                        _recentUnknownHellos.TryRemove(flowKey, out ignoredHello);
                    }
                    if (!_lastClientHelloSeqByFlow.IsEmpty)
                    {
                        LastHelloSeqEntry ignoredSeq;
                        _lastClientHelloSeqByFlow.TryRemove(flowKey, out ignoredSeq);
                    }
                    return false; // Tier 0: 0ms untouched passthrough for Russian/CIS domestic sites & LAN
                }

                bool isAntiCheatByIp = !isAntiCheat && string.IsNullOrEmpty(sni) && IsAntiCheatIp(pkt, nowTicks);
                if (isAntiCheat || isAntiCheatByIp)
                {
                    if (!flowKeyComputed) flowKey = BuildFlowKey(pkt);
                    if (isAntiCheat)
                    {
                        IpAddrKey acIp = pkt.IsIPv6
                            ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                            : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
                        _antiCheatIps.Put(acIp, nowTicks + TimeSpan.FromMinutes(30).Ticks, nowTicks);
                    }
                    if (isContinuation || !_multiSegHelloEnds.IsEmpty)
                    {
                        MultiSegHelloState ignored;
                        _multiSegHelloEnds.TryRemove(flowKey, out ignored);
                    }
                    if (!_trueMultiSegPqFlows.IsEmpty)
                    {
                        long ignoredPq;
                        _trueMultiSegPqFlows.TryRemove(flowKey, out ignoredPq);
                    }
                    if (!_synSentTicksByFlow.IsEmpty)
                    {
                        long ignoredSyn;
                        _synSentTicksByFlow.TryRemove(flowKey, out ignoredSyn);
                    }
                    if (!_recentUnknownHellos.IsEmpty)
                    {
                        PendingUnknownHello ignoredHello;
                        _recentUnknownHellos.TryRemove(flowKey, out ignoredHello);
                    }
                    if (!_lastClientHelloSeqByFlow.IsEmpty)
                    {
                        LastHelloSeqEntry ignoredSeq;
                        _lastClientHelloSeqByFlow.TryRemove(flowKey, out ignoredSeq);
                    }
                    // Anti-Cheat CDN Packet #1: clean 2-byte in-order prefix split (0 fakes, 0 reorder)
                    Volatile.Write(ref _lastEvaluatedStrategy, (int)KernelTlsStrategy.FakeLessCompactDisorder);
                    PacketDesyncCodec.BuildInOrderPrefixSplitInto(buf, recvLen, pkt, 2, _mainPool);
                    if (_mainPool.ActionList.Count > 0)
                    {
                        FlushMainPassthroughBatch();
                        SendBatch(_handle, null, _mainPool.ActionList, true, 6, pkt.IsIPv6, ref addr, _mainBatchBuf, _mainBatchAddrs);
                        return true;
                    }
                    return false;
                }

                // Tier 0 fast guard for SNI-less PQ Seg 1 targeting a known PURE-domestic IP ONLY
                // (never game IPs or shared anycast CDN IPs like CloudFront/Fastly/CF!)
                if (string.IsNullOrEmpty(sni))
                {
                    bool knownBlockedDst = DohResolver.IsStrictTspuDestination(buf, recvLen, pkt.IsIPv6) ||
                        DohResolver.IsBypassTargetDestination(buf, recvLen, pkt.IsIPv6) ||
                        (!pkt.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv4(pkt.IPv4DstAddr)) ||
                        (pkt.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)) ||
                        IsAutoLearnedIp(pkt, nowTicks);
                    bool isSharedAnycast = !pkt.IsIPv6 && IspStrategyCore.IsSharedAnycastCdnIpv4(pkt.IPv4DstAddr);
                    if (!knownBlockedDst && !isSharedAnycast &&
                        (IsPureDomesticIp(pkt, nowTicks) ||
                         IsCachedPureDomesticAddress(pkt) ||
                         (!pkt.IsIPv6 && WintunHybridEngine.IsDomesticRussianKnownIpv4(pkt.IPv4DstAddr))))
                    {
                        return false;
                    }
                }

                if (!flowKeyComputed)
                {
                    flowKey = BuildFlowKey(pkt);
                    flowKeyComputed = true;
                }

                IpAddrKey dstIpKey = pkt.IsIPv6
                    ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                    : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
                string ipHostKey = BuildIpHostKey(pkt);
                string hostKey = !string.IsNullOrEmpty(sni) ? sni : ipHostKey;

                PendingUnknownHello prevPending;
                bool hasPrevPending = _recentUnknownHellos.TryGetValue(flowKey, out prevPending);
                LastHelloSeqEntry prevSeqEntry;
                bool hasPrevSeq = _lastClientHelloSeqByFlow.TryGetValue(flowKey, out prevSeqEntry);
                uint prevSeq = prevSeqEntry.Seq;
                bool withinRetryWindow = !hasPrevPending || prevPending.SentTicks == 0 ||
                    (nowTicks - prevPending.SentTicks) <= TimeSpan.FromSeconds(15).Ticks;

                // Partial-ACK Seg-1 tail retransmit: !isClientHello whose Seq falls strictly inside Seg 1 (StartSeq..Seg1EndSeq)
                bool isPartialAckSeg1Retransmit = isContinuation && hasSegState && withinRetryWindow &&
                    hasPrevPending && prevPending.SentTicks != 0 &&
                    SeqGreaterThan(pkt.TcpSeq, segState.StartSeq) &&
                    SeqLessThan(pkt.TcpSeq, segState.Seg1EndSeq);

                // Continuation Seg-2/Seg-3 retransmit: !isClientHello >= Seg1EndSeq whose Seq falls below HighWaterSeq or repeats ContSeq/Cont2Seq
                bool isContRetransmit = isContinuation && !isPartialAckSeg1Retransmit && withinRetryWindow &&
                    hasPrevPending && prevPending.SentTicks != 0 &&
                    ((hasSegState && SeqLessThan(pkt.TcpSeq, segState.HighWaterSeq)) ||
                     (prevPending.ContSeq != 0 && prevPending.ContSeq == pkt.TcpSeq) ||
                     (prevPending.Cont2Seq != 0 && prevPending.Cont2Seq == pkt.TcpSeq));

                // Partial-ACK mid-Seg-2/Seg-3 tail retransmit: server ACKed inside Seg 2/3 (NOT a full segment-boundary RTO)
                bool isPartialAckContRetransmit = isContRetransmit && hasSegState &&
                    pkt.TcpSeq != segState.Seg1EndSeq &&
                    pkt.TcpSeq != prevPending.ContSeq &&
                    pkt.TcpSeq != prevPending.Cont2Seq;

                bool isPartialAckRetransmit = isPartialAckSeg1Retransmit || isPartialAckContRetransmit;

                bool isRetransmit = withinRetryWindow &&
                    ((hasPrevSeq && prevSeq == pkt.TcpSeq) ||
                     (hasPrevPending && prevPending.SentTicks != 0 && prevPending.LastSeq == pkt.TcpSeq) ||
                     isPartialAckSeg1Retransmit ||
                     isContRetransmit);

                // Track ALL non-domestic/non-AC ClientHellos (single-seg, multi-seg PQ, and game PQ) in _multiSegHelloEnds
                // BEFORE isPassthroughGame branching so partial-ACK [S0+5..L] retransmits and PQ Seg 2 are always tracked!
                if (isClientHello)
                {
                    int recLen = ((buf[off + 3] & 0xFF) << 8) | (buf[off + 4] & 0xFF);
                    int seg1TotalAnnounced = (recLen <= 16384) ? Math.Max(plen, 5 + recLen) : plen;
                    bool isMultiSeg = (seg1TotalAnnounced > plen && recLen <= 16384);
                    uint seg1End = unchecked(pkt.TcpSeq + (uint)plen);
                    uint totalEnd = unchecked(pkt.TcpSeq + (uint)seg1TotalAnnounced);
                    string partialSniPrefix = null;
                    int remainingSniBytes = 0;
                    if (isMultiSeg)
                    {
                        TlsDpiSplitter.TryExtractPartialTlsSniPrefix(buf, off, plen, out partialSniPrefix, out remainingSniBytes);
                    }
                    MultiSegHelloState existingSeg;
                    bool keepPrevHighWater = _multiSegHelloEnds.TryGetValue(flowKey, out existingSeg) &&
                        existingSeg.StartSeq == pkt.TcpSeq &&
                        SeqLessThan(seg1End, existingSeg.HighWaterSeq);
                    PruneExpiredMultiSegHellosIfNeeded(nowTicks);
                    long segExpiresAt = nowTicks + TimeSpan.FromSeconds(MultiSegHelloExpirySeconds).Ticks;
                    _multiSegHelloEnds[flowKey] = new MultiSegHelloState
                    {
                        StartSeq = pkt.TcpSeq,
                        Seg1EndSeq = seg1End,
                        HighWaterSeq = keepPrevHighWater ? existingSeg.HighWaterSeq : seg1End,
                        EndSeq = totalEnd,
                        ExpiresAtTicks = segExpiresAt,
                        PreemptiveContSent = isMultiSeg,
                        PreemptiveContEndSeq = isMultiSeg
                            ? PacketDesyncCodec.ComputePreemptiveContEndSeq(
                                pkt.TcpSeq, plen, seg1TotalAnnounced, PacketDesyncCodec.ActiveMaxTcpSegmentPayload)
                            : 0u,
                        LastContSeq = keepPrevHighWater ? existingSeg.LastContSeq : 0u,
                        PartialSniPrefix = partialSniPrefix,
                        RemainingSniBytes = remainingSniBytes
                    };
                    if (isMultiSeg)
                    {
                        _trueMultiSegPqFlows[flowKey] = segExpiresAt;
                    }
                    else if (!_trueMultiSegPqFlows.IsEmpty)
                    {
                        long igPq;
                        _trueMultiSegPqFlows.TryRemove(flowKey, out igPq);
                    }
                }

                string effectiveSni = !string.IsNullOrEmpty(sni)
                    ? sni
                    : (hasPrevPending ? prevPending.Host : null);

                bool isAutoLearned = (!string.IsNullOrEmpty(effectiveSni) && IsAutoLearnedHost(effectiveSni, nowTicks)) ||
                    IsAutoLearnedIp(pkt, nowTicks);
                bool isPassthroughGame = !string.IsNullOrEmpty(effectiveSni) && PacketDesyncCodec.IsPassthroughGameDomain(effectiveSni);
                bool cleanSplitOnly = IsCleanSplitOnly(effectiveSni, dstIpKey, nowTicks);
                if (cleanSplitOnly && isRetransmit && !isPartialAckRetransmit)
                {
                    // Auto-revert cleanSplitOnly immediately on full-segment retransmit and re-enable full decoys on this very retry!
                    ClearCleanSplitOnly(effectiveSni, dstIpKey);
                    cleanSplitOnly = false;
                }

                if (isPassthroughGame)
                {
                    if (isContinuation && hasSegState)
                    {
                        uint segEnd = unchecked(pkt.TcpSeq + (uint)plen);
                        if (SeqLessThan(segState.HighWaterSeq, segEnd))
                            segState.HighWaterSeq = segEnd;
                        segState.LastContSeq = pkt.TcpSeq;
                        _multiSegHelloEnds[flowKey] = segState;
                    }

                    bool triggerGameBypass = IspGameThrottlingDetected || isRetransmit || isAutoLearned;
                    if (!triggerGameBypass)
                    {
                        PruneRecentUnknownHellosIfNeeded(nowTicks);
                        uint preservedGameSeq = (isContinuation && hasPrevPending && prevPending.LastSeq != 0) ? prevPending.LastSeq : pkt.TcpSeq;
                        TrackLastClientHelloSeq(flowKey, preservedGameSeq, nowTicks);
                        _recentUnknownHellos[flowKey] = new PendingUnknownHello
                        {
                            Host = effectiveSni,
                            HostKey = hostKey,
                            DstIp = dstIpKey,
                            LastSeq = preservedGameSeq,
                            SentTicks = nowTicks,
                            FirstSentTicks = hasPrevPending && prevPending.FirstSentTicks > 0 ? prevPending.FirstSentTicks : nowTicks,
                            IsUnescalatedGame = true
                        };
                        Volatile.Write(ref _lastEvaluatedStrategy, (int)KernelTlsStrategy.FakeLessCompactDisorder);
                        PacketDesyncCodec.BuildInOrderSldSplitInto(buf, recvLen, pkt, isContinuation, sniAbs, _mainPool);
                        if (_mainPool.ActionList.Count > 0)
                        {
                            FlushMainPassthroughBatch();
                            SendBatch(_handle, null, _mainPool.ActionList, true, 6, pkt.IsIPv6, ref addr, _mainBatchBuf, _mainBatchAddrs);
                            return true;
                        }
                        return false;
                    }

                    GameBypassAutoTriggered = true;
                    if (isRetransmit)
                    {
                        long learnUntil = nowTicks + TimeSpan.FromMinutes(AutoDpiLearnMinutes).Ticks;
                        _autoLearnedBlockedIps.Put(dstIpKey, learnUntil, nowTicks);
                        if (_autoLearnedBlockedHosts.Count > 1024) EvictHalf(_autoLearnedBlockedHosts);
                        _autoLearnedBlockedHosts[effectiveSni] = learnUntil;
                        Interlocked.Increment(ref _autoLearnedDpiCount);
                        Interlocked.Increment(ref _globalAutoLearnedDpiCount);
                        if (_running && !IspGameThrottlingDetected)
                        {
                            MarkIspGameThrottlingDetected(nowTicks);
                            if (Interlocked.Exchange(ref _gameProbeLogEmitted, 1) == 0)
                            {
                                Log("Авто-детектор ТСПУ: повтор ClientHello игры (" + effectiveSni + ") — включён Phantom-Shift L4 для игр (0ms на тиках)");
                            }
                        }
                    }

                    if (isPartialAckRetransmit)
                    {
                        // Partial-ACK loss recovery on game flow: clean untouched in-order passthrough (0 decoys, 0 reverse split!)
                        PruneRecentUnknownHellosIfNeeded(nowTicks);
                        uint preservedGamePartSeq = (hasPrevPending && prevPending.LastSeq != 0) ? prevPending.LastSeq : pkt.TcpSeq;
                        TrackLastClientHelloSeq(flowKey, preservedGamePartSeq, nowTicks);
                        _recentUnknownHellos[flowKey] = new PendingUnknownHello
                        {
                            Host = effectiveSni,
                            HostKey = hostKey,
                            DstIp = dstIpKey,
                            LastSeq = preservedGamePartSeq,
                            SentTicks = nowTicks,
                            FirstSentTicks = hasPrevPending && prevPending.FirstSentTicks > 0 ? prevPending.FirstSentTicks : nowTicks,
                            SawPartialAck = true,
                            LastPartialAckSeq = pkt.TcpSeq,
                            SamePartialAckCount = 1,
                            LastPartialAckTicks = nowTicks,
                            IsUnescalatedGame = false
                        };
                        return false;
                    }

                    PruneRecentUnknownHellosIfNeeded(nowTicks);
                    uint preservedEscSeq = (isContinuation && hasPrevPending && prevPending.LastSeq != 0) ? prevPending.LastSeq : pkt.TcpSeq;
                    TrackLastClientHelloSeq(flowKey, preservedEscSeq, nowTicks);
                    _recentUnknownHellos[flowKey] = new PendingUnknownHello
                    {
                        Host = effectiveSni,
                        HostKey = hostKey,
                        DstIp = dstIpKey,
                        LastSeq = preservedEscSeq,
                        SentTicks = nowTicks,
                        FirstSentTicks = hasPrevPending && prevPending.FirstSentTicks > 0 ? prevPending.FirstSentTicks : nowTicks,
                        IsUnescalatedGame = false
                    };
                    Volatile.Write(ref _lastEvaluatedStrategy, (int)KernelTlsStrategy.ExactSeqNoAckFlagSplit);
                    PacketDesyncCodec.BuildPhantomShiftTlsInto(
                        buf, recvLen, pkt, isContinuation, sniAbs, effectiveSni, _mainPool,
                        false, isRetransmit, omitFakes: cleanSplitOnly);
                    if (_mainPool.ActionList.Count > 0)
                    {
                        FlushMainPassthroughBatch();
                        SendBatch(_handle, null, _mainPool.ActionList, true, 6, pkt.IsIPv6, ref addr, _mainBatchBuf, _mainBatchAddrs);
                        return true;
                    }
                    return false;
                }

                int measuredRttMs;
                bool hasMeasuredRtt = _measuredRttMsCache.TryGet(dstIpKey, out measuredRttMs, out _) && measuredRttMs > 0;
                int effRttMs = hasMeasuredRtt ? measuredRttMs : EcmpRehashDefaultRttMs;
                long segDedupTicks = Math.Max(150L, (long)effRttMs) * TimeSpan.TicksPerMillisecond;
                long minElapsedTicks = Math.Max((long)EcmpRehashMinElapsedMs, 4L * (long)effRttMs) * TimeSpan.TicksPerMillisecond;
                long partialBlackholeMinElapsedTicks = Math.Max((long)EcmpRehashPartialAckBlackholeMinElapsedMs, 5L * (long)effRttMs) * TimeSpan.TicksPerMillisecond;

                int prevSeg1Rto = hasPrevPending ? prevPending.Seg1RtoCount : 0;
                int prevSeg2Rto = hasPrevPending ? prevPending.Seg2RtoCount : 0;
                long prevSeg1RtoTicks = hasPrevPending ? prevPending.LastSeg1RtoTicks : 0L;
                long prevSeg2RtoTicks = hasPrevPending ? prevPending.LastSeg2RtoTicks : 0L;
                int nextSeg1Rto = prevSeg1Rto;
                int nextSeg2Rto = prevSeg2Rto;
                long nextSeg1RtoTicks = prevSeg1RtoTicks;
                long nextSeg2RtoTicks = prevSeg2RtoTicks;

                bool nextSawPartialAck = hasPrevPending && withinRetryWindow && prevPending.SawPartialAck;
                uint nextLastPartialAckSeq = (hasPrevPending && withinRetryWindow) ? prevPending.LastPartialAckSeq : 0u;
                int nextSamePartialAckCount = (hasPrevPending && withinRetryWindow) ? prevPending.SamePartialAckCount : 0;
                long nextLastPartialAckTicks = (hasPrevPending && withinRetryWindow) ? prevPending.LastPartialAckTicks : 0L;

                if (isPartialAckRetransmit)
                {
                    // Decision 4: Partial-ACK proves server received head of ClientHello (NOT a dead TSPU blade!).
                    // Do NOT increment Seg1RtoCount/Seg2RtoCount; track repeated stalls of the exact same partial-ACK tail
                    // so 1-packet loss on AWS/CloudFront/COS recovers cleanly in 1 RTT with 0 ECMP-Rehash, while a genuine
                    // Blade-B blackhole (same tail repeating >= 2x over >= max(1200ms, 5*RTT)) still triggers ECMP-Rehash!
                    bool samePartialSeq = nextSawPartialAck && nextLastPartialAckSeq == pkt.TcpSeq;
                    if (samePartialSeq)
                    {
                        bool dupPartial = nextLastPartialAckTicks > 0 && nowTicks >= nextLastPartialAckTicks &&
                            (nowTicks - nextLastPartialAckTicks) < segDedupTicks;
                        if (!dupPartial)
                        {
                            nextSamePartialAckCount = Math.Max(1, nextSamePartialAckCount) + 1;
                            nextLastPartialAckTicks = nowTicks;
                        }
                    }
                    else
                    {
                        nextSawPartialAck = true;
                        nextLastPartialAckSeq = pkt.TcpSeq;
                        nextSamePartialAckCount = 1;
                        nextLastPartialAckTicks = nowTicks;
                    }
                }
                else if (isRetransmit)
                {
                    if (isContRetransmit)
                    {
                        bool dupSeg2 = prevSeg2RtoTicks > 0 && nowTicks >= prevSeg2RtoTicks &&
                            (nowTicks - prevSeg2RtoTicks) < segDedupTicks;
                        if (!dupSeg2)
                        {
                            nextSeg2Rto = prevSeg2Rto + 1;
                            nextSeg2RtoTicks = nowTicks;
                        }
                    }
                    else
                    {
                        bool dupSeg1 = prevSeg1RtoTicks > 0 && nowTicks >= prevSeg1RtoTicks &&
                            (nowTicks - prevSeg1RtoTicks) < segDedupTicks;
                        if (!dupSeg1)
                        {
                            nextSeg1Rto = prevSeg1Rto + 1;
                            nextSeg1RtoTicks = nowTicks;
                        }
                    }
                }
                else if (!isContinuation)
                {
                    nextSeg1Rto = 0;
                    nextSeg2Rto = 0;
                    nextSeg1RtoTicks = 0L;
                    nextSeg2RtoTicks = 0L;
                    nextSawPartialAck = false;
                    nextLastPartialAckSeq = 0u;
                    nextSamePartialAckCount = 0;
                    nextLastPartialAckTicks = 0L;
                }

                int maxSegRtoCount = Math.Max(nextSeg1Rto, nextSeg2Rto);
                long firstFlowTicks = (hasPrevPending && prevPending.FirstSentTicks > 0 && withinRetryWindow)
                    ? prevPending.FirstSentTicks
                    : nowTicks;
                long flowElapsedTicks = nowTicks >= firstFlowTicks ? (nowTicks - firstFlowTicks) : 0L;

                bool isGgcRacerOwned = !pkt.IsIPv6 && GgcRaceBridge.IsRacerActivePort(pkt.SrcPort);
                bool willTriggerPartialBlackholeRehash = !isGgcRacerOwned && isPartialAckRetransmit && hasPrevPending &&
                    nextSamePartialAckCount >= 2 &&
                    flowElapsedTicks >= partialBlackholeMinElapsedTicks;
                bool willTriggerRtoFastFail = willTriggerPartialBlackholeRehash ||
                    (!isGgcRacerOwned && isRetransmit && !isPartialAckRetransmit && hasPrevPending &&
                     maxSegRtoCount >= EcmpRehashMinRtoCount &&
                     flowElapsedTicks >= minElapsedTicks);

                // NetPulse V5.2.0 RTT-Aware ECMP-Rehash Fast-Fail (pure Handle 1 — ZERO Handle-4 /24 hijacking!):
                // Fires on silent bad TSPU blades when >= 2 full-segment RTOs (& >= max(650ms, 4*RTT)) OR when an identical
                // partial-ACK tail stalls >= 2x over >= max(1200ms, 5*RTT).
                if (willTriggerRtoFastFail)
                {
                    long prevFlowRehash;
                    bool alreadyRehashedFlow = _ecmpRehashedFlows.TryGetValue(flowKey, out prevFlowRehash) &&
                        nowTicks >= prevFlowRehash &&
                        (nowTicks - prevFlowRehash) < TimeSpan.FromSeconds(15).Ticks;
                    if (!alreadyRehashedFlow && TryConsumeEcmpRehashIpBudget(dstIpKey, nowTicks))
                    {
                        int rstLen = PacketDesyncCodec.BuildInboundTcpRstForDataInto(buf, pkt, _mainScratchRst);
                        if (rstLen > 0)
                        {
                            if (_ecmpRehashedFlows.Count > 1024) EvictHalf(_ecmpRehashedFlows);
                            _ecmpRehashedFlows[flowKey] = nowTicks;
                            ClearCleanSplitOnly(effectiveSni, dstIpKey);
                            Volatile.Write(ref _lastFastFailRstLenForTest, rstLen);
                            Interlocked.Increment(ref _ecmpRehashFastFailsCount);
                            MultiSegHelloState igMs; _multiSegHelloEnds.TryRemove(flowKey, out igMs);
                            if (!_trueMultiSegPqFlows.IsEmpty) { long igPq; _trueMultiSegPqFlows.TryRemove(flowKey, out igPq); }
                            PendingUnknownHello igPh; _recentUnknownHellos.TryRemove(flowKey, out igPh);
                            LastHelloSeqEntry igSq; _lastClientHelloSeqByFlow.TryRemove(flowKey, out igSq);
                            FlushMainPassthroughBatch();
                            InjectInboundPacket(_handle, null, _mainScratchRst, rstLen, pkt.IsIPv6, 6, ref addr);
                            return true;
                        }
                    }
                }

                PruneRecentUnknownHellosIfNeeded(nowTicks);
                uint preservedHelloSeq = (isContinuation && hasPrevPending && prevPending.LastSeq != 0) ? prevPending.LastSeq : pkt.TcpSeq;
                uint savedContSeq = hasPrevPending ? prevPending.ContSeq : 0u;
                uint savedCont2Seq = hasPrevPending ? prevPending.Cont2Seq : 0u;
                if (isContinuation && !isPartialAckRetransmit)
                {
                    if (savedContSeq == 0 || savedContSeq == pkt.TcpSeq)
                        savedContSeq = pkt.TcpSeq;
                    else
                        savedCont2Seq = pkt.TcpSeq;
                }

                uint candidateNextSeq = unchecked(pkt.TcpSeq + (uint)Math.Max(1, plen));
                uint clientNextSeq = (hasPrevPending && prevPending.ClientNextSeq != 0 && SeqLessThan(candidateNextSeq, prevPending.ClientNextSeq))
                    ? prevPending.ClientNextSeq
                    : candidateNextSeq;
                bool isGoogleVideoHost = PacketDesyncCodec.IsGoogleVideoOrCdnHost(effectiveSni);
                bool isGgcDeadlineTarget = isGoogleVideoHost ||
                    (!pkt.IsIPv6 && (IsKnownGgcQuicCandidateIpv4(pkt.IPv4DstAddr, nowTicks) ||
                                     IsQuicBlockedGgcIpv4(pkt.IPv4DstAddr, nowTicks) ||
                                     IsQuicAliveGgcIpv4(pkt.IPv4DstAddr, nowTicks)));
                bool isPromotedGgc = !pkt.IsIPv6 && IsGgcHappyEyeballsIp(pkt.IPv4DstAddr, nowTicks);
                bool isKnownBlockedOrTspuHost = isGgcDeadlineTarget || isAutoLearned ||
                    (!string.IsNullOrEmpty(effectiveSni) && PacketDesyncCodec.IsStrictTspuTargetHost(effectiveSni)) ||
                    DohResolver.IsStrictTspuDestination(buf, recvLen, pkt.IsIPv6) ||
                    (!pkt.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv4(pkt.IPv4DstAddr)) ||
                    (pkt.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo));
                bool activeDeadlineEligible = !isGgcRacerOwned;
                if (activeDeadlineEligible && string.IsNullOrEmpty(effectiveSni))
                {
                    activeDeadlineEligible = isKnownBlockedOrTspuHost;
                }
                int consecDeadlines;
                bool backedOffIp = _ecmpConsecutiveDeadlineByIp.TryGet(dstIpKey, out consecDeadlines, out _) &&
                    consecDeadlines >= EcmpRehashActiveDeadlineFastAttemptsPerIp;
                long activeDeadlineMs = backedOffIp
                    ? Math.Max((long)EcmpRehashActiveDeadlineBackoffMs, 8L * (long)effRttMs)
                    : ((isGgcDeadlineTarget && !isPromotedGgc)
                        ? Math.Max((long)EcmpRehashActiveDeadlineGgcMinMs, 5L * (long)effRttMs)
                        : (isKnownBlockedOrTspuHost
                            ? Math.Max((long)EcmpRehashActiveDeadlineMinMs, 6L * (long)effRttMs)
                            : Math.Max((long)EcmpRehashActiveDeadlineUnblockedMinMs, 8L * (long)effRttMs)));
                long computedDeadlineTicks = activeDeadlineEligible
                    ? (firstFlowTicks + activeDeadlineMs * TimeSpan.TicksPerMillisecond)
                    : 0L;
                long deadlineTicks = (hasPrevPending && prevPending.DeadlineTicks > 0 && withinRetryWindow && prevPending.ActiveDeadlineEligible)
                    ? (!isPartialAckRetransmit && computedDeadlineTicks > 0
                        ? Math.Min(prevPending.DeadlineTicks, computedDeadlineTicks)
                        : prevPending.DeadlineTicks)
                    : computedDeadlineTicks;
                if (isPartialAckRetransmit && activeDeadlineEligible)
                {
                    long partialGraceMs = Math.Max(isGgcDeadlineTarget ? 500L : 1200L, 5L * (long)effRttMs);
                    long partialGraceTicks = nowTicks + partialGraceMs * TimeSpan.TicksPerMillisecond;
                    if (partialGraceTicks > deadlineTicks)
                        deadlineTicks = partialGraceTicks;
                }

                TrackLastClientHelloSeq(flowKey, preservedHelloSeq, nowTicks);
                _recentUnknownHellos[flowKey] = new PendingUnknownHello
                {
                    Host = effectiveSni,
                    HostKey = isContinuation && string.IsNullOrEmpty(sni) && hasPrevPending ? prevPending.HostKey : hostKey,
                    DstIp = dstIpKey,
                    IsIPv6 = pkt.IsIPv6,
                    IPv4SrcAddr = pkt.IPv4SrcAddr,
                    IPv6SrcAddrHi = pkt.IPv6SrcAddrHi,
                    IPv6SrcAddrLo = pkt.IPv6SrcAddrLo,
                    SrcPort = pkt.SrcPort,
                    DstPort = pkt.DstPort,
                    LastSeq = preservedHelloSeq,
                    ContSeq = savedContSeq,
                    Cont2Seq = savedCont2Seq,
                    ClientNextSeq = clientNextSeq,
                    ServerNextSeq = pkt.TcpAck,
                    BaseAddr = addr,
                    SentTicks = nowTicks,
                    FirstSentTicks = firstFlowTicks,
                    DeadlineTicks = deadlineTicks,
                    Seg1RtoCount = nextSeg1Rto,
                    Seg2RtoCount = nextSeg2Rto,
                    LastSeg1RtoTicks = nextSeg1RtoTicks,
                    LastSeg2RtoTicks = nextSeg2RtoTicks,
                    SawPartialAck = nextSawPartialAck,
                    LastPartialAckSeq = nextLastPartialAckSeq,
                    SamePartialAckCount = nextSamePartialAckCount,
                    LastPartialAckTicks = nextLastPartialAckTicks,
                    IsUnescalatedGame = false,
                    ActiveDeadlineEligible = activeDeadlineEligible
                };
                if (activeDeadlineEligible)
                {
                    ArmEcmpDeadlineTimerIfNeeded();
                }

                // PQ Seg-2 double-decoy guard & partial-ACK clean in-order passthrough
                bool suppressContFakes = false;
                if (isContinuation && hasSegState)
                {
                    suppressContFakes = segState.PreemptiveContSent &&
                        !isContRetransmit &&
                        !isPartialAckSeg1Retransmit &&
                        SeqLessThan(pkt.TcpSeq, segState.PreemptiveContEndSeq);
                    uint segEnd = unchecked(pkt.TcpSeq + (uint)plen);
                    if (SeqLessThan(segState.HighWaterSeq, segEnd))
                        segState.HighWaterSeq = segEnd;
                    segState.LastContSeq = pkt.TcpSeq;
                    _multiSegHelloEnds[flowKey] = segState;
                }

                // Decision 4: On partial-ACK retransmit (when not triggering Blade-B blackhole ECMP-Rehash),
                // emit CLEAN UNTOUCHED IN-ORDER PASSTHROUGH (0 decoys, 0 reverse micro-splits!) so 1-packet loss on
                // AWS/CloudFront/COS recovers in 1 RTT with zero 0x32 decode_error and zero ECMP-Rehash spam!
                if (isPartialAckRetransmit)
                {
                    return false;
                }

                // Single Unified Phantom-Shift V5.1 (TCP-MD5 Option 19 + Dual-Label Reverse Split, Rot=0) for ALL non-domestic TLS.
                // Local ISP-GGCs additionally receive AutoTTL(hops-2) lead decoy; Google-ASN EU-GGCs (hops>=13) receive 1x Google-SNI FakeTLS decoy.
                byte autoTtlTls, measuredHopsTls;
                LookupAutoTtlAndHops(pkt, out autoTtlTls, out measuredHopsTls);
                bool isEuGgcTls = !pkt.IsIPv6 && IsGgcRaceEligibleIpv4(pkt.IPv4DstAddr) &&
                    (isGoogleVideoHost || isPromotedGgc);
                bool isLocalIspGgcTls = !isEuGgcTls && !pkt.IsIPv6 &&
                    ((isGoogleVideoHost && !IsPrivateOrReservedIpv4(pkt.IPv4DstAddr)) ||
                     IsLocalIspGgcIpv4(pkt.IPv4DstAddr, nowTicks));
                if (!pkt.IsIPv6 && isGoogleVideoHost && !IsPrivateOrReservedIpv4(pkt.IPv4DstAddr))
                {
                    // Cold-start learning: populate adaptive GGC QUIC candidate /24s immediately on ClientHello #1
                    // for ALL googlevideo.com / c.youtube.com IPv4s (local + Google-ASN, even if DNS was OS-cached/DoH)!
                    RecordGgcQuicCandidateIpv4(pkt.IPv4DstAddr, nowTicks);
                }

                Volatile.Write(ref _lastEvaluatedStrategy, (int)KernelTlsStrategy.ExactSeqNoAckFlagSplit);
                PacketDesyncCodec.BuildPhantomShiftTlsInto(
                    buf, recvLen, pkt, isContinuation, sniAbs, effectiveSni, _mainPool,
                    suppressContFakes, jitterMid: isRetransmit, omitFakes: cleanSplitOnly,
                    measuredHops: measuredHopsTls, isLocalIspGgc: isLocalIspGgcTls, isEuGgc: isEuGgcTls);

                if (_mainPool.ActionList.Count > 0)
                {
                    FlushMainPassthroughBatch();
                    SendBatch(_handle, null, _mainPool.ActionList, true, 6, pkt.IsIPv6, ref addr, _mainBatchBuf, _mainBatchAddrs);
                    return true;
                }
            }

            if ((pkt.DstPort == 80 || pkt.DstPort == 8080 || pkt.DstPort == 8880) && plen >= 16)
            {
                string httpHost = PacketDesyncCodec.ExtractHttpHostHeader(buf, off, plen);
                if (!string.IsNullOrEmpty(httpHost) &&
                    !PacketDesyncCodec.IsPureDomesticDomain(httpHost) &&
                    !PacketDesyncCodec.IsAntiCheatDomain(httpHost) &&
                    !PacketDesyncCodec.IsPkiOrStrictHttpHost(httpHost) &&
                    !PacketDesyncCodec.IsNcsiOrConnectivityDomain(httpHost))
                {
                    if (nowTicks == 0) nowTicks = CurrentUtcTicks();
                    bool gameSkip = PacketDesyncCodec.IsPassthroughGameDomain(httpHost) &&
                        !IspGameThrottlingDetected &&
                        !IsAutoLearnedHost(httpHost, nowTicks) &&
                        !IsAutoLearnedIp(pkt, nowTicks);
                    if (!gameSkip)
                    {
                        byte autoTtl, measuredHops;
                        LookupAutoTtlAndHops(pkt, out autoTtl, out measuredHops);
                        PacketDesyncCodec.BuildDesyncHttpPacketsInto(buf, recvLen, pkt, autoTtl, measuredHops, _mainPool);
                        if (_mainPool.ActionList.Count > 0)
                        {
                            FlushMainPassthroughBatch();
                            SendBatch(_handle, null, _mainPool.ActionList, true, 6, pkt.IsIPv6, ref addr, _mainBatchBuf, _mainBatchAddrs);
                            return true;
                        }
                    }
                }
            }

            return false;
        }

        private void TrackLastClientHelloSeq(ulong flowKey, uint seq, long nowTicks = 0)
        {
            if (nowTicks == 0) nowTicks = DateTime.UtcNow.Ticks;
            if ((Interlocked.Increment(ref _hotMapInsertTick) & 63) == 0 && _lastClientHelloSeqByFlow.Count >= MaxLastHelloSeqEntries)
            {
                EvictOldestHalfBy(_lastClientHelloSeqByFlow, e => e.SeenTicks, MaxLastHelloSeqEntries / 2);
            }
            _lastClientHelloSeqByFlow[flowKey] = new LastHelloSeqEntry { Seq = seq, SeenTicks = nowTicks };
        }

        private bool IsAntiCheatIp(in ParsedPacket pkt, long nowTicks)
        {
            if (!pkt.IsIPv6)
            {
                if (DohResolver.IsCachedAntiCheatIpv4Fast(pkt.IPv4DstAddr)) return true;
            }
            else
            {
                if (DohResolver.IsCachedAntiCheatIpv6Fast(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)) return true;
            }
            if (_antiCheatIps.Count == 0) return false;
            IpAddrKey key = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
            long exp;
            return _antiCheatIps.TryGet(key, out exp, out _) && exp > nowTicks;
        }

        private bool IsDiscordSignalingRecentlyActive(long nowTicks)
        {
            long last = Interlocked.Read(ref _lastDiscordActivityTicks);
            return last > 0 && nowTicks >= last && (nowTicks - last) <= TimeSpan.FromMinutes(30).Ticks;
        }

        private bool HandleOutboundUdp(byte[] buf, int recvLen, in ParsedPacket pkt, ref WinDivertAddress addr)
        {
            VoiceUdpActionKind ignoredAction;
            return HandleOutboundUdpCore(buf, recvLen, pkt, 0, null, 0L, out ignoredAction, ref addr);
        }

        private bool HandleOutboundUdpCore(byte[] buf, int recvLen, in ParsedPacket pkt, byte measuredHopsOverride,
            List<byte[]> capturedGameDecoys, long nowTicksOverride, out VoiceUdpActionKind voiceAction, ref WinDivertAddress addr)
        {
            voiceAction = VoiceUdpActionKind.PassthroughImmediate;
            if (IsBypassOwnedFlow(pkt))
            {
                return false;
            }
            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;
            if (plen <= 0 || off + plen > recvLen) return false;

            // 1. Verified QUIC Initial Long Header on UDP:443:
            //    - Adaptive GGC HTTP/3 unlock (_quicAliveGgcSlash24s / _knownGgcQuicSlash24s): prepend 2x distinct
            //      valid-UDP-checksum random-DCID max.ru QUIC v1 Initials + real QUIC Initial untouched!
            //      Only if >= 3 Initials spanning >= 1000ms (>= 250ms apart) get 0 inbound Long-Header replies,
            //      mark /24 QUIC-blocked (30m) and fall back cleanly via <0.2ms VN+ICMP.
            //    - Non-GGC foreign TSPU targets (incl. www.youtube.com 142.250/15): inject batched inbound
            //      RFC 9000 QUIC Version Negotiation (0x00000000) + ICMP Port Unreachable (<0.2ms).
            if (pkt.DstPort == 443)
            {
                IspTopologyProfile activeProfile = IspStrategyCore.ActiveProfile;
                if ((activeProfile != null && activeProfile.IsCleanIsp && !activeProfile.DirectQuicBlocked) ||
                    IsExcludedDohDest(pkt) ||
                    !PacketDesyncCodec.IsQuicInitial(buf, off, plen))
                {
                    return false;
                }

                long quicNowTicks = nowTicksOverride > 0 ? nowTicksOverride : CurrentUtcTicks();
                if (!pkt.IsIPv6)
                {
                    QuicGgcAction quicAction = EvaluateOutboundGgcQuicAction(pkt.IPv4DstAddr, quicNowTicks);
                    if (quicAction == QuicGgcAction.SendFakeAndReal)
                    {
                        if (SendQuicFakeInitialAndReal(buf, recvLen, pkt, ref addr))
                        {
                            Interlocked.Increment(ref _quicFakeInitialInjectedCount);
                            Interlocked.Increment(ref _localGgcQuicBadSumInjectedCount);
                            return true;
                        }
                        return false;
                    }
                    if (quicAction == QuicGgcAction.NotGgc && !ShouldBlockQuicForDestination(buf, recvLen, pkt))
                    {
                        return false;
                    }
                }
                else if (!ShouldBlockQuicForDestination(buf, recvLen, pkt))
                {
                    return false;
                }

                int vnLen = PacketDesyncCodec.BuildInboundQuicVersionNegotiationInto(buf, recvLen, pkt, _mainScratchPkt);
                int icmpLen = PacketDesyncCodec.BuildInboundIcmpPortUnreachableInto(buf, recvLen, pkt, _mainQuicIcmpScratch);

                if (vnLen <= 0 && icmpLen <= 0)
                    return false;

                FlushMainPassthroughBatch();
                if (!InjectInboundPairBatch(_handle, null,
                    _mainScratchPkt, vnLen,
                    _mainQuicIcmpScratch, icmpLen,
                    pkt.IsIPv6,
                    ref addr, _mainQuicBatchBuf, _mainQuicBatchAddrs))
                {
                    return false;
                }

                Interlocked.Increment(ref _quicFastFallbacksCount);
                return true;
            }

            // 2. Classify Discord Voice vs Non-Discord Game UDP Handshakes (RakNet / STUN / DTLS).
            //    v6.5: NEVER trigger voice repunch or decoy bursts on SRTP audio (>=0x80) or small keepalives!
            bool isDiscordCidr = !pkt.IsIPv6 && PacketDesyncCodec.IsDiscordVoiceRangeIPv4(pkt.IPv4DstAddr, pkt.DstPort);
            bool isRtpMedia = (buf[off] & 0xFF) >= 0x80;
            bool isDiscordDisc = !isRtpMedia && PacketDesyncCodec.IsDiscordIpDiscovery(buf, off, plen, pkt.DstPort);
            bool isStun = !isRtpMedia && !isDiscordDisc && PacketDesyncCodec.IsStunPacket(buf, off, plen);
            bool isDtls = !isRtpMedia && !isDiscordDisc && !isStun && PacketDesyncCodec.IsDtlsHandshake(buf, off, plen);
            bool isStunOrDtls = isStun || isDtls;
            bool isRakNet = !isRtpMedia && !isDiscordDisc && !isStunOrDtls &&
                PacketDesyncCodec.IsRakNetGameHandshake(buf, off, plen);

            if (!isDiscordDisc && !isStunOrDtls)
            {
                if (isRakNet)
                {
                    TryHandleGameUdpAntiThrottle(buf, pkt, measuredHopsOverride, capturedGameDecoys, ref addr);
                }
                return false;
            }

            if (!isDiscordDisc && !isDiscordCidr && PacketDesyncCodec.IsKnownGameUdpPort(pkt.DstPort))
            {
                if (isStunOrDtls)
                {
                    TryHandleGameUdpAntiThrottle(buf, pkt, measuredHopsOverride, capturedGameDecoys, ref addr);
                }
                return false;
            }

            long nowTicks = nowTicksOverride > 0 ? nowTicksOverride : DateTime.UtcNow.Ticks;
            if (isDiscordDisc)
            {
                long expires = nowTicks + TimeSpan.FromMinutes(VoiceFlowIdleEvictionMinutes).Ticks;
                IpAddrKey vIp = pkt.IsIPv6
                    ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                    : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
                _discordVoiceIps.Put(vIp, expires, nowTicks);
                Interlocked.Exchange(ref _lastDiscordActivityTicks, nowTicks);
            }

            bool isTelegramVoice = !pkt.IsIPv6
                ? PacketDesyncCodec.IsTelegramDcIPv4(pkt.IPv4DstAddr)
                : PacketDesyncCodec.IsTelegramDcIPv6Dst(buf, recvLen);
            bool isKnownVoiceOrSpectrum = isDiscordDisc || isDiscordCidr || isTelegramVoice ||
                (!pkt.IsIPv6 && PacketDesyncCodec.IsKnownDiscordSpectrumOrGcpVoiceIPv4(pkt.IPv4DstAddr, pkt.DstPort)) ||
                IsKnownDiscordVoiceDestination(pkt, nowTicks);

            // Restrict full-TTL (128) UDP decoy bursts strictly to confirmed Discord/Telegram voice CIDRs & resolved hosts
            // (eliminates blanket >=1024 STUN/DTLS decoy bursts on game traffic causing jitter & packet loss).
            if (!isKnownVoiceOrSpectrum)
            {
                if (isStunOrDtls)
                {
                    TryHandleGameUdpAntiThrottle(buf, pkt, measuredHopsOverride, capturedGameDecoys, ref addr);
                }
                return false;
            }

            ulong vKey = BuildFlowKey(pkt);
            PruneExpiredVoiceFlowsIfNeeded(nowTicks);

            VoiceFlowState state = _voiceFlowStates.GetOrAdd(vKey, _ => new VoiceFlowState
            {
                HandshakeCount = 0,
                NonStunCount = 0,
                SetupBurstsSent = 0,
                TotalVoicePackets = 0,
                SawHandshake = false,
                SetupSent = false,
                DiscSetupSent = false,
                StunSetupSent = false,
                DtlsSetupSent = false,
                StageAttempts = 0,
                StageFirstSeenTicks = nowTicks,
                LastStunTxHi = 0,
                LastStunTxLo = 0,
                LastStunSentTicks = 0,
                LastStunRetries = 0,
                MeasuredServerHops = 0,
                FirstSeenTicks = nowTicks,
                WindowStartTicks = nowTicks,
                LastSeenTicks = nowTicks,
                LastBurstTicks = 0,
                LastSteadyBurstTicks = 0,
                LastInboundReplyTicks = 0,
                LastRepunchTicks = 0,
                EscalationLevel = UdpDesyncEscalationLevel.TtlLowRtp,
                SilenceStartTicks = 0
            });

            bool sendSetupBurst = false;
            bool sendRepunchBurst = false;
            bool didEscalate = false;
            UdpDesyncEscalationLevel activeLevel = UdpDesyncEscalationLevel.TtlLowRtp;
            byte measuredServerHops = 0;

            ulong stunTxHi = 0;
            uint stunTxLo = 0;
            bool hasStunTxId = isStun && plen >= 20;
            if (hasStunTxId)
            {
                stunTxHi = ParsedPacket.ReadUInt64Be(buf, off + 8);
                stunTxLo = ParsedPacket.ReadUInt32Be(buf, off + 16);
            }

            long repunchCooldownTicks = TimeSpan.FromMilliseconds(1500).Ticks;
            long silenceEscalateTicks = TimeSpan.FromMilliseconds(1500).Ticks;

            lock (state)
            {
                Interlocked.Exchange(ref state.LastSeenTicks, nowTicks);
                state.TotalVoicePackets++;
                state.HandshakeCount++;
                state.SawHandshake = true;
                long lastIn = Interlocked.Read(ref state.LastInboundReplyTicks);

                // Universal 4-tier voice/STUN/DTLS handshake & silence-escalation ladder (#1259):
                // - Initial stage (L0): 6x TTL=128 valid-checksum PolymorphicVoiceUdpDecoy atomically before real packet.
                // - Healthy established calls (lastIn >= lastSent): 0 decoys & immediate unbatched passthrough (<0.1ms)!
                // - Unanswered silence >= 1500ms (or fast >= 350ms same-TxID STUN retry) with lastIn < lastSent:
                //   advance EscalationLevel (L0 -> L1 -> L2 -> L3) and fire escalated burst!
                bool newStage = (isDiscordDisc && !state.DiscSetupSent) ||
                                (isStun && !state.StunSetupSent) ||
                                (isDtls && !state.DtlsSetupSent);
                if (newStage)
                {
                    if (isDiscordDisc) state.DiscSetupSent = true;
                    else if (isStun) state.StunSetupSent = true;
                    else if (isDtls) state.DtlsSetupSent = true;
                    state.SetupSent = true;
                    state.StageFirstSeenTicks = nowTicks;
                    state.StageAttempts = 1;
                    state.LastRepunchTicks = 0;
                    state.EscalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
                    Interlocked.Exchange(ref state.SilenceStartTicks, nowTicks);
                    if (hasStunTxId)
                    {
                        state.LastStunTxHi = stunTxHi;
                        state.LastStunTxLo = stunTxLo;
                        state.LastStunSentTicks = nowTicks;
                        state.LastStunRetries = 0;
                    }
                    activeLevel = state.EscalationLevel;
                    sendSetupBurst = true;
                }
                else if (isStun)
                {
                    bool sameTxId = hasStunTxId && state.LastStunSentTicks > 0 &&
                        stunTxHi == state.LastStunTxHi && stunTxLo == state.LastStunTxLo;
                    bool awaitingReply = state.LastStunSentTicks > 0 && lastIn < state.LastStunSentTicks;
                    bool repunchCooldownReady = state.LastRepunchTicks == 0 ||
                        (nowTicks - state.LastRepunchTicks) >= repunchCooldownTicks;

                    if (sameTxId && awaitingReply)
                    {
                        state.LastStunRetries++;
                        long sStart = Interlocked.Read(ref state.SilenceStartTicks);
                        if (sStart == 0 || lastIn >= sStart)
                        {
                            sStart = state.LastStunSentTicks;
                            Interlocked.Exchange(ref state.SilenceStartTicks, sStart);
                        }
                        if (repunchCooldownReady &&
                            (nowTicks - state.LastStunSentTicks) >= TimeSpan.FromMilliseconds(350).Ticks)
                        {
                            if (state.EscalationLevel < UdpDesyncEscalationLevel.PostRealAndPad)
                            {
                                state.EscalationLevel = (UdpDesyncEscalationLevel)((int)state.EscalationLevel + 1);
                            }
                            didEscalate = true;
                            state.LastRepunchTicks = nowTicks;
                            activeLevel = state.EscalationLevel;
                            sendRepunchBurst = true;
                        }
                    }
                    else
                    {
                        long prevSent = state.LastStunSentTicks;
                        if (hasStunTxId)
                        {
                            state.LastStunTxHi = stunTxHi;
                            state.LastStunTxLo = stunTxLo;
                        }
                        state.LastStunSentTicks = nowTicks;
                        state.LastStunRetries = 0;

                        if (awaitingReply)
                        {
                            long sStart = Interlocked.Read(ref state.SilenceStartTicks);
                            if (sStart == 0 || lastIn >= sStart)
                            {
                                sStart = prevSent > 0 ? prevSent : nowTicks;
                                Interlocked.Exchange(ref state.SilenceStartTicks, sStart);
                            }
                            // Prior STUN received zero inbound reply for >=800ms / >=1500ms -> TSPU mid-call UDP drop!
                            if (repunchCooldownReady &&
                                ((nowTicks - prevSent) >= TimeSpan.FromMilliseconds(800).Ticks ||
                                 (nowTicks - sStart) >= silenceEscalateTicks))
                            {
                                if (state.EscalationLevel < UdpDesyncEscalationLevel.PostRealAndPad)
                                {
                                    state.EscalationLevel = (UdpDesyncEscalationLevel)((int)state.EscalationLevel + 1);
                                }
                                didEscalate = true;
                                state.LastRepunchTicks = nowTicks;
                                activeLevel = state.EscalationLevel;
                                sendRepunchBurst = true;
                            }
                        }
                        else
                        {
                            state.EscalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
                            Interlocked.Exchange(ref state.SilenceStartTicks, 0);
                        }
                    }
                }
                else
                {
                    state.StageAttempts++;
                    long effectiveStageReply = lastIn >= state.StageFirstSeenTicks ? lastIn : 0L;
                    bool repunchCooldownReady = state.LastRepunchTicks == 0 ||
                        (nowTicks - state.LastRepunchTicks) >= repunchCooldownTicks;
                    long sStart = Interlocked.Read(ref state.SilenceStartTicks);
                    if (effectiveStageReply == 0 && (sStart == 0 || lastIn >= sStart))
                    {
                        sStart = state.StageFirstSeenTicks;
                        Interlocked.Exchange(ref state.SilenceStartTicks, sStart);
                    }

                    bool silenceTimedOut = effectiveStageReply == 0 && repunchCooldownReady &&
                        ((nowTicks - sStart) >= silenceEscalateTicks ||
                         ShouldTriggerVoiceSilenceRepunch(
                             state.StageFirstSeenTicks, effectiveStageReply, state.StageAttempts, state.LastRepunchTicks, nowTicks, true));
                    if (silenceTimedOut)
                    {
                        if (state.EscalationLevel < UdpDesyncEscalationLevel.PostRealAndPad)
                        {
                            state.EscalationLevel = (UdpDesyncEscalationLevel)((int)state.EscalationLevel + 1);
                        }
                        didEscalate = true;
                        state.LastRepunchTicks = nowTicks;
                        activeLevel = state.EscalationLevel;
                        sendRepunchBurst = true;
                    }
                    else if (effectiveStageReply > 0)
                    {
                        state.EscalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
                        Interlocked.Exchange(ref state.SilenceStartTicks, 0);
                    }
                }

                measuredServerHops = state.MeasuredServerHops;
            }

            if (sendSetupBurst || sendRepunchBurst)
            {
                voiceAction = sendRepunchBurst ? VoiceUdpActionKind.StallRecoveryRepunch : VoiceUdpActionKind.SetupBurst;
                FlushMainPassthroughBatch();
                if (measuredServerHops == 0) measuredServerHops = LookupMeasuredHops(pkt);
                if (sendRepunchBurst) Interlocked.Increment(ref _voiceSilentRepunchCount);
                if (didEscalate) Interlocked.Increment(ref _universalUdpEscalations);
                if (SendCalibratedDiscordVoiceBurst(buf, recvLen, pkt, measuredServerHops, activeLevel, ref addr))
                {
                    return true; // Decoys + real handshake packet sent atomically in strict order!
                }
                return false;
            }

            // Healthy established Discord voice STUN keepalive: 0 decoys & immediate unbatched delivery (<0.1ms)!
            voiceAction = VoiceUdpActionKind.PassthroughImmediate;
            IntPtr hLive = _handle;
            if (_running && hLive != IntPtr.Zero && hLive != WinDivertNative.InvalidHandleValue)
            {
                FlushMainPassthroughBatch();
                SendRaw(hLive, null, buf, (uint)recvLen, ref addr);
                return true;
            }
            return false;
        }

        private void TryHandleGameUdpAntiThrottle(byte[] origBuf, in ParsedPacket pkt, byte measuredHopsOverride,
            List<byte[]> capturedGameDecoys, ref WinDivertAddress baseAddr)
        {
            if (_vpnSymbiosisActive || !IspGameThrottlingDetected) return;
            if (pkt.DstPort < 1024 || pkt.DstPort == 5353) return;
            if (PacketDesyncCodec.IsExcludedOrPrivateIp(origBuf, pkt) || IsExcludedDohDest(pkt)) return;

            byte hops = measuredHopsOverride > 0 ? measuredHopsOverride : LookupMeasuredHops(pkt);
            if (hops == 0) return;

            long nowTicks = DateTime.UtcNow.Ticks;
            if (IsAntiCheatIp(pkt, nowTicks)) return;

            PruneGameUdpHandshakeStatesIfNeeded(nowTicks);
            ulong flowKey = BuildFlowKey(pkt);
            GameUdpFlowState state = _gameUdpHandshakeStates.GetOrAdd(flowKey, _ => new GameUdpFlowState
            {
                HandshakeCount = 0,
                BurstSent = false,
                FirstSeenTicks = nowTicks,
                LastSeenTicks = nowTicks
            });

            bool emitBurst = false;
            lock (state)
            {
                if (nowTicks - state.LastSeenTicks > TimeSpan.FromMinutes(3).Ticks)
                {
                    state.HandshakeCount = 0;
                    state.BurstSent = false;
                    state.FirstSeenTicks = nowTicks;
                }
                Interlocked.Exchange(ref state.LastSeenTicks, nowTicks);
                int count = ++state.HandshakeCount;
                if (!state.BurstSent && count <= 3 && IspGameThrottlingDetected && !_vpnSymbiosisActive)
                {
                    state.BurstSent = true;
                    emitBurst = true;
                }
            }

            if (!emitBurst) return;

            GameBypassAutoTriggered = true;
            Interlocked.Increment(ref _gameUdpPunchedFlowCount);
            SendGameUdpAntiThrottleBurst(origBuf, pkt, hops, capturedGameDecoys, ref baseAddr);
        }

        internal static byte[] ComputeGameUdpDecoyTtls(byte measuredHops)
        {
            if (measuredHops >= 5)
            {
                int maxSafe = Math.Min(14, measuredHops - 2);
                return new byte[]
                {
                    (byte)Math.Max(3, maxSafe - 3),
                    (byte)Math.Max(3, maxSafe - 2),
                    (byte)Math.Max(3, maxSafe - 1),
                    (byte)Math.Max(3, maxSafe)
                };
            }
            if (measuredHops >= 2)
            {
                byte t = (byte)Math.Max(1, measuredHops - 1);
                return new byte[] { t, t, t, t };
            }
            return new byte[] { 2, 3, 4, 4 };
        }

        private void SendGameUdpAntiThrottleBurst(byte[] origBuf, in ParsedPacket pkt, byte measuredHops,
            List<byte[]> capturedGameDecoys, ref WinDivertAddress baseAddr)
        {
            byte[] ttlSet = ComputeGameUdpDecoyTtls(measuredHops);
            if (capturedGameDecoys != null)
            {
                for (int i = 0; i < ttlSet.Length; i++)
                {
                    byte[] decoy = PolymorphicStealthCodec.BuildPolymorphicQuicInitial();
                    capturedGameDecoys.Add(PacketDesyncCodec.BuildUdpPacketFromOriginal(
                        origBuf, pkt, decoy, ttlSet[i], i + 1, false));
                }
            }

            IntPtr h = _handle;
            if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue || !_running) return;

            WinDivertAddress sendAddr = baseAddr;
            sendAddr.Outbound = true;
            sendAddr.Impostor = false;
            sendAddr.IPChecksum = !pkt.IsIPv6;
            sendAddr.TCPChecksum = false;
            sendAddr.UDPChecksum = true;

            int totalBytes = 0;
            int actualCount = 0;
            for (int i = 0; i < ttlSet.Length; i++)
            {
                byte[] decoy = PolymorphicStealthCodec.BuildPolymorphicQuicInitial();
                int pktLen = PacketDesyncCodec.BuildUdpPacketFromOriginalInto(
                    origBuf, pkt, decoy, decoy.Length,
                    ttlSet[i], i + 1, _mainScratchPkt, false);
                if (pktLen <= 0 || totalBytes + pktLen > _mainBatchBuf.Length || actualCount >= _mainBatchAddrs.Length)
                    break;
                Buffer.BlockCopy(_mainScratchPkt, 0, _mainBatchBuf, totalBytes, pktLen);
                _mainBatchAddrs[actualCount++] = sendAddr;
                totalBytes += pktLen;
            }

            if (totalBytes <= 0 || actualCount <= 0) return;
            uint sent;
            WinDivertNative.WinDivertSendEx(
                h, _mainBatchBuf, (uint)totalBytes, out sent, 0,
                _mainBatchAddrs, (uint)(actualCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
        }

        private void PruneGameUdpHandshakeStatesIfNeeded(long nowTicks)
        {
            if (_gameUdpHandshakeStates.Count < MaxGameUdpFlowEntries) return;
            long prevPrune = Interlocked.Read(ref _lastGameUdpPruneTicks);
            if (nowTicks - prevPrune < TimeSpan.FromSeconds(10).Ticks) return;
            if (Interlocked.CompareExchange(ref _lastGameUdpPruneTicks, nowTicks, prevPrune) != prevPrune) return;

            long idleCutoff = nowTicks - TimeSpan.FromMinutes(5).Ticks;
            foreach (var kv in _gameUdpHandshakeStates)
            {
                if (Interlocked.Read(ref kv.Value.LastSeenTicks) < idleCutoff)
                {
                    GameUdpFlowState ignored;
                    _gameUdpHandshakeStates.TryRemove(kv.Key, out ignored);
                }
            }

            if (_gameUdpHandshakeStates.Count >= MaxGameUdpFlowEntries)
            {
                var snapshot = new List<KeyValuePair<ulong, long>>(_gameUdpHandshakeStates.Count);
                foreach (var kv in _gameUdpHandshakeStates)
                {
                    snapshot.Add(new KeyValuePair<ulong, long>(kv.Key, Interlocked.Read(ref kv.Value.LastSeenTicks)));
                }
                snapshot.Sort((a, b) => a.Value.CompareTo(b.Value));
                int toRemove = Math.Min(snapshot.Count, _gameUdpHandshakeStates.Count - (MaxGameUdpFlowEntries * 3 / 4));
                for (int i = 0; i < toRemove; i++)
                {
                    GameUdpFlowState ignored;
                    _gameUdpHandshakeStates.TryRemove(snapshot[i].Key, out ignored);
                }
            }
        }

        public static void StartBackgroundGameIspProbe(Action<string> onLog = null)
        {
            // NetPulse V4.0: zero external startup probing (no third-party DNS or remote probe targets).
            // Game auto-bypass activates strictly passively if a live game TLS handshake retransmits or receives a confirmed DPI RST.
        }

        internal static bool EvaluateVoiceDecoyDecision(
            ref int handshakeCount,
            ref long windowStartTicks,
            ref long lastBurstTicks,
            ref int setupBurstsSent,
            ref long firstSeenTicks,
            ref long lastSteadyBurstTicks,
            bool isDiscordDisc,
            bool isKnownDiscordIp,
            long nowTicks,
            out bool includeFullTtlBadSum)
        {
            includeFullTtlBadSum = false;
            if (isDiscordDisc)
            {
                setupBurstsSent = 0;
                firstSeenTicks = nowTicks;
            }
            else if (firstSeenTicks == 0)
            {
                firstSeenTicks = nowTicks;
            }

            if (!ShouldEmitVoiceDecoy(
                ref handshakeCount,
                ref windowStartTicks,
                ref lastBurstTicks,
                isDiscordDisc,
                isKnownDiscordIp,
                nowTicks))
            {
                return false;
            }

            bool inSetupPhase = isDiscordDisc ||
                (setupBurstsSent < VoiceFlowSetupStunBursts &&
                 (nowTicks - firstSeenTicks) < TimeSpan.FromSeconds(VoiceFlowSetupMaxAgeSeconds).Ticks);

            if (inSetupPhase)
            {
                setupBurstsSent++;
                lastSteadyBurstTicks = nowTicks;
                includeFullTtlBadSum = true;
                return true;
            }

            // Established live call: do NOT flood full-TTL BadUdpChecksum packets into CGNAT/router/Discord media server;
            // emit only low-TTL keepalives at most once every 10s.
            if (lastSteadyBurstTicks != 0 &&
                (nowTicks - lastSteadyBurstTicks) < TimeSpan.FromSeconds(VoiceFlowSteadyStateCooldownSeconds).Ticks)
            {
                return false;
            }

            lastSteadyBurstTicks = nowTicks;
            includeFullTtlBadSum = false;
            return true;
        }

        internal static bool ShouldTriggerVoiceSilenceRepunch(
            long firstSeenTicks,
            long lastInboundReplyTicks,
            int outboundCount,
            long lastRepunchTicks,
            long nowTicks,
            bool isHandshakeRetransmit)
        {
            // v6.2 Pillar B2: NEVER trigger voice repunch on RTP audio or non-handshake packets,
            // and NEVER interrupt an established voice flow that already saw inbound handshake replies.
            if (!isHandshakeRetransmit || firstSeenTicks <= 0 || outboundCount < 2 || lastInboundReplyTicks > 0)
                return false;

            if (lastRepunchTicks > 0 &&
                (nowTicks - lastRepunchTicks) < TimeSpan.FromSeconds(4).Ticks)
                return false;

            if ((nowTicks - firstSeenTicks) >= TimeSpan.FromMilliseconds(500).Ticks)
                return true;

            return false;
        }

        private bool SendCalibratedDiscordVoiceBurst(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte measuredServerHops,
            UdpDesyncEscalationLevel level, ref WinDivertAddress baseAddr)
        {
            IntPtr h = _handle;
            if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue || !_running) return false;

            // Live-wire-proven (#1259): NEVER cap voice decoy TTL at 6 or 10!
            // Send 6x (L0) / 8x (L1/L2) / 6x pre + 2x post (L3) valid-checksum full-TTL (128) decoys
            // atomically around origBuf in a single WinDivertSendEx batch so ALL decoys reach border TSPU!
            byte[] ttlSet = IspStrategyCore.GetEscalatedUdpDecoyTtls(level, measuredServerHops);
            if (ttlSet == null || ttlSet.Length == 0)
                ttlSet = new byte[] { 128, 128, 128, 128, 128, 128 };

            WinDivertAddress sendAddr = baseAddr;
            sendAddr.Outbound = true;
            sendAddr.Impostor = false;
            sendAddr.IPChecksum = !pkt.IsIPv6;
            sendAddr.TCPChecksum = false;
            sendAddr.UDPChecksum = true;

            int totalBytes = 0;
            int actualCount = 0;
            int idDelta = 1;
            int reserveSlots = (level == UdpDesyncEscalationLevel.PostRealAndPad) ? 3 : 1;

            // 1. Pre-real valid-checksum full-TTL decoys
            for (int i = 0; i < ttlSet.Length; i++)
            {
                byte[] voiceDecoy = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(level);
                int dLen = PacketDesyncCodec.BuildUdpPacketFromOriginalInto(
                    origBuf, pkt, voiceDecoy, voiceDecoy.Length,
                    ttlSet[i], idDelta++, _mainScratchPkt, false);
                if (dLen <= 0 || totalBytes + dLen > _mainBatchBuf.Length || actualCount >= _mainBatchAddrs.Length - reserveSlots)
                    break;
                Buffer.BlockCopy(_mainScratchPkt, 0, _mainBatchBuf, totalBytes, dLen);
                _mainBatchAddrs[actualCount++] = sendAddr;
                totalBytes += dLen;
            }

            // 2. Append the real handshake packet right after the pre-real burst in the same atomic WinDivertSendEx batch
            bool appendedReal = false;
            if (origLen > 0 && totalBytes + origLen <= _mainBatchBuf.Length && actualCount < _mainBatchAddrs.Length)
            {
                Buffer.BlockCopy(origBuf, 0, _mainBatchBuf, totalBytes, origLen);
                _mainBatchAddrs[actualCount++] = baseAddr;
                totalBytes += origLen;
                appendedReal = true;
            }

            // 3. On L3 (PostRealAndPad), emit 2x post-real valid-checksum TTL=128 padded decoys atomically after origBuf
            if (appendedReal && level == UdpDesyncEscalationLevel.PostRealAndPad)
            {
                for (int i = 0; i < 2; i++)
                {
                    byte[] postDecoy = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(level);
                    int dLen = PacketDesyncCodec.BuildUdpPacketFromOriginalInto(
                        origBuf, pkt, postDecoy, postDecoy.Length,
                        128, idDelta++, _mainScratchPkt, false);
                    if (dLen <= 0 || totalBytes + dLen > _mainBatchBuf.Length || actualCount >= _mainBatchAddrs.Length)
                        break;
                    Buffer.BlockCopy(_mainScratchPkt, 0, _mainBatchBuf, totalBytes, dLen);
                    _mainBatchAddrs[actualCount++] = sendAddr;
                    totalBytes += dLen;
                }
            }

            if (totalBytes <= 0 || actualCount <= 0) return false;
            uint sent;
            bool ok = WinDivertNative.WinDivertSendEx(
                h, _mainBatchBuf, (uint)totalBytes, out sent, 0,
                _mainBatchAddrs, (uint)(actualCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
            return ok && appendedReal;
        }

        private void PruneExpiredVoiceFlowsIfNeeded(long nowTicks)
        {
            if (_voiceFlowStates.Count <= 512)
                return;

            long prevPrune = Interlocked.Read(ref _lastVoiceFlowPruneTicks);
            if (nowTicks - prevPrune < TimeSpan.FromSeconds(15).Ticks)
                return;
            if (Interlocked.CompareExchange(ref _lastVoiceFlowPruneTicks, nowTicks, prevPrune) != prevPrune)
                return;

            long idleCutoff = nowTicks - TimeSpan.FromSeconds(60).Ticks;
            foreach (var kv in _voiceFlowStates)
            {
                if (Interlocked.Read(ref kv.Value.LastSeenTicks) < idleCutoff)
                {
                    VoiceFlowState ignored;
                    _voiceFlowStates.TryRemove(kv.Key, out ignored);
                }
            }

            if (_voiceFlowStates.Count > 2048)
            {
                EvictOldestHalfBy(_voiceFlowStates, v => Interlocked.Read(ref v.LastSeenTicks), 1024);
            }
        }

        private void SendBatch(
            IntPtr h, object sendLock, List<DesyncPacketAction> actions,
            bool outbound, byte proto, bool isIPv6, ref WinDivertAddress baseAddr,
            byte[] batchBuf, WinDivertAddress[] batchAddrs)
        {
            if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue || !_running || actions == null) return;
            int count = actions.Count;
            if (count == 0) return;

            WinDivertAddress sendAddr = baseAddr;
            sendAddr.Outbound = outbound;
            // Inbound NAT-rewritten batches MUST set Impostor=true so Handle 1 (!impostor) never re-captures them
            // and poisons _autoTtlCache / _measuredHopsCache!
            sendAddr.Impostor = !outbound;
            if (!outbound)
            {
                sendAddr.Sniffed = false;
                sendAddr.Loopback = false;
            }
            sendAddr.IPv6 = isIPv6;
            sendAddr.IPChecksum = outbound && !isIPv6;
            sendAddr.TCPChecksum = outbound && (proto == 6);
            sendAddr.UDPChecksum = outbound && (proto == 17);

            if (count == 1)
            {
                DesyncPacketAction single = actions[0];
                int len = single.PacketLength > 0 ? single.PacketLength : single.PacketBytes.Length;
                uint sentOne;
                bool lockedOne = false;
                try
                {
                    if (sendLock != null) Monitor.Enter(sendLock, ref lockedOne);
                    WinDivertNative.WinDivertSend(h, single.PacketBytes, (uint)len, out sentOne, ref sendAddr);
                }
                finally
                {
                    if (lockedOne) Monitor.Exit(sendLock);
                }
                return;
            }

            if (count <= batchAddrs.Length)
            {
                int totalBytes = 0;
                bool fits = true;
                for (int i = 0; i < count; i++)
                {
                    DesyncPacketAction act = actions[i];
                    int len = act.PacketLength > 0 ? act.PacketLength : (act.PacketBytes != null ? act.PacketBytes.Length : 0);
                    if (len <= 0 || totalBytes + len > batchBuf.Length)
                    {
                        fits = false;
                        break;
                    }
                    Buffer.BlockCopy(act.PacketBytes, 0, batchBuf, totalBytes, len);
                    batchAddrs[i] = sendAddr;
                    totalBytes += len;
                }

                if (fits && totalBytes > 0)
                {
                    uint sentBatch;
                    bool lockedBatch = false;
                    bool batchOk = false;
                    try
                    {
                        if (sendLock != null) Monitor.Enter(sendLock, ref lockedBatch);
                        batchOk = WinDivertNative.WinDivertSendEx(
                            h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                            batchAddrs, (uint)(count * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                    }
                    finally
                    {
                        if (lockedBatch) Monitor.Exit(sendLock);
                    }
                    if (batchOk) return;
                }
            }

            uint sentFallback;
            bool lockedFb = false;
            try
            {
                if (sendLock != null) Monitor.Enter(sendLock, ref lockedFb);
                for (int i = 0; i < count; i++)
                {
                    DesyncPacketAction act = actions[i];
                    int len = act.PacketLength > 0 ? act.PacketLength : (act.PacketBytes != null ? act.PacketBytes.Length : 0);
                    if (len > 0)
                    {
                        WinDivertNative.WinDivertSend(h, act.PacketBytes, (uint)len, out sentFallback, ref sendAddr);
                    }
                }
            }
            finally
            {
                if (lockedFb) Monitor.Exit(sendLock);
            }
        }

        private static WinDivertAddress PrepareQuicFakeAddress(in WinDivertAddress baseAddr)
        {
            WinDivertAddress fakeAddr = baseAddr;
            fakeAddr.Outbound = true;
            fakeAddr.Impostor = false;
            fakeAddr.IPv6 = false;
            // Valid IPv4 + UDP checksums are computed by BuildUdpPacketFromOriginalInto(corruptUdpChecksum: false);
            // IPChecksum = true and UDPChecksum = true tell WinDivert/NDIS they are already finalized (no recalc).
            fakeAddr.IPChecksum = true;
            fakeAddr.TCPChecksum = false;
            fakeAddr.UDPChecksum = true;
            return fakeAddr;
        }

        internal byte[] BuildLocalGgcQuicFakeForTest(byte[] buf, int recvLen, in ParsedPacket pkt, out bool fakeAddrUdpChecksumFlag)
        {
            fakeAddrUdpChecksumFlag = false;
            if (buf == null || pkt.IsIPv6 || pkt.Protocol != 17 || pkt.DstPort != 443 ||
                !PacketDesyncCodec.IsQuicInitial(buf, pkt.PayloadOffset, pkt.PayloadLength))
            {
                return null;
            }
            byte[] fakeQuicPayload = PolymorphicStealthCodec.BuildPolymorphicQuicInitial("max.ru");
            byte ttl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            int fakeLen = PacketDesyncCodec.BuildUdpPacketFromOriginalInto(
                buf, pkt, fakeQuicPayload, fakeQuicPayload.Length, ttl, 1, _mainScratchPkt, corruptUdpChecksum: false);
            if (fakeLen <= 0) return null;
            WinDivertAddress dummyBase = default(WinDivertAddress);
            WinDivertAddress fakeAddr = PrepareQuicFakeAddress(dummyBase);
            fakeAddrUdpChecksumFlag = fakeAddr.UDPChecksum;
            byte[] copy = new byte[fakeLen];
            Buffer.BlockCopy(_mainScratchPkt, 0, copy, 0, fakeLen);
            return copy;
        }

        internal List<byte[]> BuildQuicFakeInitialBurstForTest(byte[] buf, int recvLen, in ParsedPacket pkt, out bool fakeAddrUdpChecksumFlag)
        {
            var list = new List<byte[]>(2);
            fakeAddrUdpChecksumFlag = false;
            if (buf == null || pkt.IsIPv6 || pkt.Protocol != 17 || pkt.DstPort != 443 ||
                !PacketDesyncCodec.IsQuicInitial(buf, pkt.PayloadOffset, pkt.PayloadLength))
            {
                return list;
            }
            WinDivertAddress dummyBase = default(WinDivertAddress);
            WinDivertAddress fakeAddr = PrepareQuicFakeAddress(dummyBase);
            fakeAddrUdpChecksumFlag = fakeAddr.UDPChecksum;
            byte ttl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            for (int i = 0; i < 2; i++)
            {
                byte[] fakeQuicPayload = PolymorphicStealthCodec.BuildPolymorphicQuicInitial("max.ru");
                int fakeLen = PacketDesyncCodec.BuildUdpPacketFromOriginalInto(
                    buf, pkt, fakeQuicPayload, fakeQuicPayload.Length, ttl, i + 1, _mainScratchPkt, corruptUdpChecksum: false);
                if (fakeLen <= 0) continue;
                byte[] copy = new byte[fakeLen];
                Buffer.BlockCopy(_mainScratchPkt, 0, copy, 0, fakeLen);
                list.Add(copy);
            }
            return list;
        }

        private bool SendQuicFakeInitialAndReal(byte[] origBuf, int origLen, in ParsedPacket pkt, ref WinDivertAddress baseAddr)
        {
            IntPtr h = _handle;
            if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue || !_running)
                return false;

            byte ttl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            WinDivertAddress fakeAddr = PrepareQuicFakeAddress(baseAddr);
            FlushMainPassthroughBatch();

            int offset = 0;
            int count = 0;
            bool batchFits = origLen > 0 && _mainBatchAddrs.Length >= 3;
            if (batchFits)
            {
                for (int i = 0; i < 2; i++)
                {
                    byte[] fakePayload = PolymorphicStealthCodec.BuildPolymorphicQuicInitial("max.ru");
                    int fakeLen = PacketDesyncCodec.BuildUdpPacketFromOriginalInto(
                        origBuf, pkt, fakePayload, fakePayload.Length, ttl, i + 1, _mainScratchPkt, corruptUdpChecksum: false);
                    if (fakeLen <= 0 || offset + fakeLen > _mainBatchBuf.Length)
                    {
                        batchFits = false;
                        break;
                    }
                    Buffer.BlockCopy(_mainScratchPkt, 0, _mainBatchBuf, offset, fakeLen);
                    _mainBatchAddrs[count++] = fakeAddr;
                    offset += fakeLen;
                }
                if (batchFits && offset + origLen <= _mainBatchBuf.Length)
                {
                    Buffer.BlockCopy(origBuf, 0, _mainBatchBuf, offset, origLen);
                    _mainBatchAddrs[count++] = baseAddr;
                    offset += origLen;
                    uint sentBatch;
                    if (WinDivertNative.WinDivertSendEx(
                        h, _mainBatchBuf, (uint)offset, out sentBatch, 0,
                        _mainBatchAddrs, (uint)(count * WinDivertNative.AddressSizeBytes), IntPtr.Zero))
                    {
                        return true;
                    }
                }
            }

            uint sentFake;
            for (int i = 0; i < 2; i++)
            {
                byte[] fakePayload = PolymorphicStealthCodec.BuildPolymorphicQuicInitial("max.ru");
                int fakeLen = PacketDesyncCodec.BuildUdpPacketFromOriginalInto(
                    origBuf, pkt, fakePayload, fakePayload.Length, ttl, i + 1, _mainScratchPkt, corruptUdpChecksum: false);
                if (fakeLen > 0)
                {
                    WinDivertNative.WinDivertSend(h, _mainScratchPkt, (uint)fakeLen, out sentFake, ref fakeAddr);
                }
            }
            uint sentReal;
            WinDivertAddress realAddr = baseAddr;
            return WinDivertNative.WinDivertSend(h, origBuf, (uint)origLen, out sentReal, ref realAddr);
        }

        internal int BuildQuicRejectPairForTest(byte[] buf, int recvLen, in ParsedPacket pkt, out byte[] vnPacket, out byte[] icmpPacket)
        {
            vnPacket = null;
            icmpPacket = null;
            if (buf == null || pkt.Protocol != 17 || pkt.DstPort != 443) return 0;
            IspTopologyProfile activeProfile = IspStrategyCore.ActiveProfile;
            if ((activeProfile != null && activeProfile.IsCleanIsp && !activeProfile.DirectQuicBlocked) ||
                IsExcludedDohDest(pkt) ||
                !PacketDesyncCodec.IsQuicInitial(buf, pkt.PayloadOffset, pkt.PayloadLength) ||
                !ShouldBlockQuicForDestination(buf, recvLen, pkt))
            {
                return 0;
            }
            int vnLen = PacketDesyncCodec.BuildInboundQuicVersionNegotiationInto(buf, recvLen, pkt, _mainScratchPkt);
            int icmpLen = PacketDesyncCodec.BuildInboundIcmpPortUnreachableInto(buf, recvLen, pkt, _mainQuicIcmpScratch);
            int count = 0;
            if (vnLen > 0)
            {
                vnPacket = new byte[vnLen];
                Buffer.BlockCopy(_mainScratchPkt, 0, vnPacket, 0, vnLen);
                count++;
            }
            if (icmpLen > 0)
            {
                icmpPacket = new byte[icmpLen];
                Buffer.BlockCopy(_mainQuicIcmpScratch, 0, icmpPacket, 0, icmpLen);
                count++;
            }
            return count;
        }

        private bool InjectInboundPairBatch(
            IntPtr h, object sendLock,
            byte[] pkt1, int len1,
            byte[] pkt2, int len2,
            bool isIPv6,
            ref WinDivertAddress baseAddr,
            byte[] batchBuf, WinDivertAddress[] batchAddrs)
        {
            if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue || !_running) return false;
            if (len1 <= 0 && len2 <= 0) return false;

            WinDivertAddress inAddr = baseAddr;
            inAddr.Outbound = false;
            inAddr.Impostor = true;
            inAddr.Sniffed = false;
            inAddr.Loopback = false;
            inAddr.IPv6 = isIPv6;
            inAddr.IPChecksum = false;
            inAddr.TCPChecksum = false;
            inAddr.UDPChecksum = false;

            if (len1 > 0 && len2 > 0 && len1 + len2 <= batchBuf.Length && batchAddrs.Length >= 2)
            {
                Buffer.BlockCopy(pkt1, 0, batchBuf, 0, len1);
                Buffer.BlockCopy(pkt2, 0, batchBuf, len1, len2);
                batchAddrs[0] = inAddr;
                batchAddrs[1] = inAddr;

                uint sentBatch;
                bool lockedBatch = false;
                bool ok = false;
                try
                {
                    if (sendLock != null) Monitor.Enter(sendLock, ref lockedBatch);
                    ok = WinDivertNative.WinDivertSendEx(
                        h, batchBuf, (uint)(len1 + len2), out sentBatch, 0,
                        batchAddrs, (uint)(2 * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                }
                finally
                {
                    if (lockedBatch) Monitor.Exit(sendLock);
                }
                if (ok) return true;
            }

            uint sent;
            bool locked = false;
            bool allOk = true;
            int expected = 0;
            int succeeded = 0;
            try
            {
                if (sendLock != null) Monitor.Enter(sendLock, ref locked);
                if (len1 > 0)
                {
                    expected++;
                    if (WinDivertNative.WinDivertSend(h, pkt1, (uint)len1, out sent, ref inAddr))
                        succeeded++;
                    else
                    {
                        allOk = false;
                        Interlocked.Increment(ref _failedInboundInjections);
                    }
                }
                if (len2 > 0)
                {
                    expected++;
                    if (WinDivertNative.WinDivertSend(h, pkt2, (uint)len2, out sent, ref inAddr))
                        succeeded++;
                    else
                    {
                        allOk = false;
                        Interlocked.Increment(ref _failedInboundInjections);
                    }
                }
            }
            finally
            {
                if (locked) Monitor.Exit(sendLock);
            }
            return allOk && expected > 0 && succeeded == expected;
        }

        private bool InjectInboundPacket(IntPtr h, object sendLock, byte[] pkt, int len, bool isIPv6, byte proto, ref WinDivertAddress baseAddr, bool checksumsAlreadyValid = false)
        {
            if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue || !_running) return false;

            WinDivertAddress inAddr = baseAddr;
            inAddr.Outbound = false;
            inAddr.Impostor = true;
            inAddr.Sniffed = false;
            inAddr.Loopback = false;
            inAddr.IPv6 = isIPv6;
            inAddr.IPChecksum = false;
            inAddr.TCPChecksum = false;
            inAddr.UDPChecksum = false;
            if (!checksumsAlreadyValid)
            {
                WinDivertNative.WinDivertHelperCalcChecksums(pkt, (uint)len, ref inAddr, 0);
            }

            uint sent;
            bool locked = false;
            bool ok = false;
            int win32Err = 0;
            try
            {
                if (sendLock != null) Monitor.Enter(sendLock, ref locked);
                ok = WinDivertNative.WinDivertSend(h, pkt, (uint)len, out sent, ref inAddr);
                if (!ok)
                {
                    win32Err = Marshal.GetLastWin32Error();
                }
            }
            finally
            {
                if (locked) Monitor.Exit(sendLock);
            }

            if (!ok)
            {
                long failCount = Interlocked.Increment(ref _failedInboundInjections);
                long nowTicks = DateTime.UtcNow.Ticks;
                long prevLog = Interlocked.Read(ref _lastFailedInboundLogTicks);
                if ((nowTicks - prevLog) >= TimeSpan.FromSeconds(10).Ticks &&
                    Interlocked.CompareExchange(ref _lastFailedInboundLogTicks, nowTicks, prevLog) == prevLog)
                {
                    Log("WinDivert inbound inject failed (ipv6=" + (isIPv6 ? "1" : "0") +
                        ", proto=" + proto + ", len=" + len + ", ifIdx=" + inAddr.NetworkIfIdx +
                        ", win32=" + win32Err + ", total=" + failCount + ")");
                }
            }
            return ok;
        }

        private void SendRaw(IntPtr h, object sendLock, byte[] pkt, uint len, ref WinDivertAddress addr)
        {
            if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue || !_running) return;
            uint sent;
            bool locked = false;
            try
            {
                if (sendLock != null) Monitor.Enter(sendLock, ref locked);
                WinDivertNative.WinDivertSend(h, pkt, len, out sent, ref addr);
            }
            finally
            {
                if (locked) Monitor.Exit(sendLock);
            }
        }

        internal static ulong BuildFlowKey(in ParsedPacket pkt)
        {
            ulong ports = ((ulong)pkt.SrcPort << 48) ^ ((ulong)pkt.DstPort << 32);
            if (!pkt.IsIPv6)
            {
                return ports ^ pkt.IPv4DstAddr;
            }

            ulong h = pkt.IPv6DstAddr;
            h ^= h >> 30;
            h *= 0xBF58476D1CE4E5B9UL;
            h ^= h >> 27;
            h *= 0x94D049BB133111EBUL;
            h ^= h >> 31;
            return ports ^ h ^ 0x9E3779B97F4A7C15UL;
        }

        internal static ulong BuildReverseFlowKey(in ParsedPacket pkt)
        {
            ulong ports = ((ulong)pkt.DstPort << 48) ^ ((ulong)pkt.SrcPort << 32);
            if (!pkt.IsIPv6)
            {
                return ports ^ pkt.IPv4SrcAddr;
            }

            ulong h = pkt.IPv6SrcAddr;
            h ^= h >> 30;
            h *= 0xBF58476D1CE4E5B9UL;
            h ^= h >> 27;
            h *= 0x94D049BB133111EBUL;
            h ^= h >> 31;
            return ports ^ h ^ 0x9E3779B97F4A7C15UL;
        }

        private static bool SeqLessThan(uint a, uint b)
        {
            return (int)(a - b) < 0;
        }

        private static bool SeqGreaterThan(uint a, uint b)
        {
            return (int)unchecked(a - b) > 0;
        }

        public static string FormatWinDivertErrorForTest(int code) => DescribeWin32Error(code);

        private static string DescribeWin32Error(int code)
        {
            switch (code)
            {
                case 2: return "Файл WinDivert64.sys не найден";
                case 5: return "Отказано в доступе — драйвер заблокирован или нет прав администратора";
                case 87: return "Некорректный параметр фильтра WinDivert";
                case 193:
                case 216: return "Несовместимая архитектура ядра Windows (например, ARM64) — переключение на Universal PAC";
                case 577: return "Не удалось проверить цифровую подпись драйвера";
                case 1058: return "Служба WinDivert отключена (Start=Disabled); перезагрузите ПК или переключитесь на прокси-режим";
                case 1072: return "Служба WinDivert помечена к удалению (требуется закрыть удерживающий процесс или перезагрузить ПК)";
                case 1073: return "Служба WinDivert уже существует";
                case 1275: return "Драйвер заблокирован системой безопасности / античитом";
                case FwpErrorInUse: return "FWP_E_IN_USE (0x8032000A) — WFP-сессия WinDivert занята зависшим драйвером после краша или античитом; закройте игры/античит или перезагрузите ПК";
                default: return "Системная ошибка " + code;
            }
        }

        private static string DescribeWin32ErrorWithBlockers(int code)
        {
            string baseMsg = DescribeWin32Error(code);
            if (code == 5 || code == 1058 || code == 1072 || code == 1275 || code == FwpErrorInUse)
            {
                string blockers = DetectDiagnosticAntiCheats();
                if (!string.IsNullOrEmpty(blockers))
                {
                    return baseMsg + " [активен: " + blockers + "]";
                }
            }
            return baseMsg;
        }

        public static bool IsActiveGameAntiCheatBlockingWinDivert(out string activeAntiCheat)
        {
            activeAntiCheat = DetectBlockingAntiCheats();
            return !string.IsNullOrEmpty(activeAntiCheat);
        }

        public static string DetectBlockingAntiCheats()
        {
            return DetectAntiCheatsCore(false);
        }

        private static string DetectDiagnosticAntiCheats()
        {
            return DetectAntiCheatsCore(true);
        }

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

        private static readonly string[] TransientAntiCheatServices = new string[]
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

        public static string[] GetBlockingAntiCheatServiceNamesForTest()
        {
            return (string[])BlockingAntiCheatServices.Clone();
        }

        /// <summary>
        /// NetPulse V4.0: idle tray helper processes (vgtray.exe, BEService.exe, ACE-Tray.exe, SGuard64.exe)
        /// NEVER trigger WinDivert teardown; only active kernel AC drivers in SCM or FWP_E_IN_USE do.
        /// </summary>
        public static string DetectBlockingAntiCheatProcessesFast()
        {
            return "";
        }

        /// <summary>
        /// Returns true when a boot-time kernel anti-cheat driver (e.g. Riot Vanguard vgk) is loaded in SCM,
        /// signaling that NetPulse should remain on Lean Wintun without flapping back to WinDivert until reboot.
        /// </summary>
        public static bool IsBootTimeKernelAntiCheatActive()
        {
            return IsServiceRunning("vgk");
        }

        /// <summary>
        /// Polls SCM until WinDivert64.sys has cleanly unloaded (or timeout expires), preventing race conditions
        /// with anti-cheat WFP drivers during WinDivert -&gt; Lean Wintun handoff.
        /// </summary>
        public static bool WaitForDriverUnloaded(int timeoutMs = 2000)
        {
            int maxIters = Math.Max(1, timeoutMs / 40);
            for (int i = 0; i < maxIters; i++)
            {
                if (!IsServiceRunning("WinDivert"))
                    return true;
                Thread.Sleep(40);
            }
            return !IsServiceRunning("WinDivert");
        }

        /// <summary>
        /// Ultra-fast (&lt;0.3ms) single-SCM-handle scan across active kernel anti-cheat drivers only.
        /// </summary>
        public static string DetectBlockingAntiCheatServicesFast()
        {
            IntPtr scm = IntPtr.Zero;
            try
            {
                scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
                if (scm == IntPtr.Zero) return "";
                for (int i = 0; i < BlockingAntiCheatServices.Length; i++)
                {
                    if (IsServiceRunningOnScm(scm, BlockingAntiCheatServices[i]))
                        return BlockingAntiCheatServices[i];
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

        public static bool IsTransientGameAntiCheatActive()
        {
            IntPtr scm = IntPtr.Zero;
            try
            {
                scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
                if (scm != IntPtr.Zero)
                {
                    for (int i = 0; i < TransientAntiCheatServices.Length; i++)
                    {
                        if (IsServiceRunningOnScm(scm, TransientAntiCheatServices[i]))
                            return true;
                    }
                }
            }
            catch { }
            finally
            {
                if (scm != IntPtr.Zero) { try { CloseServiceHandle(scm); } catch { } }
            }
            return false;
        }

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

        private const uint SC_MANAGER_CONNECT = 0x0001;
        private const uint SERVICE_QUERY_STATUS = 0x0004;
        private const uint SERVICE_STOP = 0x0020;
        private const uint SERVICE_DELETE = 0x00010000;
        private const uint SERVICE_CONTROL_STOP = 0x00000001;
        private const uint SERVICE_RUNNING = 0x00000004;

        public static bool IsServiceRunning() => IsServiceRunning("WinDivert");

        public static bool IsServiceRunning(string serviceName)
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
                if (QueryServiceStatus(svc, out st))
                {
                    return st.dwCurrentState == SERVICE_RUNNING;
                }
                return false;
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

        /// <summary>
        /// Safe v7.0.0 startup cleanup: removes orphaned NetPulse-owned WinDivert/WinDivert1.4 services
        /// left by v6.x ONLY when stopped or unreferenced (zero impact on third-party WinDivert users).
        /// </summary>
        internal static void CleanupStaleNetPulseWinDivertDrivers()
        {
            CleanupSingleStaleNetPulseWinDivertService("WinDivert");
            CleanupSingleStaleNetPulseWinDivertService("WinDivert1.4");
        }

        private static void CleanupSingleStaleNetPulseWinDivertService(string serviceName)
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

                bool isNetPulseOwned =
                    fsPath.IndexOf(@"\NetPulse\drivers\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    fsPath.IndexOf(@"\NetPulseBypass\native\", StringComparison.OrdinalIgnoreCase) >= 0;
                if (!isNetPulseOwned)
                    return;

                bool running = IsServiceRunning(serviceName);
                bool missingSys = string.IsNullOrEmpty(fsPath) || !File.Exists(fsPath);

                // Only remove NetPulse-owned driver when stopped, missing its .sys, or marked DeleteFlag=1 with no active NetPulse WinDivert instance.
                if (running && (IsAnyInstanceRunning || (!missingSys && deleteFlag != 1)))
                    return;

                if (!running && deleteFlag == 1 && !missingSys)
                {
                    for (int w = 0; w < 6; w++)
                    {
                        Thread.Sleep(50);
                        using (RegistryKey check = Registry.LocalMachine.OpenSubKey(regPath, false))
                        {
                            if (check == null) return;
                        }
                    }
                }

                Program.AppendStartupLog("v7.0 startup cleanup of stale NetPulse " + serviceName +
                    " (ImagePath=" + imagePath + ", Running=" + running + ", Start=" + startVal + ", DeleteFlag=" + deleteFlag + ")");
                TryStopDeleteAndWaitService(serviceName);
            }
            catch (Exception ex)
            {
                Program.AppendStartupLog("CleanupSingleStaleNetPulseWinDivertService(" + serviceName + ") error: " + ex.Message);
            }
        }

        private void TryRepairStaleWinDivertService(string activeDir)
        {
            TryRepairSingleWinDivertService("WinDivert", activeDir);
            TryRepairSingleWinDivertService("WinDivert1.4", activeDir);
        }

        private void TryRepairSingleWinDivertService(string serviceName, string activeDir)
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
                bool foreignStoppedSys = false;
                bool foreignNativeCacheRunning = false;
                if (!missingSys && !string.IsNullOrEmpty(activeDir))
                {
                    try
                    {
                        string existingDir = Path.GetDirectoryName(fsPath) ?? "";
                        if (!string.Equals(existingDir.TrimEnd('\\', '/'), activeDir.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
                        {
                            if (!running)
                            {
                                foreignStoppedSys = true;
                            }
                            else if (fsPath.IndexOf(@"\NetPulse\drivers\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     fsPath.IndexOf(@"\NetPulseBypass\native\", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                // Older cached NetPulse driver left loaded with 0 open handles -> safe stop+delete (fails cleanly if another app holds a handle)
                                foreignNativeCacheRunning = true;
                            }
                            else
                            {
                                string zombieDiag = "Обнаружен активный сторонний/зависший драйвер " + serviceName +
                                    " (" + fsPath + ", Start=" + startVal + ", DeleteFlag=" + deleteFlag +
                                    "); оставляем нетронутым для безопасности античитов.";
                                Program.AppendStartupLog(zombieDiag);
                                Log(zombieDiag);
                            }
                        }
                    }
                    catch { }
                }

                // WinDivertOpen intentionally sets Start=4 (SERVICE_DISABLED) + DeleteFlag=1 via DeleteService().
                // NEVER call DeleteService redundantly when DeleteFlag==1 is already set (eliminates Win32 err=1072!).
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
                    if (!foreignNativeCacheRunning)
                    {
                        return;
                    }
                    // Running legacy NetPulse driver already marked DeleteFlag=1: stop it cleanly without redundant DeleteService.
                    string stopMsg = "Обнаружена устаревшая служба " + serviceName + " (Start=" + startVal + ", DeleteFlag=1); остановка без повторного удаления...";
                    Program.AppendStartupLog(stopMsg);
                    Log(stopMsg);
                    TryStopDeleteAndWaitService(serviceName);
                    return;
                }

                bool needsCleanup = foreignNativeCacheRunning || (!running && (missingSys || foreignStoppedSys || (startVal == 4 && deleteFlag == 0)));
                if (!needsCleanup)
                {
                    return;
                }

                string msg = "Обнаружена устаревшая/чужая служба " + serviceName + " (ImagePath=" + imagePath +
                    ", Start=" + startVal + ", DeleteFlag=" + deleteFlag + ", ActiveDir=" + activeDir + "); очистка...";
                Program.AppendStartupLog(msg);
                Log(msg);

                TryStopDeleteAndWaitService(serviceName);
            }
            catch (Exception ex)
            {
                Program.AppendStartupLog("TryRepairSingleWinDivertService(" + serviceName + ") error: " + ex.Message);
            }
        }

        private static bool IsServiceMarkedForDeleteInRegistry(string serviceName)
        {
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

        private static void TryStopDeleteAndWaitService(string serviceName)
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
                            bool deleted = DeleteService(svc);
                            int err = deleted ? 0 : Marshal.GetLastWin32Error();
                            if (err != 1072)
                            {
                                Program.AppendStartupLog("SCM stop/delete " + serviceName + " -> deleted=" + deleted +
                                    " err=" + err);
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Program.AppendStartupLog("SCM stop/delete " + serviceName + " error: " + ex.Message);
            }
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

        private void EnsureLogFlushTimer()
        {
            if (Volatile.Read(ref _logTimerArmed) != 0) return;
            lock (_logTimerLock)
            {
                if (!_running) return;
                if (_logFlushTimer == null)
                {
                    _logFlushTimer = new Timer(_ => DrainLogQueue(), null, 250, 250);
                }
                else
                {
                    try { _logFlushTimer.Change(250, 250); } catch { }
                }
                Volatile.Write(ref _logTimerArmed, 1);
            }
        }

        private void DrainLogQueue()
        {
            if (Volatile.Read(ref _logQueueCount) <= 0 && _logQueue.IsEmpty)
            {
                PauseIdleLogTimer();
                return;
            }
            string line;
            int drained = 0;
            while (drained < 128 && _logQueue.TryDequeue(out line))
            {
                Interlocked.Decrement(ref _logQueueCount);
                drained++;
                try { OnLogEvent?.Invoke(line); } catch { }
            }
            if (_logQueue.IsEmpty)
            {
                PauseIdleLogTimer();
            }
        }

        private void PauseIdleLogTimer()
        {
            if (Volatile.Read(ref _logTimerArmed) == 0) return;
            lock (_logTimerLock)
            {
                if (_logQueue.IsEmpty && _logFlushTimer != null)
                {
                    try { _logFlushTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                    Volatile.Write(ref _logTimerArmed, 0);
                }
            }
        }

        private void FlushPendingLogsAndStopTimer()
        {
            lock (_logTimerLock)
            {
                try { _logFlushTimer?.Dispose(); } catch { }
                _logFlushTimer = null;
                Volatile.Write(ref _logTimerArmed, 0);
            }
            DrainLogQueue();
        }

        private void Log(string msg)
        {
            if (string.IsNullOrEmpty(msg)) return;
            string formatted = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg;
            if (!_running)
            {
                try { OnLogEvent?.Invoke(formatted); } catch { }
                return;
            }
            EnsureLogFlushTimer();
            while (Volatile.Read(ref _logQueueCount) >= 128)
            {
                string dropped;
                if (_logQueue.TryDequeue(out dropped))
                {
                    Interlocked.Decrement(ref _logQueueCount);
                    Interlocked.Increment(ref _droppedLogCountForTest);
                }
                else
                {
                    break;
                }
            }
            _logQueue.Enqueue(formatted);
            Interlocked.Increment(ref _logQueueCount);
        }

        public void Dispose()
        {
            Stop();
            UnsubscribeNetworkEvents();
            CancellationTokenSource stopCts = Interlocked.Exchange(ref _stopCts, null);
            if (stopCts != null)
            {
                try { stopCts.Cancel(); } catch { }
                try { stopCts.Dispose(); } catch { }
            }
            try { _dnsRescueConcurrency.Dispose(); } catch { }
            _tgBridge.Dispose();
            _ggcBridge.Dispose();
        }
    }
}
