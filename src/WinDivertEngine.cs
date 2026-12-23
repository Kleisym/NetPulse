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
        Standard = 0,   // Conservative AutoTTL + Hop-Independent BadSeq/BadAck/MD5Sig + SLD MultiDisorder + QUIC Initial Fallback + Voice Handshake + DoH + TG Auto-WSS
        Aggressive = 1  // Multi-Fake (AutoTTL + BadSeq/BadAck/MD5Sig + BadSum) + MultiDisorder + QUIC Initial Fallback + Voice Handshake + DoH + TG Auto-WSS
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
    /// Triple-Handle Kernel-Level DPI Desync + Dedicated Telegram Auto-WSS NAT + Non-Blocking DNS Engine (WinDivert 2.2.2):
    /// - Handle 1 (Main Data Plane, Priority 0): Excludes RFC1918/LAN/link-local, DoH IPs, and NetBypass WSS sockets in kernel;
    ///   captures IPv4+IPv6 SYN+ACK for bounded-LRU AutoTTL, TLS ClientHello + strictly tracked PQ continuations (&lt;=1460B w/ FIN/RST + 2s expiry),
    ///   plain HTTP:80, verified QUIC Initials (ver != 0), and Discord Voice IP Discovery / STUN / DTLS (never polluting game P2P STUN).
    /// - Handle 2 (Dedicated Telegram NAT Plane, Priority 10): Isolated handle/queue/thread for Telegram DC IPv4 NAT
    ///   (port 10810) + IPv6 fail-fast RST with WinDivertSendEx zero-alloc LSOv2 segmentation.
    /// - Handle 3 (Dedicated DNS Plane, Priority -10): Async non-blocking UDP:53 DoH interception on IPv4 &amp; IPv6.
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

        private const string DoHIpv4ExcludeFilter =
            "ip.DstAddr != 1.1.1.1 and ip.DstAddr != 1.0.0.1 and " +
            "ip.DstAddr != 1.1.1.2 and ip.DstAddr != 1.1.1.3 and " +
            "ip.DstAddr != 8.8.8.8 and ip.DstAddr != 8.8.4.4 and " +
            "ip.DstAddr != 9.9.9.9 and ip.DstAddr != 149.112.112.112 and " +
            "ip.DstAddr != 77.88.8.8 and ip.DstAddr != 77.88.8.1 and " +
            "ip.DstAddr != 77.88.8.88 and ip.DstAddr != 77.88.8.2 and " +
            "ip.DstAddr != 94.140.14.14 and ip.DstAddr != 94.140.15.15 and " +
            "ip.DstAddr != 94.140.14.140 and ip.DstAddr != 94.140.15.141 and " +
            "ip.DstAddr != 141.133.184.24 and ip.DstAddr != 141.133.183.77 and " +
            "ip.DstAddr != 104.16.248.249 and ip.DstAddr != 104.16.249.249";

        private const string DoHIpv6ExcludeFilter =
            "ipv6.DstAddr != 2606:4700:4700::1111 and ipv6.DstAddr != 2606:4700:4700::1001 and " +
            "ipv6.DstAddr != 2606:4700:4700::1112 and ipv6.DstAddr != 2606:4700:4700::1113 and " +
            "ipv6.DstAddr != 2001:4860:4860::8888 and ipv6.DstAddr != 2001:4860:4860::8844 and " +
            "ipv6.DstAddr != 2620:fe::fe and ipv6.DstAddr != 2620:fe::9 and " +
            "ipv6.DstAddr != 2a02:6b8::feed:0ff and ipv6.DstAddr != 2a02:6b8:0:1::feed:0ff and " +
            "ipv6.DstAddr != 2a10:50c0::ad1:ff and ipv6.DstAddr != 2a10:50c0::ad2:ff and " +
            "ipv6.DstAddr != 2a10:50c0::1:ff and ipv6.DstAddr != 2a10:50c0::2:ff";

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

        // Captures ALL non-loopback, non-multicast, non-broadcast UDP:53 traffic (in/out) AND outbound TCP:53 single-segment queries
        // including LAN routers (192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, fe80::/10) while excluding TTL=117 reinjections,
        // loopback (127/8, ::1), multicast (224+/4, ff00::/8), Hamachi (25/8), Radmin (26/8), and Fake-IP (198.18/15).
        public const string DnsCaptureFilter =
            "!loopback and !impostor and !fragment and (" +
            "(outbound and udp and udp.DstPort == 53 and udp.PayloadLength >= 17 and " +
            "((ip and ip.TTL != 117 and ip.DstAddr >= 1.0.0.0 and ip.DstAddr < 224.0.0.0 and " +
             "(ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and " +
             "(ip.DstAddr < 25.0.0.0 or ip.DstAddr > 26.255.255.255) and " +
             "(ip.DstAddr < 198.18.0.0 or ip.DstAddr > 198.19.255.255)) or " +
            "(ipv6 and ipv6.HopLimit != 117 and ipv6.DstAddr >= 2:: and ipv6.DstAddr < ff00::)))" +
            " or " +
            "(inbound and udp and udp.SrcPort == 53 and udp.PayloadLength >= 12 and " +
            "((ip and ip.TTL != 117 and ip.SrcAddr >= 1.0.0.0 and ip.SrcAddr < 224.0.0.0 and " +
             "(ip.SrcAddr < 127.0.0.0 or ip.SrcAddr > 127.255.255.255) and " +
             "(ip.SrcAddr < 25.0.0.0 or ip.SrcAddr > 26.255.255.255) and " +
             "(ip.SrcAddr < 198.18.0.0 or ip.SrcAddr > 198.19.255.255)) or " +
            "(ipv6 and ipv6.HopLimit != 117 and ipv6.SrcAddr >= 2:: and ipv6.SrcAddr < ff00::)))" +
            " or " +
            "(outbound and tcp and tcp.DstPort == 53 and tcp.PayloadLength >= 19 and !tcp.Syn and !tcp.Rst and !tcp.Fin and " +
            "((ip and ip.TTL != 117 and ip.DstAddr >= 1.0.0.0 and ip.DstAddr < 224.0.0.0 and " +
             "(ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and " +
             "(ip.DstAddr < 25.0.0.0 or ip.DstAddr > 26.255.255.255) and " +
             "(ip.DstAddr < 198.18.0.0 or ip.DstAddr > 198.19.255.255)) or " +
            "(ipv6 and ipv6.HopLimit != 117 and ipv6.DstAddr >= 2:: and ipv6.DstAddr < ff00::)))" +
            ")";

        // v6.7 Universal Zero-Slowdown Kernel Capture Filter:
        // Captures genuine TLS ClientHello (0x16 0x03 ... 0x01) on HTTPS ports, FULL 2-segment & 3-segment PQ ML-KEM + TLS 1.3 PSK
        // continuations (including 0x16 0x03 handshakes up to 1460B, !PSH 1..1460B, and PSH 1..1459B excluding TLS 0x14/0x15/0x17 0x03 records ->
        // preserves 0% TLS 1.3 AppData/WSS heartbeats & 0% 1460B PSH bulk uploads!),
        // HTTP:80/8080/8880, QUIC Initial UDP:443, inbound SYN+ACK/RST/ServerHello/FatalAlert, and universal IPv4+IPv6 Discord Voice / WebRTC /
        // Telegram Call / TURN IP Discovery (74B) + RFC 5389 STUN (20..256B) + DTLS (17..512B) across all non-game ports >= 1024 (0% SRTP & 0% game UDP!).
        // Uses WinDivert Payload16/Payload32 (word/dword-indexed, network byte order) on UDP magic bytes to stay well under the 256-op BPF limit
        // while mirroring ALL 26 game UDP port blocks from PacketDesyncCodec.IsKnownGameUdpPort.
        public const string MainCaptureFilter =
            "!loopback and !impostor and !fragment and (" +
            "(inbound and tcp and " + BypassTcpSrcPortFilter + " and (" +
             "(tcp.Syn and tcp.Ack) or tcp.Rst or " +
             "(tcp.PayloadLength >= 11 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x02) or " +
             "(tcp.PayloadLength >= 7 and tcp.Payload[0] == 0x15 and tcp.Payload[1] == 0x03 and tcp.Payload[3] == 0x00 and tcp.Payload16[2] == 0x0202)))" +
            " or " +
            "(inbound and udp and udp.PayloadLength >= 17 and udp.PayloadLength <= 512 and " + NonGameUdpSrcPortFilter + " and (" +
             "(udp.PayloadLength == 74 and udp.Payload32[0] == 0x00020046) or " +
             "(udp.PayloadLength >= 20 and udp.PayloadLength <= 256 and udp.Payload[0] < 0x40 and udp.Payload32[1] == 0x2112A442) or " +
             "(udp.Payload16[0] == 0x16FE and (udp.Payload[2] == 0xFD or udp.Payload[2] == 0xFF))))" +
            " or " +
            "(outbound and ((ip and ip.TTL != 117 and " + PublicIpv4DstFilter + " and " + DoHIpv4ExcludeFilter + ") or (ipv6 and ipv6.HopLimit != 117 and " + PublicIpv6DstFilter + " and " + DoHIpv6ExcludeFilter + ")) and (" +
             "(tcp and (tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443) and (" +
              "(tcp.PayloadLength >= 11 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01) or " +
              "(tcp.PayloadLength >= 1 and tcp.PayloadLength <= 1460 and ((tcp.PayloadLength >= 6 and tcp.Payload16[0] == 0x1603 and tcp.Payload[5] != 0x02) or ((!tcp.Psh or tcp.PayloadLength <= 1459) and (tcp.Payload[0] < 0x14 or tcp.Payload[0] > 0x17 or tcp.Payload[1] != 0x03)))))) or " +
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
            "(inbound and (ip or ipv6) and tcp and ((tcp.Syn and tcp.Ack) or tcp.Rst or (tcp.PayloadLength >= 11 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x02) or (tcp.PayloadLength >= 7 and tcp.Payload[0] == 0x15 and tcp.Payload[1] == 0x03 and tcp.Payload[3] == 0x00 and tcp.Payload16[2] == 0x0202)) and " + BypassTcpSrcPortFilter + ") or " +
            "(inbound and (ip or ipv6) and udp and udp.PayloadLength >= 17 and udp.PayloadLength <= 512 and " + NonGameUdpSrcPortFilter + " and (" +
             "(udp.PayloadLength == 74 and udp.Payload32[0] == 0x00020046) or " +
             "(udp.PayloadLength >= 20 and udp.PayloadLength <= 256 and udp.Payload[0] < 0x40 and udp.Payload32[1] == 0x2112A442) or " +
             "(udp.Payload16[0] == 0x16FE and (udp.Payload[2] == 0xFD or udp.Payload[2] == 0xFF)))) or " +
            "(outbound and ((ip and ip.TTL != 117 and " + PublicIpv4DstFilter + " and " + DoHIpv4ExcludeFilter + ") or (ipv6 and ipv6.HopLimit != 117 and " + PublicIpv6DstFilter + " and " + DoHIpv6ExcludeFilter + ")) and (" +
             "(tcp and (tcp.DstPort == 443 or tcp.DstPort == 8443) and ((tcp.PayloadLength >= 11 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01) or (tcp.PayloadLength >= 1 and tcp.PayloadLength <= 1460 and ((tcp.PayloadLength >= 6 and tcp.Payload16[0] == 0x1603 and tcp.Payload[5] != 0x02) or ((!tcp.Psh or tcp.PayloadLength <= 1459) and (tcp.Payload[0] < 0x14 or tcp.Payload[0] > 0x17 or tcp.Payload[1] != 0x03)))))) or " +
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

        // Scoped idle template (never captures blanket OS-wide tcp.DstPort == 443; dynamic armed IPv4 terms are built in BuildHyperNatCaptureFilter).
        public const string HyperNatCaptureFilter =
            "!loopback and !impostor and !fragment and outbound and ip and tcp and (tcp.SrcPort == 10812 or (ip.TTL != 117 and tcp.DstPort == 443 and ip.DstAddr == 0.0.0.0))";

        private static readonly HashSet<uint> DnsResolverExcludeIPv4 = new HashSet<uint>
        {
            0x01010101u, // 1.1.1.1
            0x01000001u, // 1.0.0.1
            0x01010102u, // 1.1.1.2
            0x01010103u, // 1.1.1.3
            0x08080808u, // 8.8.8.8
            0x08080404u, // 8.8.4.4
            0x09090909u, // 9.9.9.9
            0x95707070u, // 149.112.112.112
            0x4D580808u, // 77.88.8.8
            0x4D580801u, // 77.88.8.1
            0x4D580858u, // 77.88.8.88
            0x4D580802u, // 77.88.8.2
            0x5E8C0E0Eu, // 94.140.14.14
            0x5E8C0F0Fu, // 94.140.15.15
            0x5E8C0E8Cu, // 94.140.14.140 (AdGuard Non-Filtering)
            0x5E8C0F8Du, // 94.140.15.141 (AdGuard Non-Filtering Backup)
            0x8D85B818u, // 141.133.184.24 (Comss)
            0x8D85B74Du, // 141.133.183.77 (Comss Backup)
            0x6810F8F9u, // 104.16.248.249 (Cloudflare DoH)
            0x6810F9F9u  // 104.16.249.249 (Cloudflare DoH)
        };

        public const int TelegramNatIdleEvictionMinutes = 45; // >= 30 min so idle Telegram chat sockets are NEVER evicted!
        public const int TelegramNatFinGraceSeconds = 15;     // Keep half-closed NAT entries alive 15s after FIN
        public const int HyperNatIdleEvictionMinutes = 45;
        public const int HyperNatFinGraceSeconds = 15;
        public const int MaxHyperArmedIpv4Entries = 512;
        public const int MaxHyperFilterIpv4Terms = 192; // Live-verified WinDivertHelperCompileFilter compiles <=224 cleanly (256 fails)
        public const int HyperArmedIpv4TtlMinutes = 30;
        /// <summary>
        /// System-DNS-First mode (default false): all A/AAAA DNS lookups go straight to the user's own OS/router DNS
        /// with zero proactive third-party DoH. Local empty HTTPS/SVCB stripping still blocks forced QUIC/ECH stalls,
        /// and passive rescue only fires if the ISP DNS actually returns NXDOMAIN/SERVFAIL/REFUSED, a sinkhole/bogon,
        /// empty-A NODATA (e.g. tr.rbxcdn.com), or times out (>800ms).
        /// </summary>
        /// <summary>
        /// v3.3.0 Universal Dual-Plane Default: Handle 4 Shadow-NAT (:10812) is ENABLED strictly in
        /// failure-driven lazy mode (EnableHyperDnsPreArm = false): Handle 4 stays CLOSED at startup (0% overhead)
        /// and healthy sites stay on 0ms Pure-L4 Handle 1. ONLY non-domestic IPv4 :443 hosts that actually fail
        /// Pure-L4 (silent ClientHello timeout, TLS Fatal Alert 0x32, or confirmed DPI RST) auto-arm into
        /// HyperDesyncReframer (:10812) for universal TLS record re-framing + 65-140ms multi-recipe hedging.
        /// </summary>
        public static volatile bool EnableHyperNatPlane = true;
        /// <summary>
        /// Eager DNS pre-arming into Handle 4 (disabled by default in v3.3.0 to eliminate Handle 4 rebuild storms
        /// and avoid routing healthy fast nodes through userspace NAT).
        /// </summary>
        public static volatile bool EnableHyperDnsPreArm = false;
        /// <summary>
        /// v3.0 Unified Pure-L4 Universal Protocol: Fake-URG/OOB markers (BadAck valid-sum + BadSum valid-ack,
        /// 0B Seq/Ack shift) + [0..1][1..5][5..sni+1][sni+1..sldMid][bulk@450B] in-order split on first attempt
        /// for all non-domestic, non-anti-cheat, non-game TLS ClientHellos (IPv4 + IPv6).
        /// </summary>
        public static volatile bool UseUniversalUrgOobProtocol = true;
        public static volatile bool UseProactiveDoh = false;
        /// <summary>
        /// v3.5.1 System-DNS-First + Passive NXDOMAIN-Only Rescue:
        /// UseProactiveDoh stays false (ALL normal queries go strictly to the user's own OS/router DNS).
        /// AllowThirdPartyDnsFallback fires ONLY when the ISP/router DNS actually returns NXDOMAIN/SERVFAIL/REFUSED
        /// or a sinkhole (live-verified: 192.168.0.1 returned Non-existent domain for www.youtube.com!).
        /// </summary>
        public static volatile bool AllowThirdPartyDnsFallback = true;
        internal const int HyperEscalateRetransmitThreshold = 1;
        internal const int HyperEscalateMinElapsedMs = 0;
        private const int MaxInboundNatTcpPayload = 1440;     // MTU-safe LSOv2 segmentation bound for inbound NAT injection
        internal const ulong KernelQueueLength = 16384;       // WinDivert 2.2.2 WINDIVERT_PARAM_QUEUE_LENGTH_MAX = 16384
        internal const ulong KernelQueueTimeMs = 250;
        internal const ulong KernelQueueSizeBytes = 8388608;  // 8 MB Main ring buffer (low kernel RAM & fast draining)
        internal const ulong HyperKernelQueueLength = 8192;
        internal const ulong HyperKernelQueueSizeBytes = 8388608; // 8 MB scoped HyperNAT ring buffer (absorbs 4K YouTube bursts)
        private const int MultiSegHelloExpirySeconds = 5;
        private const int AutoDpiLearnMinutes = 60;
        private const int HostStrategyTierTtlMinutes = 15;
        private const int AutoDpiRstWindowMs = 2500;
        private const int PendingDnsQueryMaxEntries = 2048;
        private const int PendingDnsTimeoutRescueMs = 800;
        public const int FwpErrorInUse = unchecked((int)0x8032000A);

        private sealed class TelegramNatEntry
        {
            public uint OrigSrcIp;
            public uint OrigDstIp;
            public ushort OrigDstPort;
            public long LastActivityTicks;
            public long FinSeenTicks;
        }

        private sealed class HyperNatEntry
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
            public uint EndSeq;
            public long ExpiresAtTicks;
            public bool PreemptiveContSent;
            public uint PreemptiveContEndSeq;
            public uint LastContSeq;
        }

        private struct PendingUnknownHello
        {
            public string Host;
            public string HostKey;
            public IpAddrKey DstIp;
            public uint LastSeq;
            public int TierUsed;
            public uint ContSeq;
            public uint Cont2Seq;
            public int ContTierUsed;
            public long SentTicks;
            public long FirstSentTicks;
            public long LastRetransmitCountedTicks;
            public int RetransmitCount;
            public int Seg1RtoCount;
            public int Seg2RtoCount;
            public long LastSeg1RtoTicks;
            public long LastSeg2RtoTicks;
            public KernelTlsStrategy StrategyUsed;
            public KernelTlsStrategy ContStrategyUsed;
            public bool HasContStrategy;
            public bool IsUnescalatedGame;
            public bool RotatedOnce;
            public bool TimeoutEscalated;
            public bool UsedUrgOob;
        }

        private sealed class BlackholedGgcEntry
        {
            public long ExpiresAtTicks;
            public long NextProbeTicks;
            public long ProbeStartedTicks;
        }

        private struct EstablishedTlsFlow
        {
            public string Host;
            public IpAddrKey DstIp;
            public KernelTlsStrategy StrategyUsed;
            public long EstablishedTicks;
            public bool UsedUrgOob;
        }

        private struct HostTierEntry
        {
            public int Tier;
            public long ExpiresAtTicks;
        }

        private IntPtr _handle = IntPtr.Zero;
        private IntPtr _tgHandle = IntPtr.Zero;
        private IntPtr _dnsHandle = IntPtr.Zero;
        private IntPtr _hyperNatHandle = IntPtr.Zero;
        private Thread _workerThread;
        private Thread _tgThread;
        private Thread _dnsThread;
        private Thread _hyperThread;
        private Thread _supervisorThread;
        private volatile bool _running;
        private volatile bool _fatalWorkerExit;
        private volatile bool _workerNeedsSelfHeal;
        private long _mainProcStartTicks;
        private long _tgProcStartTicks;
        private long _dnsProcStartTicks;
        private long _hyperProcStartTicks;
        private long _mainHeartbeatTicks;
        private long _tgHeartbeatTicks;
        private long _dnsHeartbeatTicks;
        private long _hyperHeartbeatTicks;
        private int _antiCheatHandoffNotified;
        internal const int WatchdogStallThresholdMs = 4500;
        public event Action<string> OnAntiCheatHandoffRequired;
        private volatile bool _weLoadedWinDivert;
        private volatile KernelBypassMode _mode = KernelBypassMode.Standard;
        private volatile bool _dnsInterceptEnabled = true;
        private volatile bool _telegramNatEnabled = true;
        private string _activeNativeDir;
        private long _selfHealCount;
        private static long _globalSelfHealCount;
        private int _selfHealInFlight;
        private long _lastSelfHealTicks;
        private int _consecutiveSelfHealFails;

        private readonly TelegramTransparentBridge _tgBridge = new TelegramTransparentBridge();
        private readonly HyperDesyncReframer _hyperReframer;
        private readonly object _hyperHandleLock = new object();
        private readonly AutoResetEvent _hyperRebuildEvent = new AutoResetEvent(false);
        private readonly ConcurrentQueue<IntPtr> _orphanedHyperHandles = new ConcurrentQueue<IntPtr>();
        private Thread _hyperRebuildThread;
        private volatile int _hyperHandleRebuilding;
        private volatile string _activeHyperFilterKey = "";
        private volatile HashSet<uint> _activeHyperFilterIps = new HashSet<uint>();
        private volatile int _activeHyperPort;
        private readonly byte[] _dnsScratchTcpRst = new byte[128];
        private int _ggcEventSubscribed;
        private readonly object _dnsSendLock = new object();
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
        private readonly byte[] _mainPassBuf = new byte[65536];
        private readonly byte[] _mainPassFallbackScratch = new byte[65536];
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
            _synAckAliveIps.Clear();
            _recentUnknownHellos.Clear();
            _establishedTlsFlows.Clear();
            _lastClientHelloSeqByFlow.Clear();
            _multiSegHelloEnds.Clear();
            _pendingGameDnsQueries.Clear();
            _recentRstHostWindows.Clear();
            _voiceFlowStates.Clear();
            _gameUdpHandshakeStates.Clear();
            if (_hyperReframer != null)
            {
                _hyperReframer.ClearRecipeCache();
            }
            Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
            Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
            Interlocked.Increment(ref _vpnResumeFlushCountForTest);

            bool runningNow = _running;
            // Clear internal DoH caches without mid-session OS DNS cache flush (zero DNS flapping)
            try { DohResolver.ClearCachesAndFlushOsDns(false); } catch { }
            if (runningNow)
            {
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try { DohResolver.SeedIpv6ConnectivityFast(); } catch { }
                    if (UseProactiveDoh)
                    {
                        try { DohResolver.StartBackgroundPreWarm(); } catch { }
                    }
                    try { NetworkAccelerator.RefreshActiveMtu(); } catch { }
                    try { TelegramWssFront.OnNetworkChanged(); } catch { }
                });
            }

            if (!string.IsNullOrEmpty(prevName))
            {
                Log("VPN (" + prevName + ") отключён — кэши DoH и маршруты обновлены, DPI-обход возобновлён (<350мс).");
            }
            else
            {
                Log("VPN отключён — кэши DoH и маршруты обновлены, DPI-обход возобновлён (<350мс).");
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
                FlushPendingLogsAndStopTimer();
            }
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
            _pendingGameDnsQueries[59001UL] = new PendingGameDnsQuery { SentTicks = staleTicks };
            _recentUnknownHellos[99004] = new PendingUnknownHello { SentTicks = staleTicks };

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
            dnsAfter = _pendingGameDnsQueries.Count;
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

        private sealed class PendingGameDnsQuery
        {
            public byte[] OrigQueryPacket;
            public byte[] QuerySlice;
            public ParsedPacket OrigQueryParsed;
            public WinDivertAddress Addr;
            public string Qname;
            public ushort Qtype;
            public long SentTicks;
            public bool IsDohFallback;
        }

        internal enum DnsQueryAction
        {
            Passthrough = 0,
            StripEmptyNoError = 1,
            ResolveViaDoh = 2,
            PassthroughAndTrackGameRescue = 3,
            ReturnNxDomain = 4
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
        private readonly IpLruTable<long> _discordVoiceIps = new IpLruTable<long>(2048);
        private readonly IpLruTable<long> _antiCheatIps = new IpLruTable<long>(512);
        private readonly IpLruTable<long> _domesticOrGameIps = new IpLruTable<long>(1024);
        private readonly IpLruTable<long> _autoLearnedBlockedIps = new IpLruTable<long>(1024);
        private readonly ConcurrentDictionary<string, long> _autoLearnedBlockedHosts = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly IpLruTable<long> _urgOobBypassedIps = new IpLruTable<long>(512);
        private readonly ConcurrentDictionary<string, long> _urgOobBypassedHosts = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        internal const int UrgOobFallbackCooldownMinutes = 15;
        private readonly ConcurrentDictionary<string, HostTierEntry> _hostStrategyTiers = new ConcurrentDictionary<string, HostTierEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<ulong, PendingUnknownHello> _recentUnknownHellos = new ConcurrentDictionary<ulong, PendingUnknownHello>();
        private readonly ConcurrentDictionary<ulong, EstablishedTlsFlow> _establishedTlsFlows = new ConcurrentDictionary<ulong, EstablishedTlsFlow>();
        private Timer _dnsTimeoutTimer;
        private int _dnsTimeoutTimerArmed;
        private readonly object _dnsTimeoutTimerLock = new object();
        private struct LastHelloSeqEntry
        {
            public uint Seq;
            public long SeenTicks;
        }
        private readonly ConcurrentDictionary<ulong, LastHelloSeqEntry> _lastClientHelloSeqByFlow = new ConcurrentDictionary<ulong, LastHelloSeqEntry>();
        private readonly ConcurrentDictionary<ulong, MultiSegHelloState> _multiSegHelloEnds = new ConcurrentDictionary<ulong, MultiSegHelloState>();
        private readonly ConcurrentDictionary<ulong, VoiceFlowState> _voiceFlowStates = new ConcurrentDictionary<ulong, VoiceFlowState>();
        private readonly ConcurrentDictionary<ulong, GameUdpFlowState> _gameUdpHandshakeStates = new ConcurrentDictionary<ulong, GameUdpFlowState>();
        private readonly ConcurrentDictionary<ulong, PendingGameDnsQuery> _pendingGameDnsQueries = new ConcurrentDictionary<ulong, PendingGameDnsQuery>();

        internal static ulong BuildPendingDnsKey(ushort txId, ushort clientPort, bool isIPv6)
        {
            return ((ulong)(isIPv6 ? 1u : 0u) << 32) | ((ulong)clientPort << 16) | txId;
        }
        private readonly ConcurrentDictionary<string, long> _rescuedGameDnsHosts = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<IpAddrKey, BlackholedGgcEntry> _blackholedGgcIps = new ConcurrentDictionary<IpAddrKey, BlackholedGgcEntry>();
        internal const int BlackholedGgcRetransmitThreshold = 3;
        internal const int BlackholedGgcMinElapsedMs = 1800;
        internal const int BlackholedGeneralRetransmitThreshold = 3;
        internal const int BlackholedGeneralMinElapsedMs = 1500;
        private static readonly long BlackholedGgcTtlTicks = TimeSpan.FromMinutes(3).Ticks;
        private static readonly long BlackholedGgcReprobeTicks = TimeSpan.FromSeconds(45).Ticks;
        private static readonly long BlackholedGgcMinElapsedTicks = TimeSpan.FromMilliseconds(BlackholedGgcMinElapsedMs).Ticks;
        private static readonly long BlackholedGeneralMinElapsedTicks = TimeSpan.FromMilliseconds(BlackholedGeneralMinElapsedMs).Ticks;
        private static readonly long RetransmitEpochDedupTicks = TimeSpan.FromMilliseconds(250).Ticks;
        private static readonly long RetransmitSegDedupTicks = TimeSpan.FromMilliseconds(400).Ticks;
        private static readonly long HyperEscalateMinElapsedTicks = TimeSpan.FromMilliseconds(HyperEscalateMinElapsedMs).Ticks;
        private static readonly long BlackholedProbeInFlightLeaseTicks = TimeSpan.FromSeconds(4).Ticks;
        private static int _initialColdDnsFlushDone;
        private readonly byte[] _mainScratchRst = new byte[128];
        private long _blackholedGgcFastFailsCount;
        private long _deadGgcDnsRewritesCount;
        private long _failedInboundInjections;
        private long _lastFailedInboundLogTicks;
        private long _lsoBatchFallbackCount;
        private long _tlsFatalAlertsObserved;
        private int _lastFastFailRstLenForTest;
        internal Func<long> UtcNowTicksOverrideForTest;
        public long BlackholedGgcFastFailsCount { get { return Interlocked.Read(ref _blackholedGgcFastFailsCount); } }
        public long DeadGgcDnsRewritesCount { get { return Interlocked.Read(ref _deadGgcDnsRewritesCount); } }
        public long FailedInboundInjectionsCount { get { return Interlocked.Read(ref _failedInboundInjections); } }
        internal long LsoBatchFallbackCountForTest { get { return Interlocked.Read(ref _lsoBatchFallbackCount); } }
        internal long TlsFatalAlertsObservedForTest { get { return Interlocked.Read(ref _tlsFatalAlertsObserved); } }
        internal int LastFastFailRstLenForTest { get { return Volatile.Read(ref _lastFastFailRstLenForTest); } }
        public long HyperDesyncWinsCount { get { return _hyperReframer != null ? _hyperReframer.TotalWinsCount : 0L; } }
        public long HyperDesyncHedgeWinsCount { get { return _hyperReframer != null ? _hyperReframer.TotalHedgeWinsCount : 0L; } }
        public long HyperDesyncSiblingWinsCount { get { return _hyperReframer != null ? _hyperReframer.TotalSiblingWinsCount : 0L; } }
        public int HyperArmedIpv4Count { get { return _hyperArmedIpv4s.Count; } }
        public bool IsHyperDesyncActive { get { return _running && _hyperReframer != null && _hyperReframer.IsRunning && _hyperNatHandle != IntPtr.Zero && _hyperNatHandle != WinDivertNative.InvalidHandleValue; } }
        public int HyperReframerPort { get { return _hyperReframer != null ? _hyperReframer.Port : HyperDesyncReframer.DefaultPort; } }
        internal bool IsBlackholedGgcIpForTest(uint ipv4HostOrder)
        {
            BlackholedGgcEntry e;
            return _blackholedGgcIps.TryGetValue(IpAddrKey.FromIPv4(ipv4HostOrder), out e) && e != null && CurrentUtcTicks() < e.ExpiresAtTicks;
        }
        internal void MarkSynAliveForTest(uint ipv4HostOrder, long nowTicks)
        {
            if (ipv4HostOrder == 0u) return;
            long ts = nowTicks > 0 ? nowTicks : CurrentUtcTicks();
            _synAckAliveIps.Put(IpAddrKey.FromIPv4(ipv4HostOrder), ts + TimeSpan.FromMinutes(30).Ticks, ts);
        }
        private bool IsSynAliveIp(IpAddrKey key, long nowTicks)
        {
            if (_synAckAliveIps.Count == 0) return false;
            long exp;
            long ignoredTs;
            return _synAckAliveIps.TryGet(key, out exp, out ignoredTs) && exp > nowTicks;
        }
        private long CurrentUtcTicks()
        {
            Func<long> hook = UtcNowTicksOverrideForTest;
            return hook != null ? hook() : DateTime.UtcNow.Ticks;
        }
        private readonly ConcurrentDictionary<ushort, TelegramNatEntry> _telegramNatTable = new ConcurrentDictionary<ushort, TelegramNatEntry>();
        private readonly ConcurrentDictionary<ushort, HyperNatEntry> _hyperNatTable = new ConcurrentDictionary<ushort, HyperNatEntry>();
        private readonly ConcurrentDictionary<uint, long> _hyperArmedIpv4s = new ConcurrentDictionary<uint, long>();
        private readonly IpLruTable<long> _synAckAliveIps = new IpLruTable<long>(4096);
        private readonly ConcurrentStack<byte[]> _dnsPacketPool = new ConcurrentStack<byte[]>();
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

        private readonly ThreadBufferPool _tgPool = new ThreadBufferPool(64, 2048);
        private readonly byte[] _tgBatchBuf = new byte[131072];
        private readonly WinDivertAddress[] _tgBatchAddrs = new WinDivertAddress[64];
        private readonly byte[] _tgScratchRst = new byte[128];
        private readonly byte[] _tgScratchIcmp6 = new byte[256];

        private readonly ThreadBufferPool _hyperPool = new ThreadBufferPool(64, 2048);
        private readonly byte[] _hyperBatchBuf = new byte[131072];
        private readonly WinDivertAddress[] _hyperBatchAddrs = new WinDivertAddress[64];

        private readonly byte[] _dnsScratchReply = new byte[4096];
        private readonly byte[] _dnsRecvBatchBuf = new byte[65536];
        private readonly WinDivertAddress[] _dnsRecvBatchAddrs = new WinDivertAddress[32];
        [ThreadStatic] private static uint[] _tsDnsIpv4;
        [ThreadStatic] private static ulong[] _tsDnsIpv6Hi;
        [ThreadStatic] private static ulong[] _tsDnsIpv6Lo;
        private int _pendingDnsTasks;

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

        public static bool IsExcludedDoHIpv4(uint ipHostOrder) => DnsResolverExcludeIPv4.Contains(ipHostOrder);

        public static bool IsExcludedDoHIpv6(ulong hi, ulong lo)
        {
            // 2606:4700:4700::1111, ::1001, ::1112, ::1113
            if (hi == 0x2606470047000000UL &&
                (lo == 0x1111UL || lo == 0x1001UL || lo == 0x1112UL || lo == 0x1113UL)) return true;
            // 2001:4860:4860::8888 & 2001:4860:4860::8844
            if (hi == 0x2001486048600000UL && (lo == 0x8888UL || lo == 0x8844UL)) return true;
            // 2620:fe::fe & 2620:fe::9
            if (hi == 0x262000FE00000000UL && (lo == 0xFEUL || lo == 0x9UL)) return true;
            // 2a02:6b8::feed:0ff & 2a02:6b8:0:1::feed:0ff (Yandex DoT)
            if ((hi == 0x2A0206B800000000UL || hi == 0x2A0206B800000001UL) && lo == 0xFEED00FFUL) return true;
            // 2a10:50c0::ad1:ff, ::ad2:ff, ::1:ff, ::2:ff (AdGuard Filtering & Non-Filtering IPv6)
            if (hi == 0x2A1050C000000000UL &&
                (lo == 0x0AD100FFUL || lo == 0x0AD200FFUL || lo == 0x000100FFUL || lo == 0x000200FFUL)) return true;
            return false;
        }

        public bool IsRunning => _running;
        public KernelBypassMode Mode
        {
            get => _mode;
            set => _mode = value;
        }
        public bool DnsInterceptEnabled
        {
            get => _dnsInterceptEnabled;
            set => _dnsInterceptEnabled = value;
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
            _hyperReframer = new HyperDesyncReframer(LookupHyperOrigDstIpv4);
            _hyperReframer.OnLogEvent += delegate(string msg)
            {
                Action<string> handler = OnLogEvent;
                if (handler != null)
                {
                    try { handler(msg); } catch { }
                }
            };
        }

        public int TelegramBridgePort => _tgBridge.Port;

        public static string BuildTelegramCaptureFilter(int bridgePort)
        {
            if (bridgePort <= 0 || bridgePort == TelegramTransparentBridge.DefaultTransparentPort)
            {
                return TelegramCaptureFilter;
            }
            return TelegramCaptureFilter.Replace("tcp.SrcPort == 10810", "tcp.SrcPort == " + bridgePort);
        }

        public static string BuildHyperNatCaptureFilter(int reframerPort)
        {
            return BuildHyperNatCaptureFilter(reframerPort, null);
        }

        public static string BuildHyperNatCaptureFilter(int reframerPort, IList<uint> armedIpv4s)
        {
            int port = reframerPort > 0 ? reframerPort : HyperDesyncReframer.DefaultPort;
            if (armedIpv4s == null || armedIpv4s.Count == 0)
            {
                return port == HyperDesyncReframer.DefaultPort
                    ? HyperNatCaptureFilter
                    : HyperNatCaptureFilter.Replace("tcp.SrcPort == 10812", "tcp.SrcPort == " + port);
            }

            var sb = new System.Text.StringBuilder(128 + armedIpv4s.Count * 36);
            sb.Append("!loopback and !impostor and !fragment and outbound and ip and tcp and (tcp.SrcPort == ");
            sb.Append(port);
            sb.Append(" or (ip.TTL != 117 and tcp.DstPort == 443 and (");
            for (int i = 0; i < armedIpv4s.Count; i++)
            {
                if (i > 0) sb.Append(" or ");
                sb.Append("ip.DstAddr == ");
                sb.Append(PacketDesyncCodec.FormatIPv4(armedIpv4s[i]));
            }
            sb.Append(")))");
            return sb.ToString();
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
            if (!CompileSingleFilter(HyperNatCaptureFilter, "HyperNatFilter", out error))
                return false;
            if (!CompileSingleFilter(DnsCaptureFilter, "DnsFilter", out error))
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

            // Pre-flight check: do NOT attempt WinDivertOpen (which would load WinDivert64.sys and fail with FWP_E_IN_USE)
            // when an active game anti-cheat (EasyAntiCheat_EOSSys / EasyAntiCheatSys / vgk) is currently blocking WFP callouts.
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
                int minWorkers = Math.Max(64, Environment.ProcessorCount * 4);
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
            if (UseProactiveDoh)
            {
                try { DohResolver.StartBackgroundPreWarm(); } catch { }
            }

            bool tgBridgeOk = _tgBridge.Start(TelegramTransparentBridge.DefaultTransparentPort);
            int activeTgPort = _tgBridge.Port;
            if (tgBridgeOk)
            {
                EnsureTelegramBridgeFirewallRule(activeTgPort);
            }

            bool hyperOk = false;
            int activeHyperPort = 0;
            if (EnableHyperNatPlane)
            {
                hyperOk = _hyperReframer.Start(HyperDesyncReframer.DefaultPort);
                activeHyperPort = _hyperReframer.Port;
                if (hyperOk)
                {
                    EnsureHyperDesyncFirewallRule(activeHyperPort);
                }
            }

            // Open Handle 4 lazily inside ArmHyperDesyncIpv4 so Clean ISP / non-armed :443 traffic pays zero capture overhead.
            IntPtr hData, hTg, hDns, hHyper;
            if (!TryOpenWinDivertHandles(activeTgPort, 0, runningAfterRepair,
                out hData, out hTg, out hDns, out hHyper, out error))
            {
                _hyperReframer.Stop();
                _tgBridge.Stop();
                return false;
            }

            _activeHyperPort = hyperOk ? activeHyperPort : 0;

            ConfigureHandleQueues(hData, KernelQueueLength, KernelQueueTimeMs, KernelQueueSizeBytes);
            ConfigureHandleQueues(hTg, 4096, KernelQueueTimeMs, 4194304);
            ConfigureHandleQueues(hDns, 4096, KernelQueueTimeMs, 4194304);

            _weLoadedWinDivert = !wasServiceRunningBefore;
            _fatalWorkerExit = false;
            _workerNeedsSelfHeal = false;
            _consecutiveSelfHealFails = 0;
            _activeHyperFilterKey = "";
            _activeHyperFilterIps = new HashSet<uint>();
            Volatile.Write(ref _hyperHandleRebuilding, 0);
            Interlocked.Exchange(ref _mainProcStartTicks, 0);
            Interlocked.Exchange(ref _tgProcStartTicks, 0);
            Interlocked.Exchange(ref _dnsProcStartTicks, 0);
            Interlocked.Exchange(ref _hyperProcStartTicks, 0);
            Interlocked.Exchange(ref _antiCheatHandoffNotified, 0);
            _mode = mode;
            _handle = hData;
            _tgHandle = hTg;
            _dnsHandle = hDns;
            _hyperNatHandle = hHyper;
            Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
            Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
            NetworkAccelerator.RefreshActiveMtu();
            NetworkAccelerator.InvalidateVpnCache();
            RefreshVpnSymbiosisIfNeeded(true);
            PolymorphicStealthCodec.WarmPrebuiltRingsAsync();
            _lastNetworkFingerprint = DohResolver.GetActiveNetworkFingerprint();
            _lastStableIpv4GatewayKey = BuildStableIpv4GatewayKey();
            GameBypassAutoTriggered = IspGameThrottlingDetected;
            _running = true;
            if (EnableHyperNatPlane)
            {
                _hyperRebuildThread = new Thread(HyperNatRebuildLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.BelowNormal,
                    Name = "NetPulse-HyperNAT-Rebuilder"
                };
                _hyperRebuildThread.Start();
                if (EnableHyperDnsPreArm)
                {
                    SubscribeGgcPreArmEvent();
                    SeedHyperArmedGgcIpsFromDohCache();
                }
            }
            else
            {
                _hyperRebuildThread = null;
            }
            if (Interlocked.CompareExchange(ref _instanceCountedRunning, 1, 0) == 0)
            {
                Interlocked.Increment(ref _activeInstanceCount);
            }
            SubscribeNetworkEvents();
            try { _reaperTimer?.Dispose(); } catch { }
            _reaperTimer = new Timer(_ => RunBackgroundReaper(), null, 30000, 30000);
            StartBackgroundGameIspProbe(msg =>
            {
                GameBypassAutoTriggered = true;
                Log(msg);
            });

            StartOrRestartWorkers();

            _supervisorThread = new Thread(SupervisorLoop)
            {
                IsBackground = true,
                Priority = ThreadPriority.Normal,
                Name = "NetPulse-WinDivert-Supervisor"
            };
            _supervisorThread.Start();

            if (Interlocked.CompareExchange(ref _initialColdDnsFlushDone, 1, 0) == 0)
            {
                ThreadPool.QueueUserWorkItem(_ => DohResolver.FlushWindowsDnsCache());
            }

            Log("WinDivert64 v" + NetPulseBuild.ShortVersion + " активен (" +
                (hyperOk ? ("Unified L4 0ms + On-Demand HyperDesync :" + activeHyperPort) : (UseUniversalUrgOobProtocol ? "Unified Pure-L4 0ms · Fake-URG/OOB" : "Pure-L4 0ms")) +
                " · Авто-DPI · PQ-Safe · QUIC-VN · " +
                (UseProactiveDoh ? "DoH" : "DNS=Системный") + " · TG WSS :" +
                (tgBridgeOk ? activeTgPort.ToString() : "off") + ")");
            return true;
        }

        private bool TryOpenWinDivertHandles(int activeTgPort, int activeHyperPort, bool runningAfterRepair,
            out IntPtr hData, out IntPtr hTg, out IntPtr hDns, out IntPtr hHyper, out string error)
        {
            hData = IntPtr.Zero;
            hTg = IntPtr.Zero;
            hDns = IntPtr.Zero;
            hHyper = IntPtr.Zero;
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

                // If WinDivertOpen loaded WinDivert64.sys before failing in WFP init, stop/clean it immediately
                // so we NEVER leak an orphaned RUNNING WinDivert64.sys driver!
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

                if ((hData == IntPtr.Zero || hData == WinDivertNative.InvalidHandleValue) && openErr == 87) // ERROR_INVALID_PARAMETER — retry compact filter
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

            string activeTgFilter = BuildTelegramCaptureFilter(activeTgPort);
            hTg = WinDivertNative.WinDivertOpen(activeTgFilter, (int)WinDivertLayer.Network, 5, 0);
            if (hTg == IntPtr.Zero || hTg == WinDivertNative.InvalidHandleValue)
            {
                int tgErr = Marshal.GetLastWin32Error();
                CloseHandle(hData);
                hData = IntPtr.Zero;
                hTg = IntPtr.Zero;
                if (!runningAfterRepair && IsServiceRunning("WinDivert"))
                {
                    TryStopDeleteAndWaitService("WinDivert");
                }
                error = "WinDivertOpen (TelegramNAT) error " + tgErr + " (" + DescribeWin32Error(tgErr) + ")";
                return false;
            }

            hDns = WinDivertNative.WinDivertOpen(DnsCaptureFilter, (int)WinDivertLayer.Network, -10, 0);
            if (hDns == IntPtr.Zero || hDns == WinDivertNative.InvalidHandleValue)
            {
                int dnsErr = Marshal.GetLastWin32Error();
                CloseHandle(hTg);
                CloseHandle(hData);
                hData = IntPtr.Zero;
                hTg = IntPtr.Zero;
                hDns = IntPtr.Zero;
                if (!runningAfterRepair && IsServiceRunning("WinDivert"))
                {
                    TryStopDeleteAndWaitService("WinDivert");
                }
                error = "WinDivertOpen (DNS) error " + dnsErr + " (" + DescribeWin32Error(dnsErr) + ")";
                return false;
            }

            if (activeHyperPort > 0)
            {
                List<uint> scopedIps = SnapshotDesiredHyperFilterIps(CurrentUtcTicks());
                if (scopedIps.Count > 0)
                {
                    string activeHyperFilter;
                    List<uint> compiledIps;
                    if (TryBuildCompilableHyperFilter(activeHyperPort, scopedIps, out activeHyperFilter, out compiledIps))
                    {
                        hHyper = WinDivertNative.WinDivertOpen(activeHyperFilter, (int)WinDivertLayer.Network, 9, 0);
                        if (hHyper == IntPtr.Zero || hHyper == WinDivertNative.InvalidHandleValue)
                        {
                            int hyperErr = Marshal.GetLastWin32Error();
                            Program.AppendStartupLog("WinDivertOpen (HyperNAT) failed: win32=" + hyperErr + " (" + DescribeWin32Error(hyperErr) + ")");
                            hHyper = IntPtr.Zero;
                        }
                        else
                        {
                            _activeHyperFilterKey = BuildHyperFilterKey(activeHyperPort, compiledIps);
                            _activeHyperFilterIps = new HashSet<uint>(compiledIps);
                        }
                    }
                }
            }

            return true;
        }

        private void StartOrRestartWorkers()
        {
            if (_workerThread == null || !_workerThread.IsAlive)
            {
                _workerThread = new Thread(PacketCaptureLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.AboveNormal,
                    Name = "NetPulse-WinDivert-Data"
                };
                _workerThread.Start();
            }

            if (_tgThread == null || !_tgThread.IsAlive)
            {
                _tgThread = new Thread(TelegramCaptureLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.AboveNormal,
                    Name = "NetPulse-WinDivert-TG"
                };
                _tgThread.Start();
            }

            if (_dnsThread == null || !_dnsThread.IsAlive)
            {
                _dnsThread = new Thread(DnsCaptureLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.AboveNormal,
                    Name = "NetPulse-WinDivert-DNS"
                };
                _dnsThread.Start();
            }

            if ((_hyperThread == null || !_hyperThread.IsAlive) &&
                _hyperNatHandle != IntPtr.Zero && _hyperNatHandle != WinDivertNative.InvalidHandleValue)
            {
                StartOrRestartHyperWorker();
            }
        }

        private void StartOrRestartHyperWorker()
        {
            if ((_hyperThread == null || !_hyperThread.IsAlive) &&
                _hyperNatHandle != IntPtr.Zero && _hyperNatHandle != WinDivertNative.InvalidHandleValue)
            {
                IntPtr curH = _hyperNatHandle;
                _hyperThread = new Thread(delegate() { HyperNatCaptureLoop(curH); });
                _hyperThread.IsBackground = true;
                _hyperThread.Priority = ThreadPriority.AboveNormal;
                _hyperThread.Name = "NetPulse-WinDivert-HyperNAT";
                _hyperThread.Start();
            }
        }

        private void ScheduleHyperNatFilterRebuild()
        {
            if (!_running || _activeHyperPort <= 0) return;
            try { _hyperRebuildEvent.Set(); } catch { }
        }

        private void EnsureHyperNatHandleStarted()
        {
            // Never call WinDivertOpen inline on hot packet/DNS capture loops; defer to debounced background worker.
            ScheduleHyperNatFilterRebuild();
        }

        private List<uint> SnapshotDesiredHyperFilterIps(long nowTicks)
        {
            var seen = new HashSet<uint>();
            var ordered = new List<uint>(MaxHyperFilterIpv4Terms);

            // Priority 1: every active Shadow-NATted flow IP stays in BPF so existing sockets never orphan.
            if (!_hyperNatTable.IsEmpty)
            {
                foreach (KeyValuePair<ushort, HyperNatEntry> kv in _hyperNatTable)
                {
                    HyperNatEntry e = kv.Value;
                    if (e != null && e.OrigDstIp != 0u && seen.Add(e.OrigDstIp))
                    {
                        ordered.Add(e.OrigDstIp);
                        if (ordered.Count >= MaxHyperFilterIpv4Terms) return ordered;
                    }
                }
            }

            // Priority 2: most-recently-armed IPv4s (descending expiry).
            if (!_hyperArmedIpv4s.IsEmpty)
            {
                var candidates = new List<KeyValuePair<uint, long>>(_hyperArmedIpv4s.Count);
                foreach (KeyValuePair<uint, long> kv in _hyperArmedIpv4s)
                {
                    if (kv.Key != 0u && kv.Value > nowTicks && !seen.Contains(kv.Key))
                    {
                        candidates.Add(kv);
                    }
                }
                if (candidates.Count > 1)
                {
                    candidates.Sort((a, b) => b.Value.CompareTo(a.Value));
                }
                for (int i = 0; i < candidates.Count && ordered.Count < MaxHyperFilterIpv4Terms; i++)
                {
                    uint ip = candidates[i].Key;
                    if (seen.Add(ip)) ordered.Add(ip);
                }
            }

            return ordered;
        }

        private static string BuildHyperFilterKey(int port, List<uint> ips)
        {
            if (ips == null || ips.Count == 0) return "";
            var sorted = new List<uint>(ips);
            sorted.Sort();
            var sb = new System.Text.StringBuilder(16 + sorted.Count * 9);
            sb.Append(port);
            sb.Append('|');
            for (int i = 0; i < sorted.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(sorted[i].ToString("X8"));
            }
            return sb.ToString();
        }

        private static bool TryBuildCompilableHyperFilter(
            int port, List<uint> desiredIps, out string compiledFilter, out List<uint> compiledIps)
        {
            compiledFilter = null;
            compiledIps = null;
            if (desiredIps == null || desiredIps.Count == 0) return false;

            int count = desiredIps.Count;
            while (count >= 1)
            {
                var subset = count == desiredIps.Count ? desiredIps : desiredIps.GetRange(0, count);
                string candidate = BuildHyperNatCaptureFilter(port, subset);
                string compileErr;
                if (CompileSingleFilter(candidate, "HyperNatDynamicFilter", out compileErr))
                {
                    compiledFilter = candidate;
                    compiledIps = subset;
                    return true;
                }
                if (count == 1)
                {
                    Program.AppendStartupLog("HyperNat dynamic BPF compile failed even for 1 IP: " + compileErr);
                    return false;
                }
                count = Math.Max(1, count / 2);
            }
            return false;
        }

        private void HyperNatRebuildLoop()
        {
            while (_running)
            {
                try
                {
                    bool signaled = _hyperRebuildEvent.WaitOne(15000);
                    if (!_running) break;

                    if (signaled)
                    {
                        // Debounce burst arming briefly (10ms) so newly resolved Shorts rr* IPs are armed before first SYN.
                        Thread.Sleep(10);
                        if (!_running) break;
                    }
                    else
                    {
                        IntPtr curH = _hyperNatHandle;
                        if (curH == IntPtr.Zero || curH == WinDivertNative.InvalidHandleValue)
                            continue;
                        if (!_hyperArmedIpv4s.IsEmpty || !_hyperNatTable.IsEmpty)
                            continue;
                    }

                    RebuildHyperNatHandleNow();
                }
                catch
                {
                    if (!_running) break;
                    try { Thread.Sleep(250); } catch { }
                }
            }
        }

        private void RebuildHyperNatHandleNow()
        {
            lock (_hyperHandleLock)
            {
                int port = _activeHyperPort;
                if (!_running || port <= 0 || _hyperReframer == null || !_hyperReframer.IsRunning)
                    return;

                long nowTicks = CurrentUtcTicks();
                PruneHyperArmedIpv4s(nowTicks);
                List<uint> desiredIps = SnapshotDesiredHyperFilterIps(nowTicks);
                if (desiredIps.Count == 0)
                {
                    IntPtr closeH = _hyperNatHandle;
                    if (closeH != IntPtr.Zero && closeH != WinDivertNative.InvalidHandleValue)
                    {
                        Thread oldT = _hyperThread;
                        Volatile.Write(ref _hyperHandleRebuilding, 1);
                        try
                        {
                            Interlocked.Exchange(ref _hyperNatHandle, IntPtr.Zero);
                            Interlocked.Exchange(ref _hyperProcStartTicks, 0);
                            _activeHyperFilterKey = "";
                            _activeHyperFilterIps = new HashSet<uint>();
                            ShutdownHandle(closeH);
                            if (oldT != null && oldT.IsAlive) { try { oldT.Join(1500); } catch { } }
                            if (oldT == null || !oldT.IsAlive) CloseHandle(closeH);
                            else _orphanedHyperHandles.Enqueue(closeH);
                            _hyperThread = null;
                        }
                        finally
                        {
                            Volatile.Write(ref _hyperHandleRebuilding, 0);
                        }
                    }
                    return;
                }

                string desiredKey = BuildHyperFilterKey(port, desiredIps);
                IntPtr existing = _hyperNatHandle;
                if (existing != IntPtr.Zero && existing != WinDivertNative.InvalidHandleValue &&
                    string.Equals(desiredKey, _activeHyperFilterKey, StringComparison.Ordinal))
                {
                    return;
                }

                string filter;
                List<uint> compiledIps;
                if (!TryBuildCompilableHyperFilter(port, desiredIps, out filter, out compiledIps))
                    return;

                string compiledKey = BuildHyperFilterKey(port, compiledIps);
                if (existing != IntPtr.Zero && existing != WinDivertNative.InvalidHandleValue &&
                    string.Equals(compiledKey, _activeHyperFilterKey, StringComparison.Ordinal))
                {
                    return;
                }

                IntPtr newH = WinDivertNative.WinDivertOpen(filter, (int)WinDivertLayer.Network, 9, 0);
                if (newH == IntPtr.Zero || newH == WinDivertNative.InvalidHandleValue)
                {
                    int hyperErr = Marshal.GetLastWin32Error();
                    Program.AppendStartupLog("WinDivertOpen (HyperNAT async rebuild) failed: win32=" + hyperErr + " (" + DescribeWin32Error(hyperErr) + ")");
                    return;
                }

                ConfigureHandleQueues(newH, HyperKernelQueueLength, KernelQueueTimeMs, HyperKernelQueueSizeBytes);

                Thread oldThread = _hyperThread;
                Volatile.Write(ref _hyperHandleRebuilding, 1);
                try
                {
                    IntPtr oldH = Interlocked.Exchange(ref _hyperNatHandle, newH);
                    Interlocked.Exchange(ref _hyperProcStartTicks, 0);
                    _activeHyperFilterKey = compiledKey;
                    _activeHyperFilterIps = new HashSet<uint>(compiledIps);

                    // Start the new capture worker IMMEDIATELY so packets arriving on newH (Priority 9) never sit stalled
                    // waiting for oldThread.Join(1500) to finish tearing down oldH!
                    if (_running)
                    {
                        Thread newThread = new Thread(delegate() { HyperNatCaptureLoop(newH); });
                        newThread.IsBackground = true;
                        newThread.Priority = ThreadPriority.AboveNormal;
                        newThread.Name = "NetPulse-WinDivert-HyperNAT";
                        _hyperThread = newThread;
                        newThread.Start();
                    }

                    if (oldH != IntPtr.Zero && oldH != WinDivertNative.InvalidHandleValue)
                    {
                        ShutdownHandle(oldH);
                        if (oldThread != null && oldThread.IsAlive) { try { oldThread.Join(1500); } catch { } }
                        if (oldThread == null || !oldThread.IsAlive) CloseHandle(oldH);
                        else _orphanedHyperHandles.Enqueue(oldH);
                    }
                }
                finally
                {
                    Volatile.Write(ref _hyperHandleRebuilding, 0);
                }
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
                _fatalWorkerExit = false;
                _workerNeedsSelfHeal = false;
                Interlocked.Increment(ref _selfHealCount);
                Interlocked.Increment(ref _globalSelfHealCount);
                return true;
            }
            _consecutiveSelfHealFails++;
            return false;
        }

        private void PerformWatchdogSelfHeal(string reason)
        {
            if (!_running || Interlocked.CompareExchange(ref _selfHealInFlight, 1, 0) != 0)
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
                    _fatalWorkerExit = true;
                    return;
                }

                Interlocked.Exchange(ref _lastSelfHealTicks, nowTicks);

                IntPtr oldData = Interlocked.Exchange(ref _handle, IntPtr.Zero);
                IntPtr oldTg = Interlocked.Exchange(ref _tgHandle, IntPtr.Zero);
                IntPtr oldDns = Interlocked.Exchange(ref _dnsHandle, IntPtr.Zero);
                IntPtr oldHyper = IntPtr.Zero;
                Thread oldHyperThread = null;
                Volatile.Write(ref _hyperHandleRebuilding, 1);
                try
                {
                    lock (_hyperHandleLock)
                    {
                        oldHyper = Interlocked.Exchange(ref _hyperNatHandle, IntPtr.Zero);
                        oldHyperThread = _hyperThread;
                        _activeHyperFilterKey = "";
                        _activeHyperFilterIps = new HashSet<uint>();
                    }
                    ShutdownHandle(oldData);
                    ShutdownHandle(oldTg);
                    ShutdownHandle(oldDns);
                    ShutdownHandle(oldHyper);

                    if (_workerThread != null) { try { _workerThread.Join(500); } catch { } }
                    if (_tgThread != null) { try { _tgThread.Join(500); } catch { } }
                    if (_dnsThread != null) { try { _dnsThread.Join(500); } catch { } }
                    if (oldHyperThread != null && oldHyperThread.IsAlive) { try { oldHyperThread.Join(1500); } catch { } }

                    CloseHandle(oldData);
                    CloseHandle(oldTg);
                    CloseHandle(oldDns);
                    if (oldHyper != IntPtr.Zero && oldHyper != WinDivertNative.InvalidHandleValue)
                    {
                        if (oldHyperThread == null || !oldHyperThread.IsAlive) CloseHandle(oldHyper);
                        else _orphanedHyperHandles.Enqueue(oldHyper);
                    }

                    if (!_running) return;

                    if (!string.IsNullOrEmpty(_activeNativeDir))
                    {
                        TryRepairStaleWinDivertService(_activeNativeDir);
                    }

                    int tgPort = _tgBridge.IsRunning ? _tgBridge.Port : TelegramTransparentBridge.DefaultTransparentPort;
                    int hyperPort = (_hyperReframer != null && _hyperReframer.IsRunning &&
                        (!_hyperArmedIpv4s.IsEmpty || !_hyperNatTable.IsEmpty))
                        ? _hyperReframer.Port
                        : 0;
                    IntPtr newData, newTg, newDns, newHyper;
                    string err;
                    if (!TryOpenWinDivertHandles(tgPort, hyperPort, IsServiceRunning("WinDivert"),
                        out newData, out newTg, out newDns, out newHyper, out err))
                    {
                        _consecutiveSelfHealFails++;
                        Log("Watchdog переоткрытие WinDivert не удалось (" + _consecutiveSelfHealFails + "): " + err);
                        return;
                    }

                    ConfigureHandleQueues(newData, KernelQueueLength, KernelQueueTimeMs, KernelQueueSizeBytes);
                    ConfigureHandleQueues(newTg, 4096, KernelQueueTimeMs, 4194304);
                    ConfigureHandleQueues(newDns, 4096, KernelQueueTimeMs, 4194304);
                    if (newHyper != IntPtr.Zero && newHyper != WinDivertNative.InvalidHandleValue)
                    {
                        ConfigureHandleQueues(newHyper, HyperKernelQueueLength, KernelQueueTimeMs, HyperKernelQueueSizeBytes);
                    }

                    _handle = newData;
                    _tgHandle = newTg;
                    _dnsHandle = newDns;
                    lock (_hyperHandleLock)
                    {
                        _hyperNatHandle = newHyper;
                        _activeHyperFilterKey = "";
                        _activeHyperFilterIps = new HashSet<uint>();
                    }
                    _fatalWorkerExit = false;
                    _workerNeedsSelfHeal = false;
                    _consecutiveSelfHealFails = 0;
                    Interlocked.Exchange(ref _mainProcStartTicks, 0);
                    Interlocked.Exchange(ref _tgProcStartTicks, 0);
                    Interlocked.Exchange(ref _dnsProcStartTicks, 0);
                    Interlocked.Exchange(ref _hyperProcStartTicks, 0);

                    _recentUnknownHellos.Clear();
                    _lastClientHelloSeqByFlow.Clear();
                    _multiSegHelloEnds.Clear();
                    if (_reaperTimer == null && _running)
                    {
                        _reaperTimer = new Timer(_ => RunBackgroundReaper(), null, 30000, 30000);
                    }

                    long count = Interlocked.Increment(ref _selfHealCount);
                    Interlocked.Increment(ref _globalSelfHealCount);
                    NetworkAccelerator.ReassertProcessAntiThrottle(ensureHighPriority: true);
                    StartOrRestartWorkers();
                    if (!_hyperArmedIpv4s.IsEmpty || !_hyperNatTable.IsEmpty)
                    {
                        ScheduleHyperNatFilterRebuild();
                    }
                    Log("Watchdog самовосстановление: переоткрыт WinDivert без разрыва активных сессий (" + reason + ", #" + count + ")");
                }
                finally
                {
                    Volatile.Write(ref _hyperHandleRebuilding, 0);
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _selfHealInFlight, 0);
            }
        }

        internal static bool IsAnyLoopProcessingStalled(long nowTicks, long mainProcStartTicks, long dnsProcStartTicks, long tgProcStartTicks, out string stalledLoopName)
        {
            stalledLoopName = null;
            long limitTicks = TimeSpan.FromMilliseconds(WatchdogStallThresholdMs).Ticks;
            if (mainProcStartTicks > 0 && (nowTicks - mainProcStartTicks) >= limitTicks)
            {
                stalledLoopName = "MainCaptureLoop";
                return true;
            }
            if (dnsProcStartTicks > 0 && (nowTicks - dnsProcStartTicks) >= limitTicks)
            {
                stalledLoopName = "DnsCaptureLoop";
                return true;
            }
            if (tgProcStartTicks > 0 && (nowTicks - tgProcStartTicks) >= limitTicks)
            {
                stalledLoopName = "TelegramCaptureLoop";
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

                    // Lightweight 5.0s SCM + zero-GC Toolhelp32 launcher anti-cheat probe (<0.4ms):
                    // If user launches EAC / BattlEye / Vanguard / EA AC AFTER NetPulse started, cleanly hand off to Lean Wintun!
                    if ((++acCheckTick % 10) == 0)
                    {
                        string liveAc = DetectBlockingAntiCheatServicesFast();
                        if (string.IsNullOrEmpty(liveAc))
                        {
                            liveAc = DetectBlockingAntiCheatProcessesFast();
                        }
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
                    bool dnsDead = _dnsThread != null && !_dnsThread.IsAlive;
                    bool hyperDead = Volatile.Read(ref _hyperHandleRebuilding) == 0 && _hyperThread != null && !_hyperThread.IsAlive;

                    long nowTicks = DateTime.UtcNow.Ticks;
                    string stalledName;
                    bool loopStalled = IsAnyLoopProcessingStalled(
                        nowTicks,
                        Interlocked.Read(ref _mainProcStartTicks),
                        Interlocked.Read(ref _dnsProcStartTicks),
                        Interlocked.Read(ref _tgProcStartTicks),
                        out stalledName);
                    if (!loopStalled)
                    {
                        long hyperStart = Interlocked.Read(ref _hyperProcStartTicks);
                        if (hyperStart > 0 && (nowTicks - hyperStart) >= TimeSpan.FromMilliseconds(WatchdogStallThresholdMs).Ticks)
                        {
                            loopStalled = true;
                            stalledName = "HyperNatCaptureLoop";
                        }
                    }

                    if (_fatalWorkerExit || _workerNeedsSelfHeal || loopStalled || (dataDead && tgDead && dnsDead))
                    {
                        if (IsActiveGameAntiCheatBlockingWinDivert(out string blockingAc))
                        {
                            _fatalWorkerExit = true;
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
                        string reason = loopStalled
                            ? ("зависание " + stalledName)
                            : (_fatalWorkerExit ? "сбой драйвера" : (_workerNeedsSelfHeal ? "серия ошибок" : "остановка потоков"));
                        PerformWatchdogSelfHeal(reason);
                        continue;
                    }

                    if (dataDead && _handle != IntPtr.Zero && _handle != WinDivertNative.InvalidHandleValue)
                    {
                        Log("WinDivert Data worker stopped unexpectedly, restarting thread...");
                        _workerThread = new Thread(PacketCaptureLoop)
                        {
                            IsBackground = true,
                            Priority = ThreadPriority.AboveNormal,
                            Name = "NetPulse-WinDivert-Data"
                        };
                        _workerThread.Start();
                    }

                    if (tgDead && _tgHandle != IntPtr.Zero && _tgHandle != WinDivertNative.InvalidHandleValue)
                    {
                        Log("WinDivert TG worker stopped unexpectedly, restarting thread...");
                        _tgThread = new Thread(TelegramCaptureLoop)
                        {
                            IsBackground = true,
                            Priority = ThreadPriority.AboveNormal,
                            Name = "NetPulse-WinDivert-TG"
                        };
                        _tgThread.Start();
                    }

                    if (dnsDead && _dnsHandle != IntPtr.Zero && _dnsHandle != WinDivertNative.InvalidHandleValue)
                    {
                        Log("WinDivert DNS worker stopped unexpectedly, restarting thread...");
                        _dnsThread = new Thread(DnsCaptureLoop)
                        {
                            IsBackground = true,
                            Priority = ThreadPriority.AboveNormal,
                            Name = "NetPulse-WinDivert-DNS"
                        };
                        _dnsThread.Start();
                    }

                    if (hyperDead && Volatile.Read(ref _hyperHandleRebuilding) == 0 &&
                        _hyperNatHandle != IntPtr.Zero && _hyperNatHandle != WinDivertNative.InvalidHandleValue)
                    {
                        Log("WinDivert HyperNAT worker stopped unexpectedly, restarting thread...");
                        IntPtr curH = _hyperNatHandle;
                        _hyperThread = new Thread(delegate() { HyperNatCaptureLoop(curH); });
                        _hyperThread.IsBackground = true;
                        _hyperThread.Priority = ThreadPriority.AboveNormal;
                        _hyperThread.Name = "NetPulse-WinDivert-HyperNAT";
                        _hyperThread.Start();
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

                    string ruleName = bridgePort == TelegramTransparentBridge.DefaultTransparentPort
                        ? "NetPulse TG Bridge"
                        : ("NetPulse TG Bridge " + bridgePort);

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

        private static void EnsureHyperDesyncFirewallRule(int reframerPort)
        {
            ThreadPool.QueueUserWorkItem(delegate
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

                    string ruleName = reframerPort == HyperDesyncReframer.DefaultPort
                        ? "NetPulse HyperDesync"
                        : ("NetPulse HyperDesync " + reframerPort);

                    string exePath = null;
                    try
                    {
                        using (Process curProc = Process.GetCurrentProcess())
                        {
                            exePath = curProc.MainModule != null ? curProc.MainModule.FileName : null;
                        }
                    }
                    catch { }

                    Type rulesType = rules.GetType();
                    try
                    {
                        object existing = rulesType.InvokeMember("Item",
                            System.Reflection.BindingFlags.InvokeMethod, null, rules, new object[] { ruleName });
                        if (existing != null)
                        {
                            if (!string.IsNullOrEmpty(exePath))
                            {
                                try
                                {
                                    object curApp = ruleType.InvokeMember("ApplicationName",
                                        System.Reflection.BindingFlags.GetProperty, null, existing, null);
                                    if (curApp == null || string.IsNullOrEmpty(curApp.ToString()))
                                    {
                                        ruleType.InvokeMember("ApplicationName",
                                            System.Reflection.BindingFlags.SetProperty, null, existing, new object[] { exePath });
                                    }
                                }
                                catch { }
                            }
                            return;
                        }
                    }
                    catch { }

                    object rule = Activator.CreateInstance(ruleType);
                    ruleType.InvokeMember("Name", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { ruleName });
                    ruleType.InvokeMember("Protocol", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { 6 });
                    ruleType.InvokeMember("LocalPorts", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { reframerPort.ToString() });
                    if (!string.IsNullOrEmpty(exePath))
                    {
                        ruleType.InvokeMember("ApplicationName", System.Reflection.BindingFlags.SetProperty, null, rule, new object[] { exePath });
                    }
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
            UnsubscribeGgcPreArmEvent();
            UnsubscribeNetworkEvents();
            try { if (_reaperTimer != null) _reaperTimer.Dispose(); } catch { }
            _reaperTimer = null;
            StopDnsTimeoutTimer();
            FlushPendingLogsAndStopTimer();
            if (!_running && _handle == IntPtr.Zero && _tgHandle == IntPtr.Zero && _dnsHandle == IntPtr.Zero && _hyperNatHandle == IntPtr.Zero)
            {
                try { if (_hyperReframer != null) _hyperReframer.Stop(); } catch { }
                try { _tgBridge.Stop(); } catch { }
                return;
            }
            // Stop local NAT listeners BEFORE closing WinDivert NAT handles so closing NetPulse does not strand SynReceived sockets.
            _activeHyperPort = 0;
            _running = false;
            try { _hyperRebuildEvent.Set(); } catch { }
            if (_hyperRebuildThread != null) { try { _hyperRebuildThread.Join(1500); } catch { } _hyperRebuildThread = null; }
            try { if (_hyperReframer != null) _hyperReframer.Stop(); } catch { }
            try { _tgBridge.Stop(); } catch { }
            IntPtr hyperHandleToClose;
            lock (_hyperHandleLock)
            {
                hyperHandleToClose = Interlocked.Exchange(ref _hyperNatHandle, IntPtr.Zero);
                _activeHyperFilterKey = "";
                _activeHyperFilterIps = new HashSet<uint>();
            }
            if (Interlocked.Exchange(ref _instanceCountedRunning, 0) == 1)
            {
                Interlocked.Decrement(ref _activeInstanceCount);
            }
            NetworkAccelerator.SyncTimerResolutionForActiveGameOrVoice();

            ShutdownHandle(_handle);
            ShutdownHandle(_tgHandle);
            ShutdownHandle(_dnsHandle);
            ShutdownHandle(hyperHandleToClose);

            if (_workerThread != null) { try { _workerThread.Join(1500); } catch { } }
            if (_tgThread != null) { try { _tgThread.Join(1500); } catch { } }
            if (_dnsThread != null) { try { _dnsThread.Join(1500); } catch { } }
            if (_hyperThread != null) { try { _hyperThread.Join(1500); } catch { } }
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

            CloseHandle(_handle);
            CloseHandle(_tgHandle);
            CloseHandle(_dnsHandle);
            CloseHandle(hyperHandleToClose);
            IntPtr orphanH;
            while (_orphanedHyperHandles.TryDequeue(out orphanH))
            {
                CloseHandle(orphanH);
            }

            _handle = IntPtr.Zero;
            _tgHandle = IntPtr.Zero;
            _dnsHandle = IntPtr.Zero;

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
                // Wait up to 1.2s for asynchronous SCM unload (handles ERROR_SERVICE_MARKED_FOR_DELETE / 1072 cleanly before EAC starts)
                for (int i = 0; i < 24 && IsServiceRunning("WinDivert"); i++)
                {
                    Thread.Sleep(50);
                }
            }

            _autoTtlCache.Clear();
            _measuredHopsCache.Clear();
            _discordVoiceIps.Clear();
            _antiCheatIps.Clear();
            _domesticOrGameIps.Clear();
            _autoLearnedBlockedIps.Clear();
            _autoLearnedBlockedHosts.Clear();
            _urgOobBypassedIps.Clear();
            _urgOobBypassedHosts.Clear();
            _hostStrategyTiers.Clear();
            _recentUnknownHellos.Clear();
            _establishedTlsFlows.Clear();
            _lastClientHelloSeqByFlow.Clear();
            _multiSegHelloEnds.Clear();
            _voiceFlowStates.Clear();
            _gameUdpHandshakeStates.Clear();
            _pendingGameDnsQueries.Clear();
            _rescuedGameDnsHosts.Clear();
            _blackholedGgcIps.Clear();
            _hyperNatTable.Clear();
            _hyperArmedIpv4s.Clear();
            _synAckAliveIps.Clear();
            Volatile.Write(ref _lastFastFailRstLenForTest, 0);
            Interlocked.Exchange(ref _blackholedGgcFastFailsCount, 0);
            Interlocked.Exchange(ref _deadGgcDnsRewritesCount, 0);
            Interlocked.Exchange(ref _failedInboundInjections, 0);
            Interlocked.Exchange(ref _lastFailedInboundLogTicks, 0);
            Interlocked.Exchange(ref _lsoBatchFallbackCount, 0);
            Interlocked.Exchange(ref _tlsFatalAlertsObserved, 0);
            _recentRstHostWindows.Clear();
            _ispGameThrottlingSetUtcTicks = 0;
            _telegramNatTable.Clear();
            if (_hyperReframer != null)
            {
                _hyperReframer.ClearRecipeCache();
            }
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
                ? "WinDivert остановлен, фильтры и кэш DNS очищены."
                : "WinDivert остановлен для безопасного перехода на Wintun (кэш DNS сохранён до запуска Wintun DNS).");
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
                _recentUnknownHellos.Clear();
                _lastClientHelloSeqByFlow.Clear();
                _multiSegHelloEnds.Clear();
                _pendingGameDnsQueries.Clear();
                _recentRstHostWindows.Clear();
                try { _reaperTimer?.Dispose(); } catch { }
                _reaperTimer = _running ? new Timer(_ => RunBackgroundReaper(), null, 30000, 30000) : null;
                _telegramNatTable.Clear();
                _hyperNatTable.Clear();
                _synAckAliveIps.Clear();
                if (_hyperReframer != null)
                {
                    _hyperReframer.ClearRecipeCache();
                }
                SeedHyperArmedGgcIpsFromDohCache();
                Log("Пробуждение системы (PowerResume): транзиентные кэши, reaper-таймер и NAT сброшены.");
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
                _discordVoiceIps.Clear();
                _antiCheatIps.Clear();
                _domesticOrGameIps.Clear();
                _autoLearnedBlockedIps.Clear();
                _autoLearnedBlockedHosts.Clear();
                _urgOobBypassedIps.Clear();
                _urgOobBypassedHosts.Clear();
                _hostStrategyTiers.Clear();
                _recentUnknownHellos.Clear();
                _lastClientHelloSeqByFlow.Clear();
                _multiSegHelloEnds.Clear();
                _voiceFlowStates.Clear();
                _gameUdpHandshakeStates.Clear();
                _pendingGameDnsQueries.Clear();
                _rescuedGameDnsHosts.Clear();
                _blackholedGgcIps.Clear();
                _synAckAliveIps.Clear();
                _hyperArmedIpv4s.Clear();
                if (_hyperReframer != null)
                {
                    _hyperReframer.ClearRecipeCache();
                }
                Volatile.Write(ref _lastFastFailRstLenForTest, 0);
                Interlocked.Exchange(ref _blackholedGgcFastFailsCount, 0);
                _recentRstHostWindows.Clear();
                _ispGameThrottlingSetUtcTicks = 0;
                IspGameThrottlingDetected = false;
                GameBypassAutoTriggered = false;
                Interlocked.Exchange(ref _lastGameIspProbeTicks, 0);
                Interlocked.Exchange(ref _gameProbeLogEmitted, 0);
                Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
                Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
                Interlocked.Exchange(ref _lastDiscordActivityTicks, 0);
                IspStrategyCore.ClearRuntimeStrategies();
                DohResolver.OnNetworkChanged();
                TelegramWssFront.OnNetworkChanged();
                if (_running)
                {
                    StartBackgroundGameIspProbe(msg =>
                    {
                        GameBypassAutoTriggered = true;
                        Log(msg);
                    });
                }
                Log("Сеть обновлена: кэши AutoTTL, DNS/DoH, стратегий и пулов сброшены без перезапуска ядра.");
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

                    // Zero-flap guard (#2157 Invariant #3): if the physical IPv4 NIC + default gateway did NOT change
                    // (e.g., IPv6 Router Advertisement renewal or split-tunnel overlay churn like Radmin VPN / ag_dns),
                    // preserve _autoTtlCache, _measuredHopsCache, _blackholedGgcIps & DoH caches cleanly!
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
                _discordVoiceIps.Clear();
                _antiCheatIps.Clear();
                _autoLearnedBlockedIps.Clear();
                _autoLearnedBlockedHosts.Clear();
                _urgOobBypassedIps.Clear();
                _urgOobBypassedHosts.Clear();
                _hostStrategyTiers.Clear();
                _recentUnknownHellos.Clear();
                _lastClientHelloSeqByFlow.Clear();
                _multiSegHelloEnds.Clear();
                _voiceFlowStates.Clear();
                _gameUdpHandshakeStates.Clear();
                _pendingGameDnsQueries.Clear();
                _rescuedGameDnsHosts.Clear();
                _blackholedGgcIps.Clear();
                _synAckAliveIps.Clear();
                _hyperArmedIpv4s.Clear();
                if (_hyperReframer != null)
                {
                    _hyperReframer.ClearRecipeCache();
                }
                Volatile.Write(ref _lastFastFailRstLenForTest, 0);
                Interlocked.Exchange(ref _blackholedGgcFastFailsCount, 0);
                _recentRstHostWindows.Clear();
                _ispGameThrottlingSetUtcTicks = 0;
                IspGameThrottlingDetected = false;
                GameBypassAutoTriggered = false;
                IspStrategyCore.HandleNetworkChanged(currentFp);
                Interlocked.Exchange(ref _lastGameIspProbeTicks, 0);
                Interlocked.Exchange(ref _gameProbeLogEmitted, 0);
                PruneTelegramNatTable();
                PruneHyperNatTable();
                Interlocked.Exchange(ref _lastSyncedDiscordVersion, 0);
                Interlocked.Exchange(ref _lastDiscordIpSyncTicks, 0);
                Interlocked.Exchange(ref _lastDiscordActivityTicks, 0);
                if (BypassProxyEngine.TryClaimGlobalNetworkResetForFingerprint(currentFp))
                {
                    TelegramWssFront.OnNetworkChanged();
                    DohResolver.OnNetworkChanged();
                }
                StartBackgroundGameIspProbe(msg =>
                {
                    GameBypassAutoTriggered = true;
                    Log(msg);
                });
                Log("Смена сети: кэш AutoTTL, Discord Voice, TG WSS и DoH DNS сброшены (активные TG NAT сохранены).");
            }
            catch { }
        }

        private byte[] AcquireDnsBuffer()
        {
            byte[] b;
            return _dnsPacketPool.TryPop(out b) ? b : new byte[4096];
        }

        private void ReturnDnsBuffer(byte[] b)
        {
            if (b != null && b.Length == 4096 && _dnsPacketPool.Count < 64)
            {
                _dnsPacketPool.Push(b);
            }
        }

        private void RegisterDiscordVoiceIpsFromDns(byte[] wireResp, int wireLen)
        {
            if (wireResp == null || wireLen < 12) return;
            uint[] ipv4 = _tsDnsIpv4 ?? (_tsDnsIpv4 = new uint[16]);
            ulong[] ipv6Hi = _tsDnsIpv6Hi ?? (_tsDnsIpv6Hi = new ulong[16]);
            ulong[] ipv6Lo = _tsDnsIpv6Lo ?? (_tsDnsIpv6Lo = new ulong[16]);
            int v4Count, v6Count;
            PacketDesyncCodec.ExtractDnsAnswerIps(wireResp, wireLen,
                ipv4, out v4Count, ipv6Hi, ipv6Lo, out v6Count);
            long nowTicks = DateTime.UtcNow.Ticks;
            Interlocked.Exchange(ref _lastDiscordActivityTicks, nowTicks);
            long expires = nowTicks + TimeSpan.FromMinutes(VoiceFlowIdleEvictionMinutes).Ticks;
            for (int i = 0; i < v4Count; i++)
            {
                _discordVoiceIps.Put(IpAddrKey.FromIPv4(ipv4[i]), expires, nowTicks);
            }
            for (int i = 0; i < v6Count; i++)
            {
                _discordVoiceIps.Put(IpAddrKey.FromIPv6(ipv6Hi[i], ipv6Lo[i]), expires, nowTicks);
            }
        }

        private static void ShutdownHandle(IntPtr h)
        {
            if (h != IntPtr.Zero && h != WinDivertNative.InvalidHandleValue)
            {
                try { WinDivertNative.WinDivertShutdown(h, (int)WinDivertShutdownHow.Both); } catch { }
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
        /// Dedicated non-blocking DNS interception thread (Handle 3):
        /// Handles IPv4 (including LAN routers) and IPv6 (including fe80::* link-local routers)
        /// using WinDivertRecvEx batching and SERVFAIL fallback to prevent router NXDOMAIN cache poisoning.
        /// </summary>
        private void DnsCaptureLoop()
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            byte[] buf = new byte[4096];
            bool useLegacyRecv = false;
            int errStreak = 0;
            int insBufStreak = 0;

            while (_running)
            {
                try
                {
                    IntPtr h = _dnsHandle;
                    if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue) break;

                    uint recvLen;
                    int pktCount;
                    int err;
                    if (!ReceiveBatchWithFallback(h, _dnsRecvBatchBuf, _dnsRecvBatchAddrs, ref useLegacyRecv, out recvLen, out pktCount, out err))
                    {
                        if (!_running || IsFatalWinDivertError(err))
                        {
                            if (_running && IsFatalWinDivertError(err))
                            {
                                _fatalWorkerExit = true;
                                _workerNeedsSelfHeal = true;
                            }
                            break;
                        }
                        if (err == 122) // ERROR_INSUFFICIENT_BUFFER — never count toward self-heal teardown
                        {
                            if (++insBufStreak > 16) Thread.Sleep(1);
                            continue;
                        }
                        insBufStreak = 0;
                        if (++errStreak >= 64)
                        {
                            _workerNeedsSelfHeal = true;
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
                    if (pktCount <= 0) continue;

                    int batchOffset = 0;
                    for (int pIdx = 0; pIdx < pktCount && batchOffset < (int)recvLen; pIdx++)
                    {
                        WinDivertAddress addr = _dnsRecvBatchAddrs[pIdx];
                        int rem = (int)recvLen - batchOffset;
                        bool isLast = (pIdx == pktCount - 1);
                        int singleLen = pktCount == 1
                            ? (int)recvLen
                            : PacketDesyncCodec.DetermineBatchPacketLength(_dnsRecvBatchBuf, batchOffset, rem, isLast);
                        if (singleLen <= 0 || singleLen > rem)
                        {
                            if (ShouldFallbackToSingleRecvOnBatchLen(pktCount, singleLen, ref useLegacyRecv))
                            {
                                Interlocked.Increment(ref _lsoBatchFallbackCount);
                                if (isLast && rem >= 20)
                                {
                                    singleLen = rem;
                                }
                                else
                                {
                                    break;
                                }
                            }
                            else if (pktCount == 1)
                            {
                                singleLen = rem;
                            }
                            else
                            {
                                break;
                            }
                        }
                        int pktStart = batchOffset;
                        batchOffset += singleLen;

                        if (singleLen > buf.Length)
                        {
                            byte[] largePkt = new byte[singleLen];
                            Buffer.BlockCopy(_dnsRecvBatchBuf, pktStart, largePkt, 0, singleLen);
                            SendRaw(h, _dnsSendLock, largePkt, (uint)singleLen, ref addr);
                            continue;
                        }

                        Buffer.BlockCopy(_dnsRecvBatchBuf, pktStart, buf, 0, singleLen);

                        if (ShouldPassthroughForVpn(addr.NetworkIfIdx))
                        {
                            SendRaw(h, _dnsSendLock, buf, (uint)singleLen, ref addr);
                            continue;
                        }

                    try
                    {
                        ParsedPacket pkt;
                        if (!_dnsInterceptEnabled ||
                            !ParsedPacket.TryParse(buf, singleLen, out pkt) ||
                            (pkt.Protocol != 17 && pkt.Protocol != 6) ||
                            PacketDesyncCodec.IsLoopbackOrMulticastIp(buf, pkt))
                        {
                            SendRaw(_dnsHandle, _dnsSendLock, buf, (uint)singleLen, ref addr);
                            continue;
                        }

                        if (pkt.Protocol == 6)
                        {
                            if (addr.Outbound && pkt.DstPort == 53 &&
                                !PolymorphicStealthCodec.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort) &&
                                !TelegramWssFront.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort))
                            {
                                if (HandleOutboundTcpDns(h, buf, singleLen, pkt, ref addr))
                                    continue;
                            }
                            SendRaw(_dnsHandle, _dnsSendLock, buf, (uint)singleLen, ref addr);
                            continue;
                        }

                        if (!addr.Outbound && pkt.SrcPort == 53)
                        {
                            ushort respTxId, respQtype;
                            int respRcode;
                            string respQname;
                            if (PacketDesyncCodec.TryInspectDnsReplyHeader(buf, pkt.PayloadOffset, pkt.PayloadLength,
                                out respTxId, out respRcode, out respQname, out respQtype))
                            {
                                uint[] v4 = _tsDnsIpv4 ?? (_tsDnsIpv4 = new uint[16]);
                                ulong[] v6Hi = _tsDnsIpv6Hi ?? (_tsDnsIpv6Hi = new ulong[16]);
                                ulong[] v6Lo = _tsDnsIpv6Lo ?? (_tsDnsIpv6Lo = new ulong[16]);
                                int v4Count = 0, v6Count = 0;
                                bool hasSinkhole = false;
                                if (respRcode == 0)
                                {
                                    PacketDesyncCodec.ExtractDnsAnswerIps(buf, pkt.PayloadOffset, pkt.PayloadLength,
                                        v4, out v4Count, v6Hi, v6Lo, out v6Count);
                                    if (!PacketDesyncCodec.IsPureDomesticDomain(respQname) &&
                                        !PacketDesyncCodec.IsAntiCheatDomain(respQname))
                                    {
                                        for (int i = 0; i < v4Count; i++)
                                        {
                                            if (PacketDesyncCodec.IsSinkholeOrBogonIpv4(v4[i])) { hasSinkhole = true; break; }
                                        }
                                        if (!hasSinkhole)
                                        {
                                            for (int i = 0; i < v6Count; i++)
                                            {
                                                if (PacketDesyncCodec.IsSinkholeOrBogonIpv6(v6Hi[i], v6Lo[i])) { hasSinkhole = true; break; }
                                            }
                                        }
                                    }
                                }

                                PendingGameDnsQuery pendingQ;
                                ulong pendingKey = BuildPendingDnsKey(respTxId, pkt.DstPort, pkt.IsIPv6);
                                if (!_pendingGameDnsQueries.IsEmpty &&
                                    _pendingGameDnsQueries.TryGetValue(pendingKey, out pendingQ) &&
                                    pendingQ != null &&
                                    string.Equals(pendingQ.Qname, respQname, StringComparison.OrdinalIgnoreCase) &&
                                    _pendingGameDnsQueries.TryRemove(pendingKey, out pendingQ))
                                {
                                    bool isGameHost = DohResolver.ShouldRescueGameDns(respQname);
                                    bool isBlockedRcode = respRcode == 3 || respRcode == 2 || respRcode == 5; // NXDOMAIN / SERVFAIL / REFUSED
                                    bool isNonDomesticForeign = !PacketDesyncCodec.IsPureDomesticDomain(respQname) &&
                                        !PacketDesyncCodec.IsAntiCheatDomain(respQname) &&
                                        !PacketDesyncCodec.IsLocalOnlyHostname(respQname) &&
                                        !PacketDesyncCodec.IsNcsiOrConnectivityDomain(respQname);
                                    bool needGameRescue = !pendingQ.IsDohFallback && isGameHost &&
                                        (ShouldRescueGameDnsReplyForTest(respQname, respRcode) ||
                                         respRcode == 5 ||
                                         (respRcode == 0 && hasSinkhole));
                                    bool needEmptyAGameRescue = ShouldRescueEmptyAGameDnsReplyForTest(
                                        respQname, respQtype, respRcode, v4Count, pendingQ.IsDohFallback);
                                    bool needUniversalRescue = isNonDomesticForeign &&
                                        (isBlockedRcode || (respRcode == 0 && hasSinkhole));

                                    if ((UseProactiveDoh || AllowThirdPartyDnsFallback) &&
                                        (needGameRescue || needEmptyAGameRescue || needUniversalRescue))
                                    {
                                        if (hasSinkhole && isNonDomesticForeign)
                                        {
                                            DohResolver.MarkDynamicPoisonedDomain(respQname);
                                        }
                                        if (needGameRescue)
                                        {
                                            MarkRescuedGameDnsHost(respQname, DateTime.UtcNow.Ticks);
                                            GameBypassAutoTriggered = true;
                                            if (_running && !IspGameThrottlingDetected)
                                            {
                                                MarkIspGameThrottlingDetected(DateTime.UtcNow.Ticks);
                                                if (Interlocked.Exchange(ref _gameProbeLogEmitted, 1) == 0)
                                                {
                                                    Log("Авто-детектор ТСПУ: DNS провайдера блокирует игру (" + respQname +
                                                        ", RCODE=" + respRcode + ") — включён Google DoH ECS");
                                                }
                                            }
                                        }

                                        if (Interlocked.Increment(ref _pendingDnsTasks) <= 96)
                                        {
                                            WinDivertAddress queryAddr = pendingQ.Addr;
                                            byte[] origQueryBuf = pendingQ.OrigQueryPacket;
                                            ParsedPacket origQueryPkt = pendingQ.OrigQueryParsed;
                                            byte[] querySlice = pendingQ.QuerySlice;
                                            ushort origTxId = respTxId;
                                            bool isDiscordRescue = PacketDesyncCodec.IsDiscordHost(respQname);
                                            bool wasSinkhole = hasSinkhole;
                                            bool wasEmptyAGameRescue = needEmptyAGameRescue && !needGameRescue && !needUniversalRescue;
                                            bool markIfDohSucceeds = isNonDomesticForeign && !wasEmptyAGameRescue;
                                            byte[] origReplyCopy = wasSinkhole ? null : new byte[singleLen];
                                            if (origReplyCopy != null) Buffer.BlockCopy(buf, 0, origReplyCopy, 0, singleLen);
                                            WinDivertAddress origReplyAddr = addr;

                                            Task.Run(async () =>
                                            {
                                                try
                                                {
                                                    byte[] wireResp = await DohResolver.ResolveDnsPacketWireAsync(querySlice, respQname, respQtype, 3000).ConfigureAwait(false);
                                                    if (wireResp != null && wireResp.Length >= 12 &&
                                                        (!wasEmptyAGameRescue || !DohResolver.IsEmptyAReplyWire(wireResp, respQtype)))
                                                    {
                                                        int dohRcode = wireResp[3] & 0x0F;
                                                        if (wasEmptyAGameRescue && dohRcode == 0)
                                                        {
                                                            MarkRescuedGameDnsHost(respQname, DateTime.UtcNow.Ticks);
                                                        }
                                                        if (markIfDohSucceeds && (wasSinkhole || dohRcode == 0))
                                                        {
                                                            DohResolver.MarkDynamicPoisonedDomain(respQname);
                                                        }
                                                        if (isDiscordRescue)
                                                        {
                                                            RegisterDiscordVoiceIpsFromDns(wireResp, wireResp.Length);
                                                        }
                                                        if (respQtype == 1 && DohResolver.IsClusterPinnedGgcHost(respQname))
                                                        {
                                                            uint deadGgcIp, healthyGgcIp;
                                                            byte[] rewrittenWire = DohResolver.TryRewriteDeadGgcWireResponse(
                                                                respQname, wireResp, out deadGgcIp, out healthyGgcIp);
                                                            if (rewrittenWire != null)
                                                            {
                                                                wireResp = rewrittenWire;
                                                                Interlocked.Increment(ref _deadGgcDnsRewritesCount);
                                                            }
                                                        }
                                                        byte[] replyPkt = PacketDesyncCodec.BuildInboundDnsReplyPacket(origQueryBuf, origQueryPkt, wireResp, origTxId);
                                                        if (replyPkt != null)
                                                        {
                                                            InjectInboundDnsReply(_dnsHandle, _dnsSendLock, replyPkt, replyPkt.Length, origQueryPkt.IsIPv6, ref queryAddr);
                                                            return;
                                                        }
                                                    }
                                                    if (origReplyCopy != null)
                                                    {
                                                        SendRaw(_dnsHandle, _dnsSendLock, origReplyCopy, (uint)origReplyCopy.Length, ref origReplyAddr);
                                                    }
                                                }
                                                catch
                                                {
                                                    if (origReplyCopy != null)
                                                    {
                                                        try { SendRaw(_dnsHandle, _dnsSendLock, origReplyCopy, (uint)origReplyCopy.Length, ref origReplyAddr); } catch { }
                                                    }
                                                }
                                                finally
                                                {
                                                    Interlocked.Decrement(ref _pendingDnsTasks);
                                                }
                                            });
                                            continue;
                                        }
                                        Interlocked.Decrement(ref _pendingDnsTasks);
                                    }
                                }

                                if (respRcode == 0 && !hasSinkhole && (v4Count > 0 || v6Count > 0))
                                {
                                    if (respQtype == 1 && v4Count > 0 && DohResolver.IsClusterPinnedGgcHost(respQname))
                                    {
                                        bool anyDeadGgc = false;
                                        for (int di = 0; di < v4Count; di++)
                                        {
                                            if (DohResolver.IsGgcSiblingKnownDead(v4[di]))
                                            {
                                                anyDeadGgc = true;
                                                break;
                                            }
                                        }
                                        if (anyDeadGgc)
                                        {
                                            byte[] ispWire = new byte[pkt.PayloadLength];
                                            Buffer.BlockCopy(buf, pkt.PayloadOffset, ispWire, 0, pkt.PayloadLength);
                                            uint deadGgcIp, healthyGgcIp;
                                            byte[] rewrittenIsp = DohResolver.TryRewriteDeadGgcWireResponse(
                                                respQname, ispWire, out deadGgcIp, out healthyGgcIp);
                                            if (rewrittenIsp != null && rewrittenIsp.Length == pkt.PayloadLength)
                                            {
                                                Buffer.BlockCopy(rewrittenIsp, 0, buf, pkt.PayloadOffset, rewrittenIsp.Length);
                                                PacketDesyncCodec.UpdateChecksums(buf, pkt.TotalLength);
                                                Interlocked.Increment(ref _deadGgcDnsRewritesCount);
                                                PacketDesyncCodec.ExtractDnsAnswerIps(buf, pkt.PayloadOffset, pkt.PayloadLength,
                                                    v4, out v4Count, v6Hi, v6Lo, out v6Count);
                                            }
                                        }
                                    }
                                    ObserveInboundDnsAnswerIps(respQname, v4, v4Count, v6Hi, v6Lo, v6Count, DateTime.UtcNow.Ticks);
                                }
                            }

                            SendRaw(_dnsHandle, _dnsSendLock, buf, (uint)singleLen, ref addr);
                            continue;
                        }

                        if (!addr.Outbound || pkt.DstPort != 53 ||
                            PolymorphicStealthCodec.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort) ||
                            TelegramWssFront.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort))
                        {
                            SendRaw(_dnsHandle, _dnsSendLock, buf, (uint)singleLen, ref addr);
                            continue;
                        }

                        ushort txId, qtype, qclass;
                        string qname;
                        if (PacketDesyncCodec.TryParseDnsQuery(buf, pkt.PayloadOffset, pkt.PayloadLength,
                            out txId, out qname, out qtype, out qclass) && qclass == 1)
                        {
                            long dnsNowTicks = DateTime.UtcNow.Ticks;
                            DnsQueryAction dnsAction = ClassifyOutboundDnsQuery(
                                qname, qtype, DohResolver.HasGlobalIpv6Connectivity(),
                                IspGameThrottlingDetected, IsRescuedGameDnsHost(qname, dnsNowTicks));

                            if (dnsAction == DnsQueryAction.ReturnNxDomain)
                            {
                                byte[] nxWire = PacketDesyncCodec.BuildDnsNxDomainWire(buf, pkt.PayloadOffset, pkt.PayloadLength);
                                if (nxWire != null)
                                {
                                    int replyLen = PacketDesyncCodec.BuildInboundDnsReplyPacketInto(buf, pkt, nxWire, txId, _dnsScratchReply);
                                    if (replyLen > 0)
                                    {
                                        InjectInboundDnsReply(_dnsHandle, _dnsSendLock, _dnsScratchReply, replyLen, pkt.IsIPv6, ref addr);
                                        continue;
                                    }
                                }
                            }
                            else if (dnsAction == DnsQueryAction.StripEmptyNoError)
                            {
                                byte[] emptyWire = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(buf, pkt.PayloadOffset, pkt.PayloadLength);
                                if (emptyWire != null)
                                {
                                    int replyLen = PacketDesyncCodec.BuildInboundDnsReplyPacketInto(buf, pkt, emptyWire, txId, _dnsScratchReply);
                                    if (replyLen > 0)
                                    {
                                        InjectInboundDnsReply(_dnsHandle, _dnsSendLock, _dnsScratchReply, replyLen, pkt.IsIPv6, ref addr);
                                        continue;
                                    }
                                }
                            }
                            else if (dnsAction == DnsQueryAction.ResolveViaDoh)
                            {
                                byte[] fastWire;
                                if (DohResolver.TryGetCachedDnsWire(qname, qtype, out fastWire) && fastWire != null)
                                {
                                    if (PacketDesyncCodec.IsDiscordHost(qname))
                                    {
                                        RegisterDiscordVoiceIpsFromDns(fastWire, fastWire.Length);
                                    }
                                    if (qtype == 1 && DohResolver.IsClusterPinnedGgcHost(qname))
                                    {
                                        uint deadGgcIp, healthyGgcIp;
                                        byte[] rewrittenFast = DohResolver.TryRewriteDeadGgcWireResponse(
                                            qname, fastWire, out deadGgcIp, out healthyGgcIp);
                                        if (rewrittenFast != null)
                                        {
                                            fastWire = rewrittenFast;
                                            Interlocked.Increment(ref _deadGgcDnsRewritesCount);
                                        }
                                    }
                                    int replyLen = PacketDesyncCodec.BuildInboundDnsReplyPacketInto(buf, pkt, fastWire, txId, _dnsScratchReply);
                                    if (replyLen > 0)
                                    {
                                        InjectInboundDnsReply(_dnsHandle, _dnsSendLock, _dnsScratchReply, replyLen, pkt.IsIPv6, ref addr);
                                        continue;
                                    }
                                }

                                if (Interlocked.Increment(ref _pendingDnsTasks) <= 96)
                                {
                                    byte[] pktCopy = AcquireDnsBuffer();
                                    int copyLen = singleLen;
                                    Buffer.BlockCopy(buf, 0, pktCopy, 0, copyLen);
                                    WinDivertAddress addrCopy = addr;
                                    ParsedPacket pktMeta = pkt;
                                    bool isDiscordQuery = PacketDesyncCodec.IsDiscordHost(qname);
                                    string reqQname = qname;
                                    ushort reqQtype = qtype;

                                    Task.Run(async () =>
                                    {
                                        try
                                        {
                                            byte[] querySlice = new byte[pktMeta.PayloadLength];
                                            Buffer.BlockCopy(pktCopy, pktMeta.PayloadOffset, querySlice, 0, pktMeta.PayloadLength);
                                            byte[] wireResp = await DohResolver.ResolveDnsPacketWireAsync(querySlice, reqQname, reqQtype, 1800).ConfigureAwait(false);
                                            if (wireResp != null)
                                            {
                                                if (isDiscordQuery)
                                                {
                                                    RegisterDiscordVoiceIpsFromDns(wireResp, wireResp.Length);
                                                }
                                                if (reqQtype == 1 && DohResolver.IsClusterPinnedGgcHost(reqQname))
                                                {
                                                    uint deadGgcIp, healthyGgcIp;
                                                    byte[] rewrittenAsync = DohResolver.TryRewriteDeadGgcWireResponse(
                                                        reqQname, wireResp, out deadGgcIp, out healthyGgcIp);
                                                    if (rewrittenAsync != null)
                                                    {
                                                        wireResp = rewrittenAsync;
                                                        Interlocked.Increment(ref _deadGgcDnsRewritesCount);
                                                    }
                                                }
                                                byte[] replyPkt = PacketDesyncCodec.BuildInboundDnsReplyPacket(pktCopy, pktMeta, wireResp, txId);
                                                if (replyPkt != null)
                                                {
                                                    InjectInboundDnsReply(_dnsHandle, _dnsSendLock, replyPkt, replyPkt.Length, pktMeta.IsIPv6, ref addrCopy);
                                                    return;
                                                }
                                            }
                                            FallbackDnsQueryPassthrough(pktCopy, copyLen, pktMeta, txId, reqQname, reqQtype, ref addrCopy);
                                        }
                                        catch
                                        {
                                            FallbackDnsQueryPassthrough(pktCopy, copyLen, pktMeta, txId, reqQname, reqQtype, ref addrCopy);
                                        }
                                        finally
                                        {
                                            ReturnDnsBuffer(pktCopy);
                                            Interlocked.Decrement(ref _pendingDnsTasks);
                                        }
                                    });
                                    continue;
                                }
                                else
                                {
                                    Interlocked.Decrement(ref _pendingDnsTasks);
                                    FallbackDnsQueryPassthrough(buf, singleLen, pkt, txId, qname, qtype, ref addr);
                                    continue;
                                }
                            }
                            else if (dnsAction == DnsQueryAction.PassthroughAndTrackGameRescue)
                            {
                                TrackPendingGameDnsQuery(txId, buf, singleLen, pkt, addr, qname, qtype, dnsNowTicks, false);
                            }
                        }

                        SendRaw(h, _dnsSendLock, buf, (uint)singleLen, ref addr);
                    }
                    catch
                    {
                        try { SendRaw(h, _dnsSendLock, buf, (uint)singleLen, ref addr); } catch { }
                    }
                }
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

        internal static DnsQueryAction ClassifyOutboundDnsQuery(
            string qname, ushort qtype, bool hasGlobalIpv6, bool ispGameThrottling, bool isRescuedGameHost)
        {
            if (string.IsNullOrWhiteSpace(qname)) return DnsQueryAction.Passthrough;

            // Firefox DoH canary: return NXDOMAIN so Firefox disables unproxied built-in DoH automatically.
            if (PacketDesyncCodec.IsFirefoxDohCanaryDomain(qname))
                return DnsQueryAction.ReturnNxDomain;

            // Tier 0: Pure domestic (.ru, .рф, .su, .by, .kz, VK/Yandex/Sber/Ozon/WB/Gosuslugi), LAN/local-only,
            // OS NCSI connectivity probes, & kernel Anti-Cheat ALWAYS go straight to the LAN/OS router untouched!
            if (PacketDesyncCodec.IsPureDomesticDomain(qname) ||
                PacketDesyncCodec.IsLocalOnlyHostname(qname) ||
                PacketDesyncCodec.IsNcsiOrConnectivityDomain(qname) ||
                PacketDesyncCodec.IsAntiCheatDomain(qname))
                return DnsQueryAction.Passthrough;

            bool forceDoh = DohResolver.NeedsDohOverride(qname) ||
                DohResolver.IsDynamicPoisonedOrBlockedDomain(qname) ||
                (DohResolver.ShouldRescueGameDns(qname) && (ispGameThrottling || isRescuedGameHost));

            // Strip HTTPS (65) & SVCB (64) for ALL non-domestic foreign domains (kills forced HTTP/3 QUIC & ECH cloudflare-ech.com stalls!),
            // and strip AAAA (28) on IPv4-only networks so browsers never stall on dead IPv6 routes.
            bool stripEligible = forceDoh || DohResolver.ShouldStripSvcbHttpsRecord(qname);
            if (stripEligible && (qtype == 65 || qtype == 64 || (qtype == 28 && !hasGlobalIpv6)))
            {
                return DnsQueryAction.StripEmptyNoError;
            }

            if (forceDoh && UseProactiveDoh)
            {
                return DnsQueryAction.ResolveViaDoh;
            }

            // Universal DNS poisoning & timeout rescue: track ALL non-domestic/non-local/non-NCSI/non-AC A/AAAA queries
            // so ISP NXDOMAIN/SERVFAIL/REFUSED/bogon/blockpage/timeout (>800ms) automatically fails over to DoH!
            if (qtype == 1 || qtype == 28)
            {
                return DnsQueryAction.PassthroughAndTrackGameRescue;
            }

            return DnsQueryAction.Passthrough;
        }

        internal static bool IsSinkholeOrBogonDnsAnswerForTest(byte[] dnsWire, int wireLen, string qname)
        {
            return PacketDesyncCodec.HasSinkholeOrBogonDnsAnswer(dnsWire, 0, wireLen, qname);
        }

        private void ObserveInboundDnsAnswerIps(
            string qname, uint[] ipv4s, int v4Count, ulong[] ipv6Hi, ulong[] ipv6Lo, int v6Count, long nowTicks)
        {
            if (string.IsNullOrEmpty(qname) || (v4Count <= 0 && v6Count <= 0)) return;
            DohResolver.TrackResolvedHostIpsFromWire(qname, ipv4s, v4Count, ipv6Hi, ipv6Lo, v6Count);

            long domExp = nowTicks + TimeSpan.FromMinutes(30).Ticks;
            if (PacketDesyncCodec.IsAntiCheatDomain(qname))
            {
                // Anti-Cheat IPs stay strictly in _antiCheatIps (0 UDP decoys, 0 QUIC block, 0-fake 2-seg in-order TLS split on Packet #1)
                for (int i = 0; i < v4Count; i++)
                {
                    if (ipv4s[i] == 0) continue;
                    _antiCheatIps.Put(IpAddrKey.FromIPv4(ipv4s[i]), domExp, nowTicks);
                }
                for (int i = 0; i < v6Count; i++)
                {
                    _antiCheatIps.Put(IpAddrKey.FromIPv6(ipv6Hi[i], ipv6Lo[i]), domExp, nowTicks);
                }
                return;
            }

            if (PacketDesyncCodec.IsPureDomesticDomain(qname))
            {
                for (int i = 0; i < v4Count; i++)
                {
                    if (ipv4s[i] != 0) _domesticOrGameIps.Put(IpAddrKey.FromIPv4(ipv4s[i]), domExp, nowTicks);
                }
                for (int i = 0; i < v6Count; i++)
                {
                    _domesticOrGameIps.Put(IpAddrKey.FromIPv6(ipv6Hi[i], ipv6Lo[i]), domExp, nowTicks);
                }
                return;
            }

            if (PacketDesyncCodec.IsDiscordHost(qname))
            {
                Interlocked.Exchange(ref _lastDiscordActivityTicks, nowTicks);
                long voiceExp = nowTicks + TimeSpan.FromMinutes(VoiceFlowIdleEvictionMinutes).Ticks;
                for (int i = 0; i < v4Count; i++)
                {
                    if (!PacketDesyncCodec.IsSinkholeOrBogonIpv4(ipv4s[i]))
                        _discordVoiceIps.Put(IpAddrKey.FromIPv4(ipv4s[i]), voiceExp, nowTicks);
                }
                for (int i = 0; i < v6Count; i++)
                {
                    if (!PacketDesyncCodec.IsSinkholeOrBogonIpv6(ipv6Hi[i], ipv6Lo[i]))
                        _discordVoiceIps.Put(IpAddrKey.FromIPv6(ipv6Hi[i], ipv6Lo[i]), voiceExp, nowTicks);
                }
            }
            else if (v4Count > 0 && IsGgcHyperPreArmHost(qname))
            {
                for (int i = 0; i < v4Count; i++)
                {
                    if (ipv4s[i] != 0u && !PacketDesyncCodec.IsSinkholeOrBogonIpv4(ipv4s[i]) &&
                        !DohResolver.IsGgcSiblingKnownDead(ipv4s[i]))
                    {
                        ArmHyperDesyncIpv4(ipv4s[i], qname, true);
                    }
                }
            }
        }

        private bool HandleOutboundTcpDns(IntPtr h, byte[] buf, int singleLen, in ParsedPacket pkt, ref WinDivertAddress addr)
        {
            if (pkt.PayloadLength < 19 || pkt.PayloadLength > 4098)
                return false;
            int msgOff = pkt.PayloadOffset + 2;
            int msgLen = ((buf[pkt.PayloadOffset] & 0xFF) << 8) | (buf[pkt.PayloadOffset + 1] & 0xFF);
            // Pass through fragmented or pipelined TCP:53 frames untouched so TCP stream state is never corrupted.
            if (msgLen < 17 || msgLen != pkt.PayloadLength - 2 || msgOff + msgLen > singleLen)
                return false;

            ushort txId, qtype, qclass;
            string qname;
            if (!PacketDesyncCodec.TryParseDnsQuery(buf, msgOff, msgLen, out txId, out qname, out qtype, out qclass) || qclass != 1)
                return false;

            long dnsNowTicks = DateTime.UtcNow.Ticks;
            DnsQueryAction dnsAction = ClassifyOutboundDnsQuery(
                qname, qtype, DohResolver.HasGlobalIpv6Connectivity(),
                IspGameThrottlingDetected, IsRescuedGameDnsHost(qname, dnsNowTicks));

            if (dnsAction == DnsQueryAction.ReturnNxDomain)
            {
                byte[] nxWire = PacketDesyncCodec.BuildDnsNxDomainWire(buf, msgOff, msgLen);
                if (nxWire != null)
                {
                    InjectTcpDnsReplyAndResetUpstream(h, buf, pkt, nxWire, txId, ref addr);
                    return true;
                }
                return false;
            }

            if (dnsAction == DnsQueryAction.StripEmptyNoError)
            {
                byte[] emptyWire = PacketDesyncCodec.BuildEmptyNoErrorDnsWire(buf, msgOff, msgLen);
                if (emptyWire != null)
                {
                    InjectTcpDnsReplyAndResetUpstream(h, buf, pkt, emptyWire, txId, ref addr);
                    return true;
                }
                return false;
            }

            if (dnsAction == DnsQueryAction.ResolveViaDoh)
            {
                byte[] fastWire;
                if (DohResolver.TryGetCachedDnsWire(qname, qtype, out fastWire) && fastWire != null)
                {
                    if (PacketDesyncCodec.IsDiscordHost(qname))
                    {
                        RegisterDiscordVoiceIpsFromDns(fastWire, fastWire.Length);
                    }
                    if (qtype == 1 && DohResolver.IsClusterPinnedGgcHost(qname))
                    {
                        uint deadGgcIp, healthyGgcIp;
                        byte[] rewrittenFast = DohResolver.TryRewriteDeadGgcWireResponse(
                            qname, fastWire, out deadGgcIp, out healthyGgcIp);
                        if (rewrittenFast != null)
                        {
                            fastWire = rewrittenFast;
                            Interlocked.Increment(ref _deadGgcDnsRewritesCount);
                        }
                    }
                    InjectTcpDnsReplyAndResetUpstream(h, buf, pkt, fastWire, txId, ref addr);
                    return true;
                }

                if ((UseProactiveDoh || AllowThirdPartyDnsFallback) && Interlocked.Increment(ref _pendingDnsTasks) <= 96)
                {
                    byte[] pktCopy = AcquireDnsBuffer();
                    int copyLen = singleLen;
                    if (copyLen > pktCopy.Length) pktCopy = new byte[copyLen];
                    Buffer.BlockCopy(buf, 0, pktCopy, 0, copyLen);
                    WinDivertAddress addrCopy = addr;
                    ParsedPacket pktMeta = pkt;
                    bool isDiscordQuery = PacketDesyncCodec.IsDiscordHost(qname);
                    string reqQname = qname;
                    ushort reqQtype = qtype;
                    int reqMsgOff = msgOff;
                    int reqMsgLen = msgLen;
                    ushort reqTxId = txId;

                    Task.Run(async () =>
                    {
                        try
                        {
                            byte[] querySlice = new byte[reqMsgLen];
                            Buffer.BlockCopy(pktCopy, reqMsgOff, querySlice, 0, reqMsgLen);
                            byte[] wireResp = await DohResolver.ResolveDnsPacketWireAsync(querySlice, reqQname, reqQtype, 1800).ConfigureAwait(false);
                            if (wireResp != null && wireResp.Length >= 12)
                            {
                                if (isDiscordQuery)
                                {
                                    RegisterDiscordVoiceIpsFromDns(wireResp, wireResp.Length);
                                }
                                if (reqQtype == 1 && DohResolver.IsClusterPinnedGgcHost(reqQname))
                                {
                                    uint deadGgcIp, healthyGgcIp;
                                    byte[] rewrittenAsync = DohResolver.TryRewriteDeadGgcWireResponse(
                                        reqQname, wireResp, out deadGgcIp, out healthyGgcIp);
                                    if (rewrittenAsync != null)
                                    {
                                        wireResp = rewrittenAsync;
                                        Interlocked.Increment(ref _deadGgcDnsRewritesCount);
                                    }
                                }
                                IntPtr activeDns = _dnsHandle;
                                if (activeDns != IntPtr.Zero && activeDns != WinDivertNative.InvalidHandleValue)
                                {
                                    InjectTcpDnsReplyAndResetUpstream(activeDns, pktCopy, pktMeta, wireResp, reqTxId, ref addrCopy);
                                }
                                return;
                            }
                            IntPtr fallbackDns = _dnsHandle;
                            if (fallbackDns != IntPtr.Zero && fallbackDns != WinDivertNative.InvalidHandleValue)
                            {
                                SendRaw(fallbackDns, _dnsSendLock, pktCopy, (uint)copyLen, ref addrCopy);
                            }
                        }
                        catch
                        {
                            try
                            {
                                IntPtr errDns = _dnsHandle;
                                if (errDns != IntPtr.Zero && errDns != WinDivertNative.InvalidHandleValue)
                                {
                                    SendRaw(errDns, _dnsSendLock, pktCopy, (uint)copyLen, ref addrCopy);
                                }
                            }
                            catch { }
                        }
                        finally
                        {
                            ReturnDnsBuffer(pktCopy);
                            Interlocked.Decrement(ref _pendingDnsTasks);
                        }
                    });
                    return true;
                }
                Interlocked.Decrement(ref _pendingDnsTasks);
            }

            return false;
        }

        private void InjectTcpDnsReplyAndResetUpstream(
            IntPtr h, byte[] origQueryPkt, in ParsedPacket pkt, byte[] dnsWireReply, ushort txId, ref WinDivertAddress baseAddr)
        {
            if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue || !_running) return;

            // Tear down upstream half-open TCP:53 socket without leaking the query (TTL=117 + Impostor avoids re-capture).
            int rstLen;
            lock (_dnsSendLock)
            {
                rstLen = PacketDesyncCodec.BuildOutboundTcpRstForQueryInto(origQueryPkt, pkt, 117, _dnsScratchTcpRst);
                if (rstLen > 0)
                {
                    WinDivertAddress outRstAddr = baseAddr;
                    outRstAddr.Outbound = true;
                    outRstAddr.Impostor = true;
                    outRstAddr.Sniffed = false;
                    outRstAddr.Loopback = false;
                    outRstAddr.IPv6 = pkt.IsIPv6;
                    outRstAddr.IPChecksum = false;
                    outRstAddr.TCPChecksum = false;
                    outRstAddr.UDPChecksum = false;
                    uint sentRst;
                    WinDivertNative.WinDivertSend(h, _dnsScratchTcpRst, (uint)rstLen, out sentRst, ref outRstAddr);
                }
            }

            List<byte[]> replySegs = PacketDesyncCodec.BuildInboundTcpDnsReplyPackets(origQueryPkt, pkt, dnsWireReply, txId, 117);
            for (int i = 0; i < replySegs.Count; i++)
            {
                InjectInboundPacket(h, _dnsSendLock, replySegs[i], replySegs[i].Length, pkt.IsIPv6, 6, ref baseAddr, checksumsAlreadyValid: true);
            }
        }

        private void FallbackDnsQueryPassthrough(
            byte[] queryBuf, int queryLen, in ParsedPacket pkt, ushort txId, string qname, ushort qtype, ref WinDivertAddress addr)
        {
            try
            {
                // v6.4: NEVER fabricate SERVFAIL on DoH cold-boot timeout — pass original UDP:53 query straight to OS/router DNS
                // while arming inbound reply inspection so ISP sinkholes (127.0.0.1/0.0.0.0/10.x) or NXDOMAIN still get rescued!
                if ((qtype == 1 || qtype == 28) && !string.IsNullOrEmpty(qname))
                {
                    TrackPendingGameDnsQuery(txId, queryBuf, queryLen, pkt, addr, qname, qtype, DateTime.UtcNow.Ticks, true);
                }
                SendRaw(_dnsHandle, _dnsSendLock, queryBuf, (uint)queryLen, ref addr);
            }
            catch { }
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

            byte[] recvBuf = new byte[65536];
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
                            _fatalWorkerExit = true;
                            _workerNeedsSelfHeal = true;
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
                        _workerNeedsSelfHeal = true;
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

                        // 2. Fail-fast IPv6 Telegram DC SYNs whenever Telegram Auto-WSS NAT is active (or IPv4-only)
                        if (pkt.IsIPv6 &&
                            (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                            (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0 &&
                            PacketDesyncCodec.IsTelegramDcIPv6Dst(recvBuf, singleLen) &&
                            ((_telegramNatEnabled && _tgBridge.IsRunning) || !DohResolver.HasGlobalIpv6Connectivity()))
                        {
                            int rstLen = PacketDesyncCodec.BuildInboundTcpRstForSynInto(recvBuf, pkt, _tgScratchRst);
                            bool rstSent = false;
                            if (rstLen > 0)
                            {
                                rstSent = InjectInboundPacket(h, null, _tgScratchRst, rstLen, true, 6, ref addr);
                            }
                            bool isLinkLocalSrc = singleLen >= 10 &&
                                recvBuf[8] == 0xFE && (recvBuf[9] & 0xC0) == 0x80;
                            if (!rstSent || isLinkLocalSrc)
                            {
                                int icmpLen = PacketDesyncCodec.BuildInboundIcmpv6DestUnreachableForSynInto(recvBuf, pkt, _tgScratchIcmp6);
                                if (icmpLen > 0)
                                {
                                    bool icmpSent = InjectInboundPacket(h, null, _tgScratchIcmp6, icmpLen, true, 58, ref addr);
                                    if (icmpSent) rstSent = true;
                                }
                            }
                            if (rstSent)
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
                            !PolymorphicStealthCodec.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IPv4DstAddr, pkt.DstPort) &&
                            !TelegramWssFront.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IPv4DstAddr, pkt.DstPort))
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

            byte[] recvBuf = new byte[65536];
            byte[] pktScratch = new byte[65536];
            byte[] passBuf = _mainPassBuf;
            byte[] passFallbackScratch = _mainPassFallbackScratch;
            WinDivertAddress[] recvAddrs = new WinDivertAddress[32];
            WinDivertAddress[] passAddrs = _mainPassAddrs;
            _mainPassBytes = 0;
            _mainPassCount = 0;
            bool useLegacyRecv = false;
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
                if (!ReceiveBatchWithFallback(h, recvBuf, recvAddrs, ref useLegacyRecv, out recvLen, out pktCount, out recvErr))
                {
                    if (!_running || IsFatalWinDivertError(recvErr))
                    {
                        if (_running && IsFatalWinDivertError(recvErr))
                        {
                            _fatalWorkerExit = true;
                            _workerNeedsSelfHeal = true;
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
                        _workerNeedsSelfHeal = true;
                        break;
                    }
                    if (errStreak > 16) Thread.Sleep(1);
                    continue;
                }
                errStreak = 0;
                insBufStreak = 0;
                Interlocked.Exchange(ref _mainProcStartTicks, DateTime.UtcNow.Ticks);
                try
                {
                NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
                RefreshVpnSymbiosisIfNeeded(false);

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
                        if (ShouldFallbackToSingleRecvOnBatchLen(pktCount, singleLen, ref useLegacyRecv))
                        {
                            Interlocked.Increment(ref _lsoBatchFallbackCount);
                            if (isLast && remaining >= 20)
                            {
                                singleLen = remaining;
                            }
                            else
                            {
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
                                byte learned = PacketDesyncCodec.ComputeAutoTtl(pkt.Ttl);
                                byte measuredHops = PacketDesyncCodec.ComputeMeasuredHops(pkt.Ttl);
                                long synNowTicks = CurrentUtcTicks();
                                long synAliveUntil = synNowTicks + TimeSpan.FromMinutes(30).Ticks;
                                if (!pkt.IsIPv6)
                                {
                                    IpAddrKey synKey4 = IpAddrKey.FromIPv4(pkt.IPv4SrcAddr);
                                    _autoTtlCache.PutIPv4(pkt.IPv4SrcAddr, learned);
                                    _synAckAliveIps.Put(synKey4, synAliveUntil, synNowTicks);
                                    if (measuredHops > 0)
                                        _measuredHopsCache.Put(synKey4, measuredHops, synNowTicks);
                                }
                                else
                                {
                                    IpAddrKey synKey6 = IpAddrKey.FromIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo);
                                    _autoTtlCache.PutIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo, learned);
                                    _synAckAliveIps.Put(synKey6, synAliveUntil, synNowTicks);
                                    if (measuredHops > 0)
                                        _measuredHopsCache.Put(synKey6, measuredHops, synNowTicks);
                                }
                                if (!_multiSegHelloEnds.IsEmpty)
                                {
                                    MultiSegHelloState ignored;
                                    _multiSegHelloEnds.TryRemove(BuildReverseFlowKey(pkt), out ignored);
                                }
                            }
                            else if (IsTlsServerHelloPacket(buf, singleLen, pkt))
                            {
                                ObserveInboundServerHello(pkt, CurrentUtcTicks());
                            }
                            else if (IsTlsFatalAlertPacket(buf, singleLen, pkt))
                            {
                                ObserveInboundTlsFatalAlert(buf, singleLen, pkt, CurrentUtcTicks());
                            }

                            EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                passBuf, ref _mainPassBytes, passAddrs, ref _mainPassCount, passFallbackScratch);
                            continue;
                        }

                        // 1B. Lightweight Inbound Discord Voice reply tracking (hop calibration + immediate unbatched delivery for zero ping jitter!)
                        if (!addr.Outbound && pkt.Protocol == 17)
                        {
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
                            if (IsExcludedDohDest(pkt) ||
                                PolymorphicStealthCodec.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort) ||
                                TelegramWssFront.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort))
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
                            if (PolymorphicStealthCodec.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort) ||
                                TelegramWssFront.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort))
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

        private static bool IsTlsFatalAlertPacket(byte[] buf, int len, ParsedPacket pkt)
        {
            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;
            if (plen < 7 || off + 7 > len) return false;
            return buf[off] == 0x15 && buf[off + 1] == 0x03 &&
                   buf[off + 3] == 0x00 && buf[off + 4] == 0x02 &&
                   buf[off + 5] == 0x02;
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
            bool isSyn = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                         (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0;
            bool isFin = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0;
            long nowTicks = DateTime.UtcNow.Ticks;

            TelegramNatEntry entry;
            if (isSyn || !_telegramNatTable.TryGetValue(clientPort, out entry))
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
                _telegramNatTable[clientPort] = entry;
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
                if (_telegramNatTable.TryGetValue(clientPort, out current) && ReferenceEquals(current, entry))
                {
                    TelegramNatEntry removed;
                    _telegramNatTable.TryRemove(clientPort, out removed);
                }
            }
            return true;
        }

        private bool HandleTelegramBridgeReply(IntPtr h, byte[] buf, int recvLen, in ParsedPacket pkt, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.DstPort;
            TelegramNatEntry entry;
            if (!_telegramNatTable.TryGetValue(clientPort, out entry))
                return false;

            long nowTicks = DateTime.UtcNow.Ticks;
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
                if (_telegramNatTable.TryGetValue(clientPort, out current) && ReferenceEquals(current, entry))
                {
                    TelegramNatEntry removed;
                    _telegramNatTable.TryRemove(clientPort, out removed);
                }
            }
            return true;
        }

        private void PruneTelegramNatTable()
        {
            if (_telegramNatTable.IsEmpty) return;
            long now = DateTime.UtcNow.Ticks;
            long idleCutoff = now - TimeSpan.FromMinutes(TelegramNatIdleEvictionMinutes).Ticks;
            long finGraceCutoff = now - TimeSpan.FromSeconds(TelegramNatFinGraceSeconds).Ticks;
            foreach (var kv in _telegramNatTable)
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

        // =========================================================================
        // Dedicated HyperDesync Shadow-NAT Plane (Handle 4, Priority 9, :10812)
        // =========================================================================

        private static bool MatchesHyperPreArmSuffix(string normalizedHost, string domain)
        {
            if (normalizedHost.Length == domain.Length)
                return string.Equals(normalizedHost, domain, StringComparison.Ordinal);
            return normalizedHost.Length > domain.Length &&
                   normalizedHost[normalizedHost.Length - domain.Length - 1] == '.' &&
                   normalizedHost.EndsWith(domain, StringComparison.Ordinal);
        }

        internal static bool IsGgcHyperPreArmHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            return MatchesHyperPreArmSuffix(h, "googlevideo.com") ||
                   MatchesHyperPreArmSuffix(h, "youtube.com") ||
                   MatchesHyperPreArmSuffix(h, "c.youtube.com") ||
                   MatchesHyperPreArmSuffix(h, "youtubei.googleapis.com") ||
                   MatchesHyperPreArmSuffix(h, "jnn-pa.googleapis.com") ||
                   MatchesHyperPreArmSuffix(h, "yt3.ggpht.com") ||
                   MatchesHyperPreArmSuffix(h, "i.ytimg.com") ||
                   MatchesHyperPreArmSuffix(h, "discord.com") ||
                   MatchesHyperPreArmSuffix(h, "soundcloud.com") ||
                   MatchesHyperPreArmSuffix(h, "soundcloud.cloud") ||
                   MatchesHyperPreArmSuffix(h, "sndcdn.com");
        }

        internal static bool IsPrivateOrReservedIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFFu;
            uint b1 = (ip >> 16) & 0xFFu;
            if (b0 == 0u || b0 == 10u || b0 == 25u || b0 == 26u || b0 == 127u) return true;
            if (b0 == 100u && b1 >= 64u && b1 <= 127u) return true; // CGNAT
            if (b0 == 169u && b1 == 254u) return true;              // Link-local
            if (b0 == 172u && b1 >= 16u && b1 <= 31u) return true;  // RFC1918
            if (b0 == 192u && b1 == 168u) return true;              // RFC1918
            if (b0 == 198u && (b1 == 18u || b1 == 19u)) return true;// Fake-IP benchmark range
            if (b0 >= 224u) return true;                            // Multicast / reserved
            return false;
        }

        private void SubscribeGgcPreArmEvent()
        {
            if (Interlocked.CompareExchange(ref _ggcEventSubscribed, 1, 0) == 0)
            {
                try { DohResolver.OnGgcIpResolved += OnDohGgcIpResolved; } catch { }
            }
        }

        private void UnsubscribeGgcPreArmEvent()
        {
            if (Interlocked.Exchange(ref _ggcEventSubscribed, 0) == 1)
            {
                try { DohResolver.OnGgcIpResolved -= OnDohGgcIpResolved; } catch { }
            }
        }

        private void OnDohGgcIpResolved(uint ipv4HostOrder, string host)
        {
            try
            {
                ArmHyperDesyncIpv4(ipv4HostOrder, host, true);
            }
            catch { }
        }

        private void SeedHyperArmedGgcIpsFromDohCache()
        {
            try
            {
                IspTopologyProfile prof = IspStrategyCore.ActiveProfile;
                if (prof != null && prof.IsCleanIsp) return;

                List<KeyValuePair<uint, string>> snap = DohResolver.GetCachedGgcIpv4Snapshot();
                if (snap != null)
                {
                    for (int i = 0; i < snap.Count; i++)
                    {
                        ArmHyperDesyncIpv4(snap[i].Key, snap[i].Value, true);
                    }
                }
            }
            catch { }
        }

        internal bool ArmHyperDesyncIpv4(uint ipv4HostOrder, string host, bool fromDnsPreArm)
        {
            if (!EnableHyperNatPlane) return false;
            if (fromDnsPreArm && !EnableHyperDnsPreArm) return false;
            if (ipv4HostOrder == 0u) return false;
            if (IsPrivateOrReservedIpv4(ipv4HostOrder)) return false;
            if (PacketDesyncCodec.IsTelegramDcIPv4(ipv4HostOrder)) return false;
            if (DnsResolverExcludeIPv4.Contains(ipv4HostOrder)) return false;
            if (IsKnownRussianDomesticQuicIpv4(ipv4HostOrder)) return false;

            if (!string.IsNullOrEmpty(host))
            {
                if (PacketDesyncCodec.IsPureDomesticDomain(host) ||
                    PacketDesyncCodec.IsAntiCheatDomain(host) ||
                    PacketDesyncCodec.IsPassthroughGameDomain(host) ||
                    PacketDesyncCodec.IsLocalOnlyHostname(host) ||
                    PacketDesyncCodec.IsNcsiOrConnectivityDomain(host))
                {
                    return false;
                }
            }

            if (DohResolver.IsCachedAntiCheatIpv4Fast(ipv4HostOrder) ||
                DohResolver.IsCachedDomesticOrGameIpv4Fast(ipv4HostOrder, IspGameThrottlingDetected))
            {
                return false;
            }

            if (fromDnsPreArm)
            {
                IspTopologyProfile prof = IspStrategyCore.ActiveProfile;
                if (prof != null && prof.IsCleanIsp)
                {
                    return false;
                }
            }

            long nowTicks = CurrentUtcTicks();
            IpAddrKey ipKey = IpAddrKey.FromIPv4(ipv4HostOrder);
            long domExp;
            long ignoredTs;
            if (_antiCheatIps.Count > 0 && _antiCheatIps.TryGet(ipKey, out domExp, out ignoredTs) && domExp > nowTicks)
            {
                return false;
            }
            if (_domesticOrGameIps.Count > 0 && _domesticOrGameIps.TryGet(ipKey, out domExp, out ignoredTs) && domExp > nowTicks)
            {
                return false;
            }

            if (_hyperArmedIpv4s.Count >= MaxHyperArmedIpv4Entries && !_hyperArmedIpv4s.ContainsKey(ipv4HostOrder))
            {
                PruneHyperArmedIpv4s(nowTicks);
                if (_hyperArmedIpv4s.Count >= MaxHyperArmedIpv4Entries)
                {
                    EvictOldestHalfBy(_hyperArmedIpv4s, delegate(long exp) { return exp; }, MaxHyperArmedIpv4Entries / 2);
                }
            }

            bool alreadyArmed = _hyperArmedIpv4s.ContainsKey(ipv4HostOrder);
            _hyperArmedIpv4s[ipv4HostOrder] = nowTicks + TimeSpan.FromMinutes(HyperArmedIpv4TtlMinutes).Ticks;
            IntPtr curHyper = _hyperNatHandle;
            if (!alreadyArmed ||
                curHyper == IntPtr.Zero ||
                curHyper == WinDivertNative.InvalidHandleValue ||
                !_activeHyperFilterIps.Contains(ipv4HostOrder))
            {
                ScheduleHyperNatFilterRebuild();
            }
            return true;
        }

        internal bool IsHyperDesyncArmedIpv4(uint ipv4HostOrder)
        {
            return IsHyperDesyncArmedIpv4(ipv4HostOrder, CurrentUtcTicks());
        }

        private bool IsHyperDesyncArmedIpv4(uint ipv4HostOrder, long nowTicks)
        {
            if (ipv4HostOrder == 0u || _hyperArmedIpv4s.IsEmpty) return false;
            long expiresAt;
            if (_hyperArmedIpv4s.TryGetValue(ipv4HostOrder, out expiresAt))
            {
                if (expiresAt > nowTicks) return true;
                long removed;
                _hyperArmedIpv4s.TryRemove(ipv4HostOrder, out removed);
            }
            return false;
        }

        private void PruneHyperArmedIpv4s(long nowTicks)
        {
            if (_hyperArmedIpv4s.IsEmpty) return;
            foreach (KeyValuePair<uint, long> kv in _hyperArmedIpv4s)
            {
                if (kv.Value <= nowTicks)
                {
                    long rem;
                    _hyperArmedIpv4s.TryRemove(kv.Key, out rem);
                }
            }
        }

        private uint LookupHyperOrigDstIpv4(ushort clientPort)
        {
            HyperNatEntry entry;
            if (_hyperNatTable.TryGetValue(clientPort, out entry) && entry != null)
            {
                return entry.OrigDstIp;
            }
            return 0u;
        }

        /// <summary>
        /// Dedicated HyperDesync Shadow-NAT Plane loop (Handle 4, Priority 9):
        /// Scoped strictly to armed IPv4s via dynamic BPF + batched WinDivertRecvEx / WinDivertSendEx.
        /// Strict Safe NAT Invariant: ONLY intercepts armed IPv4 :443 new SYNs and already-NATted flows;
        /// orphaned replies from :10812 destined to non-private IPs are dropped instead of leaked.
        /// </summary>
        private void HyperNatCaptureLoop(IntPtr expectedHandle)
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            byte[] recvBuf = new byte[131072];
            byte[] pktScratch = new byte[65536];
            byte[] passBuf = new byte[131072];
            byte[] passFallbackScratch = new byte[65536];
            WinDivertAddress[] recvAddrs = new WinDivertAddress[32];
            WinDivertAddress[] passAddrs = new WinDivertAddress[32];
            int passBytes = 0;
            int passCount = 0;
            bool useLegacyRecv = false;
            int errStreak = 0;
            int insBufStreak = 0;

            while (_running)
            {
                try
                {
                    IntPtr h = expectedHandle;
                    if (h == IntPtr.Zero || h == WinDivertNative.InvalidHandleValue || _hyperNatHandle != h) break;

                    uint recvLen;
                    int pktCount;
                    int recvErr;
                    if (!ReceiveBatchWithFallback(h, recvBuf, recvAddrs, ref useLegacyRecv, out recvLen, out pktCount, out recvErr))
                    {
                        if (!_running || _hyperNatHandle != h)
                            break;
                        if (IsFatalWinDivertError(recvErr))
                        {
                            _fatalWorkerExit = true;
                            _workerNeedsSelfHeal = true;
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
                            _workerNeedsSelfHeal = true;
                            break;
                        }
                        if (errStreak > 16) Thread.Sleep(1);
                        continue;
                    }
                    errStreak = 0;
                    insBufStreak = 0;
                    if (_hyperNatHandle == h)
                    {
                        Interlocked.Exchange(ref _hyperProcStartTicks, DateTime.UtcNow.Ticks);
                    }
                    try
                    {
                        NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
                        RefreshVpnSymbiosisIfNeeded(false);

                        int offset = 0;
                        passBytes = 0;
                        passCount = 0;
                        int reframerPort = _hyperReframer != null ? _hyperReframer.Port : HyperDesyncReframer.DefaultPort;

                        for (int pi = 0; pi < pktCount && offset < (int)recvLen; pi++)
                        {
                            int remaining = (int)recvLen - offset;
                            bool isLast = (pi == pktCount - 1);
                            int singleLen = pktCount == 1
                                ? (int)recvLen
                                : PacketDesyncCodec.DetermineBatchPacketLength(recvBuf, offset, remaining, isLast);
                            if (singleLen <= 0 || singleLen > remaining)
                            {
                                if (ShouldFallbackToSingleRecvOnBatchLen(pktCount, singleLen, ref useLegacyRecv))
                                {
                                    Interlocked.Increment(ref _lsoBatchFallbackCount);
                                    if (isLast && remaining >= 20) singleLen = remaining;
                                    else break;
                                }
                                else
                                {
                                    break;
                                }
                            }

                            int pktStart = offset;
                            WinDivertAddress addr = recvAddrs[pi];
                            offset += singleLen;

                            if (ShouldPassthroughForVpn(addr.NetworkIfIdx) ||
                                (_hyperNatTable.IsEmpty && _hyperArmedIpv4s.IsEmpty))
                            {
                                EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                    passBuf, ref passBytes, passAddrs, ref passCount, passFallbackScratch);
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
                                if (!ParsedPacket.TryParse(buf, singleLen, out pkt) ||
                                    pkt.Protocol != 6 ||
                                    !addr.Outbound ||
                                    pkt.IsIPv6)
                                {
                                    EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                        passBuf, ref passBytes, passAddrs, ref passCount, passFallbackScratch);
                                    continue;
                                }

                                // 1. Outbound replies from local HyperDesyncReframer (:10812) -> rewrite back to client;
                                //    drop orphaned :10812 packets destined to non-private IPs instead of leaking via SendRaw.
                                if (pkt.SrcPort == reframerPort)
                                {
                                    FlushPassthroughBatch(h, null, passBuf, ref passBytes, passAddrs, ref passCount, passFallbackScratch);
                                    if (HandleHyperReframerReply(h, buf, singleLen, pkt, ref addr))
                                        continue;
                                    if (!IsPrivateOrReservedIpv4(pkt.IPv4DstAddr))
                                        continue;
                                    SendRaw(h, null, buf, (uint)singleLen, ref addr);
                                    continue;
                                }

                                // 2. Outbound IPv4 TCP :443 -> Safe Selective Shadow-NAT
                                if (pkt.DstPort == 443 &&
                                    _hyperReframer != null &&
                                    _hyperReframer.IsRunning &&
                                    !HyperDesyncReframer.IsOwnOutboundPort(pkt.SrcPort, pkt.IPv4DstAddr) &&
                                    !PolymorphicStealthCodec.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IPv4DstAddr, pkt.DstPort) &&
                                    !TelegramWssFront.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IPv4DstAddr, pkt.DstPort))
                                {
                                    FlushPassthroughBatch(h, null, passBuf, ref passBytes, passAddrs, ref passCount, passFallbackScratch);
                                    if (HandleHyperOutboundNat(h, buf, singleLen, pkt, (ushort)reframerPort, ref addr))
                                        continue;
                                }

                                EnqueueOrSendPassthroughSlice(h, null, recvBuf, pktStart, singleLen, ref addr, pktCount,
                                    passBuf, ref passBytes, passAddrs, ref passCount, passFallbackScratch);
                            }
                            catch
                            {
                                try
                                {
                                    FlushPassthroughBatch(h, null, passBuf, ref passBytes, passAddrs, ref passCount, passFallbackScratch);
                                    SendRaw(h, null, buf, (uint)singleLen, ref addr);
                                }
                                catch { }
                            }
                        }

                        FlushPassthroughBatch(h, null, passBuf, ref passBytes, passAddrs, ref passCount, passFallbackScratch);
                    }
                    finally
                    {
                        if (_hyperNatHandle == h)
                        {
                            long hyperDone = DateTime.UtcNow.Ticks;
                            Interlocked.Exchange(ref _hyperProcStartTicks, 0);
                            Interlocked.Exchange(ref _hyperHeartbeatTicks, hyperDone);
                        }
                    }
                }
                catch
                {
                    if (_hyperNatHandle == expectedHandle)
                    {
                        Interlocked.Exchange(ref _hyperProcStartTicks, 0);
                    }
                    if (!_running) break;
                    try { Thread.Sleep(1); } catch { }
                }
            }
        }

        internal bool EvaluateHyperNatSynDecisionForTest(byte[] buf, int len, ParsedPacket pkt, long nowTicks)
        {
            if (pkt.IsIPv6 || pkt.Protocol != 6 || pkt.DstPort != 443) return false;
            if (HyperDesyncReframer.IsOwnOutboundPort(pkt.SrcPort, pkt.IPv4DstAddr)) return false;
            bool isSyn = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                         (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0;
            if (!isSyn)
            {
                HyperNatEntry existing;
                return _hyperNatTable.TryGetValue(pkt.SrcPort, out existing) &&
                       existing != null &&
                       existing.OrigDstIp == pkt.IPv4DstAddr;
            }
            return IsHyperDesyncArmedIpv4(pkt.IPv4DstAddr, nowTicks) &&
                   !PacketDesyncCodec.IsExcludedOrPrivateIp(buf, pkt) &&
                   !PacketDesyncCodec.IsTelegramDcIPv4(pkt.IPv4DstAddr) &&
                   !DnsResolverExcludeIPv4.Contains(pkt.IPv4DstAddr) &&
                   !IsAntiCheatIp(pkt, nowTicks) &&
                   !IsDomesticOrGameIp(pkt, nowTicks);
        }

        private bool HandleHyperOutboundNat(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ushort reframerPort, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.SrcPort;
            bool isSyn = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagSyn) != 0 &&
                         (pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0;
            bool isFin = (pkt.TcpFlags & PacketDesyncCodec.TcpFlagFin) != 0;
            long nowTicks = CurrentUtcTicks();

            HyperNatEntry entry = null;
            if (!isSyn)
            {
                if (!_hyperNatTable.TryGetValue(clientPort, out entry) || entry == null || entry.OrigDstIp != pkt.IPv4DstAddr)
                {
                    return false; // Existing non-NAT flow -> immediate passthrough!
                }
                Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
            }
            else
            {
                bool eligible = IsHyperDesyncArmedIpv4(pkt.IPv4DstAddr, nowTicks) &&
                    !PacketDesyncCodec.IsExcludedOrPrivateIp(buf, pkt) &&
                    !PacketDesyncCodec.IsTelegramDcIPv4(pkt.IPv4DstAddr) &&
                    !DnsResolverExcludeIPv4.Contains(pkt.IPv4DstAddr) &&
                    !IsAntiCheatIp(pkt, nowTicks) &&
                    !IsDomesticOrGameIp(pkt, nowTicks);
                if (!eligible)
                {
                    HyperNatEntry stale;
                    if (_hyperNatTable.TryGetValue(clientPort, out stale))
                    {
                        _hyperNatTable.TryRemove(clientPort, out stale);
                    }
                    return false; // Non-armed / excluded / game / TG / DoH -> immediate passthrough!
                }

                if (_hyperNatTable.Count > 4096) PruneHyperNatTable();
                entry = new HyperNatEntry
                {
                    OrigSrcIp = pkt.IPv4SrcAddr,
                    OrigDstIp = pkt.IPv4DstAddr,
                    OrigDstPort = pkt.DstPort,
                    LastActivityTicks = nowTicks,
                    FinSeenTicks = 0
                };
                _hyperNatTable[clientPort] = entry;
            }

            if (isFin && Interlocked.Read(ref entry.FinSeenTicks) == 0)
            {
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);
            }

            if (pkt.PayloadLength > MaxInboundNatTcpPayload)
            {
                PacketDesyncCodec.SegmentIpv4TcpNatPacketInto(buf, recvLen, pkt,
                    entry.OrigDstIp, clientPort,
                    entry.OrigSrcIp, reframerPort,
                    MaxInboundNatTcpPayload, _hyperPool);
                if (_hyperPool.ActionList.Count == 0) return false;
                SendBatch(h, null, _hyperPool.ActionList, false, 6, false, ref addr, _hyperBatchBuf, _hyperBatchAddrs);
            }
            else
            {
                int exactLen = pkt.TotalLength;
                if (!PacketDesyncCodec.RewriteIpv4TcpNat(buf, exactLen,
                    entry.OrigDstIp, clientPort,
                    entry.OrigSrcIp, reframerPort))
                {
                    return false;
                }
                InjectInboundPacket(h, null, buf, exactLen, false, 6, ref addr, true);
            }

            if ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagRst) != 0)
            {
                HyperNatEntry current;
                if (_hyperNatTable.TryGetValue(clientPort, out current) && ReferenceEquals(current, entry))
                {
                    HyperNatEntry removed;
                    _hyperNatTable.TryRemove(clientPort, out removed);
                }
            }
            return true;
        }

        private bool HandleHyperReframerReply(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.DstPort;
            HyperNatEntry entry;
            if (!_hyperNatTable.TryGetValue(clientPort, out entry) || entry == null || entry.OrigDstIp != pkt.IPv4DstAddr)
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
                    MaxInboundNatTcpPayload, _hyperPool);
                if (_hyperPool.ActionList.Count == 0) return false;
                SendBatch(h, null, _hyperPool.ActionList, false, 6, false, ref addr, _hyperBatchBuf, _hyperBatchAddrs);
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
                HyperNatEntry current;
                if (_hyperNatTable.TryGetValue(clientPort, out current) && ReferenceEquals(current, entry))
                {
                    HyperNatEntry removed;
                    _hyperNatTable.TryRemove(clientPort, out removed);
                }
            }
            return true;
        }

        private void PruneHyperNatTable()
        {
            if (_hyperNatTable.IsEmpty) return;
            long now = CurrentUtcTicks();
            long idleCutoff = now - TimeSpan.FromMinutes(HyperNatIdleEvictionMinutes).Ticks;
            long finGraceCutoff = now - TimeSpan.FromSeconds(HyperNatFinGraceSeconds).Ticks;
            foreach (KeyValuePair<ushort, HyperNatEntry> kv in _hyperNatTable)
            {
                HyperNatEntry val = kv.Value;
                if (val == null)
                {
                    HyperNatEntry igNull;
                    _hyperNatTable.TryRemove(kv.Key, out igNull);
                    continue;
                }
                long lastAct = Interlocked.Read(ref val.LastActivityTicks);
                long finSeen = Interlocked.Read(ref val.FinSeenTicks);
                bool finExpired = (finSeen != 0 && finSeen < finGraceCutoff && lastAct < finGraceCutoff);
                if (finExpired || lastAct < idleCutoff)
                {
                    HyperNatEntry ignored;
                    _hyperNatTable.TryRemove(kv.Key, out ignored);
                }
            }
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
            _domesticOrGameIps.Clear();
            _autoLearnedBlockedIps.Clear();
            _autoLearnedBlockedHosts.Clear();
            _urgOobBypassedIps.Clear();
            _urgOobBypassedHosts.Clear();
            _hostStrategyTiers.Clear();
            _recentUnknownHellos.Clear();
            _establishedTlsFlows.Clear();
            _multiSegHelloEnds.Clear();
            _voiceFlowStates.Clear();
            _gameUdpHandshakeStates.Clear();
            _lastClientHelloSeqByFlow.Clear();
            _pendingGameDnsQueries.Clear();
            StopDnsTimeoutTimer();
            _rescuedGameDnsHosts.Clear();
            _blackholedGgcIps.Clear();
            _hyperNatTable.Clear();
            _hyperArmedIpv4s.Clear();
            _synAckAliveIps.Clear();
            Volatile.Write(ref _lastFastFailRstLenForTest, 0);
            Interlocked.Exchange(ref _blackholedGgcFastFailsCount, 0);
            Interlocked.Exchange(ref _deadGgcDnsRewritesCount, 0);
            Interlocked.Exchange(ref _failedInboundInjections, 0);
            Interlocked.Exchange(ref _lastFailedInboundLogTicks, 0);
            Interlocked.Exchange(ref _lsoBatchFallbackCount, 0);
            Interlocked.Exchange(ref _tlsFatalAlertsObserved, 0);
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

        internal static bool ShouldRescueGameDnsReplyForTest(string qname, int routerRcode)
        {
            return (routerRcode == 3 || routerRcode == 2) && DohResolver.ShouldRescueGameDns(qname);
        }

        internal static bool ShouldRescueEmptyAGameDnsReplyForTest(
            string qname, ushort qtype, int routerRcode, int v4Count, bool isDohFallback)
        {
            return !isDohFallback && qtype == 1 && routerRcode == 0 && v4Count == 0 &&
                DohResolver.ShouldRescueGameDns(qname);
        }

        private void TrackPendingGameDnsQuery(ushort txId, byte[] buf, int singleLen, in ParsedPacket pkt, in WinDivertAddress addr,
            string qname, ushort qtype, long nowTicks, bool isDohFallback = false)
        {
            if (_pendingGameDnsQueries.Count >= PendingDnsQueryMaxEntries)
            {
                long cutoff = nowTicks - TimeSpan.FromSeconds(4).Ticks;
                foreach (var kv in _pendingGameDnsQueries)
                {
                    if (kv.Value.SentTicks < cutoff)
                    {
                        PendingGameDnsQuery ignored;
                        _pendingGameDnsQueries.TryRemove(kv.Key, out ignored);
                    }
                }
                if (_pendingGameDnsQueries.Count >= PendingDnsQueryMaxEntries) EvictHalf(_pendingGameDnsQueries);
            }

            byte[] pktCopy = new byte[singleLen];
            Buffer.BlockCopy(buf, 0, pktCopy, 0, singleLen);
            byte[] querySlice = new byte[pkt.PayloadLength];
            Buffer.BlockCopy(buf, pkt.PayloadOffset, querySlice, 0, pkt.PayloadLength);
            ulong dnsKey = BuildPendingDnsKey(txId, pkt.SrcPort, pkt.IsIPv6);
            _pendingGameDnsQueries[dnsKey] = new PendingGameDnsQuery
            {
                OrigQueryPacket = pktCopy,
                QuerySlice = querySlice,
                OrigQueryParsed = pkt,
                Addr = addr,
                Qname = qname,
                Qtype = qtype,
                SentTicks = nowTicks,
                IsDohFallback = isDohFallback
            };
            ArmDnsTimeoutTimerIfRunning();
        }

        private void ArmDnsTimeoutTimerIfRunning()
        {
            if (!_running) return;
            if (Interlocked.CompareExchange(ref _dnsTimeoutTimerArmed, 1, 0) != 0) return;
            lock (_dnsTimeoutTimerLock)
            {
                if (!_running)
                {
                    Interlocked.Exchange(ref _dnsTimeoutTimerArmed, 0);
                    return;
                }
                if (_dnsTimeoutTimer == null)
                {
                    _dnsTimeoutTimer = new Timer(_ => SweepTimedOutPendingDnsQueries(), null, 175, 175);
                }
                else
                {
                    try { _dnsTimeoutTimer.Change(175, 175); } catch { }
                }
            }
        }

        private void StopDnsTimeoutTimer()
        {
            Interlocked.Exchange(ref _dnsTimeoutTimerArmed, 0);
            lock (_dnsTimeoutTimerLock)
            {
                if (_dnsTimeoutTimer != null)
                {
                    try { _dnsTimeoutTimer.Dispose(); } catch { }
                    _dnsTimeoutTimer = null;
                }
            }
        }

        private void SweepTimedOutPendingDnsQueries()
        {
            if (!_running || _pendingGameDnsQueries.IsEmpty)
            {
                lock (_dnsTimeoutTimerLock)
                {
                    if (_pendingGameDnsQueries.IsEmpty && _dnsTimeoutTimer != null)
                    {
                        try { _dnsTimeoutTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                        Interlocked.Exchange(ref _dnsTimeoutTimerArmed, 0);
                    }
                }
                return;
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            long rescueThreshold = TimeSpan.FromMilliseconds(PendingDnsTimeoutRescueMs).Ticks;
            long maxAge = TimeSpan.FromSeconds(4).Ticks;

            foreach (var kv in _pendingGameDnsQueries)
            {
                PendingGameDnsQuery item = kv.Value;
                if (item == null) continue;
                long age = nowTicks - item.SentTicks;
                if (age < rescueThreshold) continue;

                PendingGameDnsQuery removed;
                if (!_pendingGameDnsQueries.TryRemove(kv.Key, out removed) || removed == null) continue;
                if (age > maxAge) continue;
                if (!UseProactiveDoh && !AllowThirdPartyDnsFallback) continue;
                if (string.IsNullOrEmpty(removed.Qname) || removed.QuerySlice == null || removed.OrigQueryPacket == null) continue;
                if (Interlocked.Increment(ref _pendingDnsTasks) > 96)
                {
                    Interlocked.Decrement(ref _pendingDnsTasks);
                    continue;
                }

                ushort reqTxId = (ushort)(kv.Key & 0xFFFFu);
                string reqQname = removed.Qname;
                ushort reqQtype = removed.Qtype;
                byte[] querySlice = removed.QuerySlice;
                byte[] origQueryBuf = removed.OrigQueryPacket;
                ParsedPacket origQueryPkt = removed.OrigQueryParsed;
                WinDivertAddress queryAddr = removed.Addr;
                bool isDiscordRescue = PacketDesyncCodec.IsDiscordHost(reqQname);

                Task.Run(async () =>
                {
                    try
                    {
                        byte[] wireResp = await DohResolver.ResolveDnsPacketWireAsync(querySlice, reqQname, reqQtype, 2200).ConfigureAwait(false);
                        if (wireResp != null && wireResp.Length >= 12)
                        {
                            int dohRcode = wireResp[3] & 0x0F;
                            if (dohRcode == 0)
                            {
                                DohResolver.MarkDynamicPoisonedDomain(reqQname);
                            }
                            if (isDiscordRescue)
                            {
                                RegisterDiscordVoiceIpsFromDns(wireResp, wireResp.Length);
                            }
                            byte[] replyPkt = PacketDesyncCodec.BuildInboundDnsReplyPacket(origQueryBuf, origQueryPkt, wireResp, reqTxId);
                            if (replyPkt != null)
                            {
                                InjectInboundDnsReply(_dnsHandle, _dnsSendLock, replyPkt, replyPkt.Length, origQueryPkt.IsIPv6, ref queryAddr);
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        Interlocked.Decrement(ref _pendingDnsTasks);
                    }
                });
            }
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
                if (_telegramNatTable.IsEmpty && _hyperNatTable.IsEmpty && _hyperArmedIpv4s.IsEmpty &&
                    _hostStrategyTiers.IsEmpty && _autoLearnedBlockedHosts.IsEmpty && _urgOobBypassedHosts.IsEmpty &&
                    _rescuedGameDnsHosts.IsEmpty && _multiSegHelloEnds.IsEmpty && _lastClientHelloSeqByFlow.IsEmpty &&
                    _voiceFlowStates.IsEmpty && _gameUdpHandshakeStates.IsEmpty && _pendingGameDnsQueries.IsEmpty &&
                    _recentUnknownHellos.IsEmpty && _establishedTlsFlows.IsEmpty && _recentRstHostWindows.IsEmpty && !IspGameThrottlingDetected)
                {
                    IspStrategyCore.PruneStaleEntries();
                    Interlocked.Increment(ref _lastReaperRunCountForTest);
                    return;
                }

                long nowTicks = DateTime.UtcNow.Ticks;
                if (!_telegramNatTable.IsEmpty)
                {
                    PruneTelegramNatTable();
                    if (_telegramNatTable.Count > 4096)
                    {
                        EvictOldestHalfBy(_telegramNatTable, e => e.LastActivityTicks, 2048);
                    }
                }
                if (!_hyperNatTable.IsEmpty)
                {
                    PruneHyperNatTable();
                    if (_hyperNatTable.Count > 4096)
                    {
                        EvictOldestHalfBy(_hyperNatTable, delegate(HyperNatEntry e) { return Interlocked.Read(ref e.LastActivityTicks); }, 2048);
                    }
                }
                if (!_hyperArmedIpv4s.IsEmpty)
                {
                    PruneHyperArmedIpv4s(nowTicks);
                    if (_hyperArmedIpv4s.Count > MaxHyperArmedIpv4Entries)
                    {
                        EvictOldestHalfBy(_hyperArmedIpv4s, delegate(long exp) { return exp; }, MaxHyperArmedIpv4Entries / 2);
                    }
                }

                if (!_hostStrategyTiers.IsEmpty)
                {
                    foreach (var kv in _hostStrategyTiers)
                    {
                        if (kv.Value.ExpiresAtTicks <= nowTicks)
                        {
                            HostTierEntry rem;
                            _hostStrategyTiers.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_hostStrategyTiers.Count > 1024) EvictHalf(_hostStrategyTiers);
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
                if (!_urgOobBypassedHosts.IsEmpty)
                {
                    foreach (var kv in _urgOobBypassedHosts)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long rem;
                            _urgOobBypassedHosts.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_urgOobBypassedHosts.Count > 1024) EvictHalf(_urgOobBypassedHosts);
                }
                if (!_rescuedGameDnsHosts.IsEmpty)
                {
                    foreach (var kv in _rescuedGameDnsHosts)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long rem;
                            _rescuedGameDnsHosts.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_rescuedGameDnsHosts.Count > 512) EvictHalf(_rescuedGameDnsHosts);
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
                if (!_pendingGameDnsQueries.IsEmpty)
                {
                    long dnsCutoff = nowTicks - TimeSpan.FromSeconds(4).Ticks;
                    foreach (var kv in _pendingGameDnsQueries)
                    {
                        if (kv.Value.SentTicks < dnsCutoff)
                        {
                            PendingGameDnsQuery rem;
                            _pendingGameDnsQueries.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_pendingGameDnsQueries.Count > PendingDnsQueryMaxEntries) EvictHalf(_pendingGameDnsQueries);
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
                MaybeDecayIspGameThrottling(nowTicks);
                IspStrategyCore.PruneStaleEntries();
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

        private void MarkRescuedGameDnsHost(string qname, long nowTicks)
        {
            if (string.IsNullOrEmpty(qname)) return;
            if (_rescuedGameDnsHosts.Count > 512)
            {
                foreach (var kv in _rescuedGameDnsHosts)
                {
                    if (kv.Value <= nowTicks)
                    {
                        long rem;
                        _rescuedGameDnsHosts.TryRemove(kv.Key, out rem);
                    }
                }
                if (_rescuedGameDnsHosts.Count > 512) EvictHalf(_rescuedGameDnsHosts);
            }
            _rescuedGameDnsHosts[qname] = nowTicks + TimeSpan.FromMinutes(30).Ticks;
        }

        private bool IsRescuedGameDnsHost(string qname, long nowTicks)
        {
            if (string.IsNullOrEmpty(qname) || _rescuedGameDnsHosts.IsEmpty) return false;
            long exp;
            if (_rescuedGameDnsHosts.TryGetValue(qname, out exp))
            {
                if (exp > nowTicks) return true;
                long rem;
                _rescuedGameDnsHosts.TryRemove(qname, out rem);
            }
            return false;
        }

        private void InjectInboundDnsReply(IntPtr h, object sendLock, byte[] pkt, int len, bool isIPv6, ref WinDivertAddress baseAddr)
        {
            if (pkt != null && len >= (isIPv6 ? 40 : 20))
            {
                pkt[isIPv6 ? 7 : 8] = 117; // Exclude from inbound DnsCaptureFilter to guarantee zero re-capture
                PacketDesyncCodec.UpdateChecksums(pkt, len);
            }
            InjectInboundPacket(h, sendLock, pkt, len, isIPv6, 17, ref baseAddr, checksumsAlreadyValid: true);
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
            if (_multiSegHelloEnds.IsEmpty) return;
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

        private void ObserveInboundTlsFatalAlert(byte[] buf, int len, ParsedPacket pkt, long nowTicks)
        {
            Interlocked.Increment(ref _tlsFatalAlertsObserved);
            ulong revKey = BuildReverseFlowKey(pkt);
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
            string ipStr = FormatFlowIpKey(pending.DstIp);
            KernelTlsStrategy failedStrat = (pending.TierUsed == 0)
                ? KernelTlsStrategy.FakeLessCompactDisorder
                : (pending.HasContStrategy ? pending.ContStrategyUsed : pending.StrategyUsed);
            KernelTlsStrategy nextStrat = IspStrategyCore.RotateStrategyOnFailure(pending.Host, ipStr, failedStrat);
            if (alertDesc == 0x32 &&
                (failedStrat == KernelTlsStrategy.ExactSeqBadAckSplit ||
                 failedStrat == KernelTlsStrategy.ExactSeqNoAckFlagSplit ||
                 failedStrat == KernelTlsStrategy.ExactSeqBadSumDisorder ||
                 failedStrat == KernelTlsStrategy.SeqOverlapAndMultiFooling))
            {
                // Strict TLS 1.2/Envoy/GFE server returned decode_error (0x32): suggest fake-less S5 WITHOUT locking it untested for 6h!
                nextStrat = KernelTlsStrategy.FakeLessMicroInOrder;
            }
            Interlocked.Increment(ref _strategyRotationsCount);

            bool armedHyper = false;
            if (!pkt.IsIPv6 && pkt.IPv4SrcAddr != 0u)
            {
                armedHyper = ArmHyperDesyncIpv4(pkt.IPv4SrcAddr, pending.Host, false);
            }
            if (!armedHyper && pending.UsedUrgOob)
            {
                MarkUrgOobBypassed(pending.Host, pending.DstIp, nowTicks);
            }

            Log("Авто-DPI: TLS Fatal Alert (0x" + alertDesc.ToString("X2") + ") от " +
                (string.IsNullOrEmpty(pending.Host) ? ipStr : pending.Host) +
                " — переход на " + nextStrat + (armedHyper ? " + HyperDesync." : "."));
        }

        private void ObserveInboundServerHello(in ParsedPacket pkt, long nowTicks)
        {
            long shAliveUntil = nowTicks + TimeSpan.FromMinutes(30).Ticks;
            if (!pkt.IsIPv6 && pkt.IPv4SrcAddr != 0u)
            {
                _synAckAliveIps.Put(IpAddrKey.FromIPv4(pkt.IPv4SrcAddr), shAliveUntil, nowTicks);
            }
            else if (pkt.IsIPv6)
            {
                _synAckAliveIps.Put(IpAddrKey.FromIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo), shAliveUntil, nowTicks);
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
            if (!pkt.IsIPv6 && pkt.IPv4SrcAddr != 0)
            {
                IspStrategyCore.ClearBlackholedTcp443Ip(pkt.IPv4SrcAddr);
                if (DohResolver.IsGgcSiblingKnownDead(pkt.IPv4SrcAddr))
                {
                    DohResolver.MarkGgcSiblingAlive(pkt.IPv4SrcAddr);
                }
            }
            if (!_blackholedGgcIps.IsEmpty)
            {
                IpAddrKey srcIpKey = pkt.IsIPv6
                    ? IpAddrKey.FromIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo)
                    : IpAddrKey.FromIPv4(pkt.IPv4SrcAddr);
                BlackholedGgcEntry clearedBh;
                _blackholedGgcIps.TryRemove(srcIpKey, out clearedBh);
            }

            if (_recentUnknownHellos.IsEmpty) return;

            PendingUnknownHello pending;
            if (_recentUnknownHellos.TryRemove(revKey, out pending) && pending.TierUsed > 0)
            {
                if (!pkt.IsIPv6 && pkt.IPv4SrcAddr != 0 && !string.IsNullOrEmpty(pending.Host) &&
                    (DohResolver.IsClusterPinnedGgcHost(pending.Host) ||
                     pending.Host.EndsWith(".googlevideo.com", StringComparison.OrdinalIgnoreCase)))
                {
                    DohResolver.MarkGgcSiblingAlive(pkt.IPv4SrcAddr);
                }
                if (pending.IsUnescalatedGame)
                {
                    return; // Never lock S0 for un-escalated 0-fake game splits so IspGameThrottlingDetected escalation to S1 remains clean
                }
                if (!string.IsNullOrEmpty(pending.Host) &&
                    (PacketDesyncCodec.IsPureDomesticDomain(pending.Host) ||
                     PacketDesyncCodec.IsAntiCheatDomain(pending.Host)))
                {
                    return;
                }

                string ipStr = FormatFlowIpKey(pending.DstIp);
                KernelTlsStrategy wonStrategy = pending.HasContStrategy ? pending.ContStrategyUsed : pending.StrategyUsed;
                bool isStrictCdn = (!string.IsNullOrEmpty(pending.Host) &&
                                    (PacketDesyncCodec.IsStrictTspuTargetHost(pending.Host) ||
                                     pending.Host.EndsWith(".googlevideo.com", StringComparison.OrdinalIgnoreCase)));
                if (isStrictCdn)
                {
                    IspStrategyCore.RecordProvisionalSuccess(pending.Host, ipStr, wonStrategy);
                }
                else
                {
                    IspStrategyCore.RecordStrategySuccess(pending.Host, ipStr, wonStrategy);
                }
                if (_establishedTlsFlows.Count >= 1024) EvictHalf(_establishedTlsFlows);
                _establishedTlsFlows[revKey] = new EstablishedTlsFlow
                {
                    Host = pending.Host,
                    DstIp = pending.DstIp,
                    StrategyUsed = wonStrategy,
                    EstablishedTicks = nowTicks,
                    UsedUrgOob = pending.UsedUrgOob
                };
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
            Log("Авто-DPI: 30-минутный сброс флага игрового дросселирования — фоновая перепроверка...");
            if (_running)
            {
                StartBackgroundGameIspProbe(msg =>
                {
                    GameBypassAutoTriggered = true;
                    Log(msg);
                });
            }
            return true;
        }

        internal void SetIspGameThrottlingTimestampForTest(long setUtcTicks)
        {
            Volatile.Write(ref _ispGameThrottlingSetUtcTicks, setUtcTicks);
            IspGameThrottlingDetected = true;
        }

        private void ObserveInboundTcpRst(in ParsedPacket pkt, long nowTicks)
        {
            if (!pkt.IsIPv6 && pkt.DstPort > 0)
            {
                PolymorphicStealthCodec.NotifyExternalPortReuseOrRst(pkt.DstPort, pkt.IPv4SrcAddr, pkt.SrcPort);
            }
            ulong revKey = BuildReverseFlowKey(pkt);
            bool wasMultiSegFlow = false;
            if (!_multiSegHelloEnds.IsEmpty)
            {
                MultiSegHelloState ignored;
                wasMultiSegFlow = _multiSegHelloEnds.TryRemove(revKey, out ignored);
            }
            if (!_lastClientHelloSeqByFlow.IsEmpty)
            {
                LastHelloSeqEntry ignoredSeq;
                _lastClientHelloSeqByFlow.TryRemove(revKey, out ignoredSeq);
            }
            if (!pkt.IsIPv6 && pkt.IPv4SrcAddr != 0)
            {
                IspStrategyCore.ClearBlackholedTcp443Ip(pkt.IPv4SrcAddr);
            }
            if (!_blackholedGgcIps.IsEmpty)
            {
                IpAddrKey srcIpKey = pkt.IsIPv6
                    ? IpAddrKey.FromIPv6(pkt.IPv6SrcAddrHi, pkt.IPv6SrcAddrLo)
                    : IpAddrKey.FromIPv4(pkt.IPv4SrcAddr);
                BlackholedGgcEntry clearedBh;
                _blackholedGgcIps.TryRemove(srcIpKey, out clearedBh);
            }

            if (_recentUnknownHellos.IsEmpty)
            {
                // Mid-stream 16KB TSPU RST after ServerHello -> rotate via RecordMidStreamThrottle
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
                    byte rstHops = PacketDesyncCodec.ComputeMeasuredHops(pkt.Ttl);
                    bool ttlMismatch = hasSynAckHops && synAckHops > 0 && rstHops > 0 && Math.Abs((int)rstHops - (int)synAckHops) >= 2;
                    bool signatureFakeRst = ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0 && (pkt.TcpWindow == 0 || pkt.IpId == 0)) ||
                        (pkt.TcpWindow == 0 && pkt.IpId == 0);
                    bool confirmedDpiRst = ttlMismatch || signatureFakeRst;

                    string ipStr = FormatFlowIpKey(pending.DstIp);
                    string rstKey = !string.IsNullOrEmpty(pending.Host) ? pending.Host : ipStr;
                    int rstCountInWindow = RecordRstBurstAndGetCount(rstKey, nowTicks);
                    if (!confirmedDpiRst && rstCountInWindow < 2)
                    {
                        return;
                    }

                    // Cold-start DPI RST auto-arming into Layer 2 HyperDesync
                    if (confirmedDpiRst && !pkt.IsIPv6 && pkt.IPv4SrcAddr != 0u)
                    {
                        ArmHyperDesyncIpv4(pkt.IPv4SrcAddr, pending.Host, false);
                    }

                    // v6.7: Immediately penalize RST-dropping/throttled edge IPv4 POP in DohResolver
                    // so subsequent DNS queries rank the fastest healthy POP first.
                    if (!pkt.IsIPv6 && pkt.IPv4SrcAddr != 0)
                    {
                        DohResolver.RecordPopHealthFeedback(pkt.IPv4SrcAddr, -1, true);
                        if ((confirmedDpiRst || rstCountInWindow >= 2) &&
                            !string.IsNullOrEmpty(pending.Host) &&
                            (DohResolver.IsClusterPinnedGgcHost(pending.Host) ||
                             pending.Host.EndsWith(".googlevideo.com", StringComparison.OrdinalIgnoreCase)))
                        {
                            if (WintunHybridEngine.IsLocalIspOrNonGoogleGgc(pkt.IPv4SrcAddr, pending.Host))
                                DohResolver.MarkGgcSiblingDead(pkt.IPv4SrcAddr, 45);
                            else
                                DohResolver.MarkGgcSiblingDead(pkt.IPv4SrcAddr);
                        }
                    }

                    int nextTier = Math.Min(3, Math.Max(1, pending.TierUsed) + 1);
                    if (!string.IsNullOrEmpty(pending.HostKey))
                    {
                        EscalateHostTier(pending.HostKey, nextTier, nowTicks);
                    }
                    if (!string.IsNullOrEmpty(pending.Host) &&
                        !string.Equals(pending.Host, pending.HostKey, StringComparison.OrdinalIgnoreCase))
                    {
                        EscalateHostTier(pending.Host, nextTier, nowTicks);
                    }

                    if (pending.UsedUrgOob)
                    {
                        MarkUrgOobBypassed(pending.Host, pending.DstIp, nowTicks);
                    }
                    KernelTlsStrategy failedStrat = (pending.TierUsed == 0)
                        ? KernelTlsStrategy.FakeLessCompactDisorder
                        : (pending.HasContStrategy ? pending.ContStrategyUsed : pending.StrategyUsed);
                    KernelTlsStrategy nextStrat;
                    if (!pending.RotatedOnce && (!string.IsNullOrEmpty(pending.Host) || !wasMultiSegFlow))
                    {
                        nextStrat = IspStrategyCore.RotateStrategyOnFailure(pending.Host, ipStr, failedStrat);
                        Interlocked.Increment(ref _strategyRotationsCount);
                    }
                    else
                    {
                        bool isStrictPending = !string.IsNullOrEmpty(pending.Host) && PacketDesyncCodec.IsStrictTspuTargetHost(pending.Host);
                        nextStrat = IspStrategyCore.GetStrategyForTarget(pending.Host, ipStr, isStrictPending, _mode == KernelBypassMode.Aggressive);
                    }

                    bool isKnownDoh = !string.IsNullOrEmpty(pending.Host) && DohResolver.NeedsDohOverride(pending.Host);
                    if (!isKnownDoh)
                    {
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
                        Log("Авто-DPI: обнаружен сброс " + (string.IsNullOrEmpty(pending.Host) ? ipStr : pending.Host) +
                            " — ротация на " + nextStrat);
                    }
                    else
                    {
                        Log("Авто-DPI: сброс " + pending.Host + " — ротация на " + nextStrat);
                    }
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
            byte rstHops = PacketDesyncCodec.ComputeMeasuredHops(pkt.Ttl);
            bool ttlMismatch = hasSynAckHops && synAckHops > 0 && rstHops > 0 && Math.Abs((int)rstHops - (int)synAckHops) >= 2;
            bool signatureFakeRst = ((pkt.TcpFlags & PacketDesyncCodec.TcpFlagAck) == 0 && (pkt.TcpWindow == 0 || pkt.IpId == 0)) ||
                (pkt.TcpWindow == 0 && pkt.IpId == 0);
            bool isGoogleVideoHost = !string.IsNullOrEmpty(est.Host) &&
                (string.Equals(est.Host, "googlevideo.com", StringComparison.OrdinalIgnoreCase) ||
                 est.Host.EndsWith(".googlevideo.com", StringComparison.OrdinalIgnoreCase));
            // Allow accurate TTL-mismatch & signature DPI RST detection on googlevideo.com too (Impostor=true fixes hops=1 poisoning).
            bool confirmedDpiRst = signatureFakeRst || ttlMismatch;

            string ipStr = FormatFlowIpKey(est.DstIp);
            string rstKey = !string.IsNullOrEmpty(est.Host) ? est.Host : ipStr;
            // v3.5.2: NEVER disable working Reverse-Disorder Unified Pure-L4 or rotate healthy hosts
            // (e.g. rr1-xap during Shorts swipes) on unconfirmed normal server/browser RSTs!
            if (!confirmedDpiRst) return;
            RecordRstBurstAndGetCount(rstKey, nowTicks);

            if (confirmedDpiRst && !pkt.IsIPv6 && pkt.IPv4SrcAddr != 0u)
            {
                ArmHyperDesyncIpv4(pkt.IPv4SrcAddr, est.Host, false);
            }

            if (!pkt.IsIPv6 && pkt.IPv4SrcAddr != 0)
            {
                DohResolver.RecordPopHealthFeedback(pkt.IPv4SrcAddr, -1, true);
            }
            if (est.UsedUrgOob)
            {
                MarkUrgOobBypassed(est.Host, est.DstIp, nowTicks);
            }
            KernelTlsStrategy nextStrat = IspStrategyCore.RecordMidStreamThrottle(est.Host, ipStr, est.StrategyUsed);
            Interlocked.Increment(ref _strategyRotationsCount);
            Log("Авто-DPI: mid-stream RST/16КБ дросселирование " + rstKey + " — ротация на " + nextStrat);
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

        private int LookupHostTier(string hostKey, long nowTicks)
        {
            if (string.IsNullOrEmpty(hostKey) || _hostStrategyTiers.IsEmpty) return 0;
            HostTierEntry entry;
            if (_hostStrategyTiers.TryGetValue(hostKey, out entry))
            {
                if (entry.ExpiresAtTicks > nowTicks) return entry.Tier;
                HostTierEntry removed;
                _hostStrategyTiers.TryRemove(hostKey, out removed);
            }
            return 0;
        }

        private void EscalateHostTier(string hostKey, int tier, long nowTicks)
        {
            if (string.IsNullOrEmpty(hostKey)) return;
            if (tier < 1) tier = 1;
            if (tier > 3) tier = 3;
            if (_hostStrategyTiers.Count > 1024)
            {
                foreach (var kv in _hostStrategyTiers)
                {
                    if (kv.Value.ExpiresAtTicks <= nowTicks)
                    {
                        HostTierEntry rem;
                        _hostStrategyTiers.TryRemove(kv.Key, out rem);
                    }
                }
                if (_hostStrategyTiers.Count > 2048) EvictHalf(_hostStrategyTiers);
            }
            long expires = nowTicks + TimeSpan.FromMinutes(HostStrategyTierTtlMinutes).Ticks;
            _hostStrategyTiers.AddOrUpdate(
                hostKey,
                _ => new HostTierEntry { Tier = tier, ExpiresAtTicks = expires },
                (_, existing) => new HostTierEntry
                {
                    Tier = Math.Max(existing.Tier, tier),
                    ExpiresAtTicks = expires
                });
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

        internal void MarkUrgOobBypassed(string host, in IpAddrKey dstIp, long nowTicks)
        {
            long exp = nowTicks + TimeSpan.FromMinutes(UrgOobFallbackCooldownMinutes).Ticks;
            if (!string.IsNullOrEmpty(host))
            {
                if (_urgOobBypassedHosts.Count > 1024) EvictHalf(_urgOobBypassedHosts);
                _urgOobBypassedHosts[host] = exp;
                return;
            }
            _urgOobBypassedIps.Put(dstIp, exp, nowTicks);
        }

        internal bool IsUrgOobBypassed(string host, in IpAddrKey dstIp, long nowTicks)
        {
            if (!string.IsNullOrEmpty(host))
            {
                if (_urgOobBypassedHosts.IsEmpty) return false;
                long exp;
                if (_urgOobBypassedHosts.TryGetValue(host, out exp))
                {
                    if (exp > nowTicks) return true;
                    long rem;
                    _urgOobBypassedHosts.TryRemove(host, out rem);
                }
                return false;
            }
            long ipExp;
            return _urgOobBypassedIps.Count > 0 &&
                _urgOobBypassedIps.TryGet(dstIp, out ipExp, out _) &&
                ipExp > nowTicks;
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
            // Google / YouTube / Shorts GGC & ISP cache subnets (incl. 95.181.16.0/20, 172.253.*, 192.178.*, 216.239.32/19, 208.117.224/19)
            if (b0 == 95 && b1 == 181 && b2 >= 16 && b2 <= 31) return true;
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
                   top32 == 0x20014860u || // Google / YouTube API & GGC IPv6 (2001:4860::/32; DoH excluded separately)
                   top32 == 0x26064700u || // Cloudflare / Discord (2606:4700::/32)
                   top32 == 0x2A032880u;   // Meta / Instagram (2a03:2880::/32)
        }

        private bool IsDomesticOrGameIp(in ParsedPacket pkt, long nowTicks)
        {
            if (_domesticOrGameIps.Count == 0) return false;
            IpAddrKey key = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
            long exp;
            return _domesticOrGameIps.TryGet(key, out exp, out _) && exp > nowTicks;
        }

        private void RecordDomesticOrGameIp(in ParsedPacket pkt, long nowTicks)
        {
            IpAddrKey key = pkt.IsIPv6
                ? IpAddrKey.FromIPv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)
                : IpAddrKey.FromIPv4(pkt.IPv4DstAddr);
            _domesticOrGameIps.Put(key, nowTicks + TimeSpan.FromMinutes(30).Ticks, nowTicks);
        }

        private bool IsCachedDomesticOrGameAddress(in ParsedPacket pkt, long nowTicks)
        {
            bool matched = !pkt.IsIPv6
                ? DohResolver.IsCachedDomesticOrGameIpv4Fast(pkt.IPv4DstAddr, IspGameThrottlingDetected)
                : DohResolver.IsCachedDomesticOrGameIpv6Fast(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo, IspGameThrottlingDetected);
            if (matched)
            {
                RecordDomesticOrGameIp(pkt, nowTicks);
                return true;
            }
            return false;
        }

        internal static bool IsKnownRussianDomesticQuicIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFF;
            uint b1 = (ip >> 16) & 0xFF;
            uint b2 = (ip >> 8) & 0xFF;
            // Yandex (77.88.0.0/18, 5.255.255.0/24, 87.250.250.0/24, 213.180.193.0/24)
            if (b0 == 77 && b1 == 88 && b2 <= 63) return true;
            if (b0 == 5 && b1 == 255 && b2 == 255) return true;
            if (b0 == 87 && b1 == 250 && b2 == 250) return true;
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
            long nowTicks = DateTime.UtcNow.Ticks;
            if (IsAntiCheatIp(pkt, nowTicks) || IsDomesticOrGameIp(pkt, nowTicks))
                return false;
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

            // v6.6 Ultra-Low-Latency QUIC Fast-Fallback: block QUIC Initial (<0.2ms batched VN + ICMP fallback to TCP)
            // for ALL non-domestic, non-anti-cheat, non-game foreign destinations on any non-clean TSPU ISP!
            IspTopologyProfile prof = IspStrategyCore.ActiveProfile;
            if (prof == null || prof.DirectQuicBlocked || !prof.IsCleanIsp)
            {
                if (IsCachedDomesticOrGameAddress(pkt, nowTicks))
                    return false;
                if (!pkt.IsIPv6 && IsKnownRussianDomesticQuicIpv4(pkt.IPv4DstAddr))
                    return false;
                return true;
            }
            return false;
        }

        private bool HandleOutboundTcp(byte[] buf, int recvLen, in ParsedPacket pkt, ref WinDivertAddress addr)
        {
            if (PolymorphicStealthCodec.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort) ||
                TelegramWssFront.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort))
            {
                return false;
            }
            if ((pkt.TcpFlags & (PacketDesyncCodec.TcpFlagFin | PacketDesyncCodec.TcpFlagRst)) != 0)
            {
                ulong finKey = BuildFlowKey(pkt);
                if (!_multiSegHelloEnds.IsEmpty)
                {
                    MultiSegHelloState ignored;
                    _multiSegHelloEnds.TryRemove(finKey, out ignored);
                }
                if (!_lastClientHelloSeqByFlow.IsEmpty)
                {
                    LastHelloSeqEntry ignoredSeq;
                    _lastClientHelloSeqByFlow.TryRemove(finKey, out ignoredSeq);
                }
                return false; // Never desync FIN/RST teardown packets
            }

            if (pkt.PayloadLength <= 0) return false;
            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;
            byte b0 = buf[off];

            bool isClientHello = plen >= 11 && b0 == 0x16 && buf[off + 1] == 0x03 && buf[off + 5] == 0x01;
            ulong flowKey = 0;
            bool flowKeyComputed = false;
            bool isContinuation = false;
            uint contEndSeq = 0;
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
                        nowTicks = CurrentUtcTicks();
                        PruneExpiredMultiSegHellosIfNeeded(nowTicks);
                        if (nowTicks <= state.ExpiresAtTicks &&
                            !SeqLessThan(pkt.TcpSeq, state.StartSeq) &&
                            SeqLessThan(pkt.TcpSeq, state.EndSeq))
                        {
                            isContinuation = true;
                            contEndSeq = state.EndSeq;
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
                        // Fast-path non-tracked continuation segments immediately (0 clock/prune overhead)
                        return false;
                    }
                }
            }

            if (isClientHello || isContinuation)
            {
                if (nowTicks == 0) nowTicks = CurrentUtcTicks();

                // HyperDesync Handle 1 Per-Socket Recipe Hook:
                // Apply exact Kernel L4 Desync recipe directly onto HyperDesyncReframer's micro-TLS records!
                if (!pkt.IsIPv6)
                {
                    HyperOutboundRecipe hyperRecipe;
                    int reframedTotalLen;
                    int relSniStart;
                    int relSniEnd;
                    string hyperSniHost;
                    if (HyperDesyncReframer.TryGetOutboundRecipe(
                        pkt.SrcPort, pkt.IPv4DstAddr, out hyperRecipe,
                        out reframedTotalLen, out relSniStart, out relSniEnd, out hyperSniHost))
                    {
                        if (hyperRecipe == HyperOutboundRecipe.UserspaceOobMicro ||
                            hyperRecipe == HyperOutboundRecipe.UserspaceCompact4Tcp16 ||
                            hyperRecipe == HyperOutboundRecipe.UserspaceOobRaw)
                        {
                            return false; // Zero kernel desync!
                        }
                        if (!flowKeyComputed)
                        {
                            flowKey = BuildFlowKey(pkt);
                            flowKeyComputed = true;
                        }
                        int overrideTotalLen = (!isContinuation && reframedTotalLen > pkt.PayloadLength) ? reframedTotalLen : 0;
                        KernelTlsStrategy forcedStrat;
                        switch (hyperRecipe)
                        {
                            case HyperOutboundRecipe.KernelBadAckMd5Disorder:
                                forcedStrat = KernelTlsStrategy.SeqOverlapAndMultiFooling;
                                break;
                            case HyperOutboundRecipe.KernelNoAckFlagDisorder:
                                forcedStrat = KernelTlsStrategy.ExactSeqNoAckFlagSplit;
                                break;
                            case HyperOutboundRecipe.KernelBadAckSplit:
                                forcedStrat = KernelTlsStrategy.ExactSeqBadAckSplit;
                                break;
                            default:
                                forcedStrat = KernelTlsStrategy.ExactSeqBadSumDisorder;
                                break;
                        }
                        bool suppressContFakes = false;
                        if (isClientHello)
                        {
                            PruneExpiredMultiSegHellosIfNeeded(nowTicks);
                            int announcedRecLen = ((buf[off + 3] & 0xFF) << 8) | (buf[off + 4] & 0xFF);
                            int totalAnnounced = Math.Max(5 + announcedRecLen, overrideTotalLen);
                            int trackedLen = reframedTotalLen > pkt.PayloadLength
                                ? reframedTotalLen
                                : Math.Max(pkt.PayloadLength + 1, 4096);
                            bool willSendPreemptive = totalAnnounced > pkt.PayloadLength &&
                                (announcedRecLen <= 16384 || overrideTotalLen > pkt.PayloadLength);
                            uint preemptiveEnd = willSendPreemptive
                                ? PacketDesyncCodec.ComputePreemptiveContEndSeq(
                                    pkt.TcpSeq, pkt.PayloadLength, totalAnnounced, PacketDesyncCodec.ActiveMaxTcpSegmentPayload)
                                : pkt.TcpSeq;
                            _multiSegHelloEnds[flowKey] = new MultiSegHelloState
                            {
                                StartSeq = pkt.TcpSeq,
                                EndSeq = unchecked(pkt.TcpSeq + (uint)trackedLen),
                                ExpiresAtTicks = nowTicks + TimeSpan.FromSeconds(MultiSegHelloExpirySeconds).Ticks,
                                PreemptiveContSent = willSendPreemptive,
                                PreemptiveContEndSeq = preemptiveEnd,
                                LastContSeq = 0u
                            };
                        }
                        else if (hasSegState)
                        {
                            bool isHyperContRetx = (segState.LastContSeq != 0u && segState.LastContSeq == pkt.TcpSeq);
                            suppressContFakes = segState.PreemptiveContSent && !isHyperContRetx &&
                                SeqLessThan(pkt.TcpSeq, segState.PreemptiveContEndSeq);
                            segState.LastContSeq = pkt.TcpSeq;
                            _multiSegHelloEnds[flowKey] = segState;
                        }
                        int[] preSniAbs = null;
                        string preSniHost = null;
                        if (!isContinuation && relSniStart >= 0 && relSniEnd > relSniStart && relSniEnd <= pkt.PayloadLength)
                        {
                            preSniAbs = new int[] { pkt.PayloadOffset + relSniStart, pkt.PayloadOffset + relSniEnd };
                            preSniHost = hyperSniHost;
                        }
                        Volatile.Write(ref _lastEvaluatedStrategy, (int)forcedStrat);
                        // Pass autoTtl=0, measuredHops=0 so HyperDesync recipes NEVER emit AutoTTL fakes!
                        PacketDesyncCodec.BuildDesyncTlsPacketsForStrategyInto(
                            buf, recvLen, pkt, 0, 0, forcedStrat, isContinuation, preSniAbs, preSniHost,
                            _mainPool, overrideTotalLen, suppressContFakes);
                        if (_mainPool.ActionList.Count > 0)
                        {
                            FlushMainPassthroughBatch();
                            SendBatch(_handle, null, _mainPool.ActionList, true, 6, false, ref addr, _mainBatchBuf, _mainBatchAddrs);
                            return true;
                        }
                        return false;
                    }
                    if (HyperDesyncReframer.IsOwnOutboundPort(pkt.SrcPort, pkt.IPv4DstAddr))
                    {
                        return false; // Post-handshake / non-TLS / grace-period own socket -> untouched passthrough
                    }
                }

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
                    sniAbs = PacketDesyncCodec.FindSniSpanInContinuation(buf, off, plen, out sni);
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
                    RecordDomesticOrGameIp(pkt, nowTicks);
                    if (isContinuation || !_multiSegHelloEnds.IsEmpty)
                    {
                        MultiSegHelloState ignored;
                        _multiSegHelloEnds.TryRemove(flowKey, out ignored);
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
                    return false; // Hard Tier 0: 100% untouched passthrough for Russian/CIS domestic banks, Gosuslugi, VK, Yandex, Ozon, WB & LAN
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
                    // v6.5 Anti-Cheat CDN Packet #1 Protection:
                    // 100% RFC-standard, bit-exact, 0-fake, 0-bad-checksum, 0-reorder 2-segment in-order TLS prefix split.
                    // Never escalates, never injects fakes, never touches post-handshake heartbeats or UDP!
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

                // Tier 0 fast guard for SNI-less PQ Seg 1 targeting a known pure-domestic IP learned via DNS/prior handshake
                if (string.IsNullOrEmpty(sni))
                {
                    bool knownBlockedDst = DohResolver.IsStrictTspuDestination(buf, recvLen, pkt.IsIPv6) ||
                        DohResolver.IsBypassTargetDestination(buf, recvLen, pkt.IsIPv6) ||
                        (!pkt.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv4(pkt.IPv4DstAddr)) ||
                        (pkt.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv6(pkt.IPv6DstAddrHi, pkt.IPv6DstAddrLo)) ||
                        IsAutoLearnedIp(pkt, nowTicks);
                    if (!knownBlockedDst &&
                        (IsDomesticOrGameIp(pkt, nowTicks) || IsCachedDomesticOrGameAddress(pkt, nowTicks)))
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
                bool isContRetransmit = isContinuation && withinRetryWindow && hasPrevPending &&
                    prevPending.SentTicks != 0 &&
                    ((prevPending.ContSeq != 0 && prevPending.ContSeq == pkt.TcpSeq) ||
                     (prevPending.Cont2Seq != 0 && prevPending.Cont2Seq == pkt.TcpSeq));
                bool isRetransmit = withinRetryWindow &&
                    ((hasPrevSeq && prevSeq == pkt.TcpSeq) ||
                     (hasPrevPending && prevPending.SentTicks != 0 && prevPending.LastSeq == pkt.TcpSeq) ||
                     isContRetransmit);

                bool isAutoLearned = (!string.IsNullOrEmpty(sni) && IsAutoLearnedHost(sni, nowTicks)) ||
                    IsAutoLearnedIp(pkt, nowTicks);
                int learnedTier = Math.Max(LookupHostTier(hostKey, nowTicks), LookupHostTier(ipHostKey, nowTicks));
                bool isPassthroughGame = !string.IsNullOrEmpty(sni) && PacketDesyncCodec.IsPassthroughGameDomain(sni);

                string dstIpStr = null;

                if (isPassthroughGame)
                {
                    bool triggerGameBypass = IspGameThrottlingDetected || isRetransmit || isAutoLearned || learnedTier > 0;
                    if (!triggerGameBypass)
                    {
                        // v6.5 Game Packet #1 Protection (DBD, AWS GameLift/EC2, Epic, Roblox, Steam, Riot, Battle.net):
                        // 100% RFC-standard, bit-exact, 0-fake, 0-bad-checksum, 0-reorder 3-segment in-order SLD split on Packet #1,
                        // armed to auto-escalate across IspStrategyCore on the very first confirmed DPI RST or TCP retransmit!
                        PruneRecentUnknownHellosIfNeeded(nowTicks);
                        TrackLastClientHelloSeq(flowKey, pkt.TcpSeq, nowTicks);
                        _recentUnknownHellos[flowKey] = new PendingUnknownHello
                        {
                            Host = sni,
                            HostKey = hostKey,
                            DstIp = dstIpKey,
                            LastSeq = pkt.TcpSeq,
                            TierUsed = 1,
                            SentTicks = nowTicks,
                            StrategyUsed = KernelTlsStrategy.FakeLessCompactDisorder,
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

                    dstIpStr = FormatFlowIpKey(dstIpKey);
                    GameBypassAutoTriggered = true;
                    KernelTlsStrategy gameStrat = IspStrategyCore.GetStrategyForTarget(sni, dstIpStr, false, true);
                    bool gameRotatedOnce = hasPrevPending && prevPending.RotatedOnce;
                    if (isRetransmit)
                    {
                        KernelTlsStrategy prevGameStrat = (hasPrevPending && prevPending.TierUsed > 0 && !prevPending.IsUnescalatedGame)
                            ? ((isContRetransmit && prevPending.HasContStrategy) ? prevPending.ContStrategyUsed : prevPending.StrategyUsed)
                            : KernelTlsStrategy.FakeLessCompactDisorder;
                        if (!gameRotatedOnce)
                        {
                            gameStrat = IspStrategyCore.RotateStrategyOnFailure(sni, dstIpStr, prevGameStrat);
                            Interlocked.Increment(ref _strategyRotationsCount);
                            gameRotatedOnce = true;
                        }
                        else
                        {
                            gameStrat = IspStrategyCore.PeekNextUntriedStrategy(sni, dstIpStr, prevGameStrat);
                        }

                        long learnUntil = nowTicks + TimeSpan.FromMinutes(AutoDpiLearnMinutes).Ticks;
                        _autoLearnedBlockedIps.Put(dstIpKey, learnUntil, nowTicks);
                        if (_autoLearnedBlockedHosts.Count > 1024) EvictHalf(_autoLearnedBlockedHosts);
                        _autoLearnedBlockedHosts[sni] = learnUntil;
                        Interlocked.Increment(ref _autoLearnedDpiCount);
                        Interlocked.Increment(ref _globalAutoLearnedDpiCount);
                        if (_running && !IspGameThrottlingDetected)
                        {
                            MarkIspGameThrottlingDetected(nowTicks);
                            if (Interlocked.Exchange(ref _gameProbeLogEmitted, 1) == 0)
                            {
                                Log("Авто-детектор ТСПУ: повтор ClientHello игры (" + sni + ") — включён авто-обход игр (0ms на тиках)");
                            }
                        }
                    }

                    PruneRecentUnknownHellosIfNeeded(nowTicks);
                    TrackLastClientHelloSeq(flowKey, pkt.TcpSeq, nowTicks);
                    _recentUnknownHellos[flowKey] = new PendingUnknownHello
                    {
                        Host = sni,
                        HostKey = hostKey,
                        DstIp = dstIpKey,
                        LastSeq = pkt.TcpSeq,
                        TierUsed = gameStrat == KernelTlsStrategy.FakeLessCompactDisorder ? 1 : 2,
                        SentTicks = nowTicks,
                        StrategyUsed = gameStrat,
                        IsUnescalatedGame = false,
                        RotatedOnce = gameRotatedOnce
                    };
                    Volatile.Write(ref _lastEvaluatedStrategy, (int)gameStrat);

                    byte gAutoTtl, gMeasuredHops;
                    LookupAutoTtlAndHops(pkt, out gAutoTtl, out gMeasuredHops);
                    PacketDesyncCodec.BuildDesyncTlsPacketsForStrategyInto(
                        buf, recvLen, pkt, gAutoTtl, gMeasuredHops, gameStrat, isContinuation, sniAbs, sni, _mainPool);
                    if (_mainPool.ActionList.Count > 0)
                    {
                        FlushMainPassthroughBatch();
                        SendBatch(_handle, null, _mainPool.ActionList, true, 6, pkt.IsIPv6, ref addr, _mainBatchBuf, _mainBatchAddrs);
                        return true;
                    }
                    return false;
                }

                bool isMultiSeg = false;
                if (isClientHello)
                {
                    int recLen = ((buf[off + 3] & 0xFF) << 8) | (buf[off + 4] & 0xFF);
                    isMultiSeg = (5 + recLen > plen && recLen <= 16384);
                    if (isMultiSeg)
                    {
                        PruneExpiredMultiSegHellosIfNeeded(nowTicks);
                        _multiSegHelloEnds[flowKey] = new MultiSegHelloState
                        {
                            StartSeq = pkt.TcpSeq,
                            EndSeq = unchecked(pkt.TcpSeq + (uint)(5 + recLen)),
                            ExpiresAtTicks = nowTicks + TimeSpan.FromSeconds(MultiSegHelloExpirySeconds).Ticks
                        };
                    }
                    else if (!_multiSegHelloEnds.IsEmpty)
                    {
                        MultiSegHelloState ignored;
                        _multiSegHelloEnds.TryRemove(flowKey, out ignored);
                    }
                }
                // Preserve _multiSegHelloEnds across Packet 2+ until TTL expiry or FIN/RST/SYN+ACK so retransmitted PQ Packet 2 never leaks SNI!

                int tierVal = Math.Max(1, learnedTier);
                if (_mode == KernelBypassMode.Aggressive || isAutoLearned)
                {
                    if (tierVal < 2) tierVal = 2;
                }

                bool isKnownStrictHost = (!string.IsNullOrEmpty(sni) && PacketDesyncCodec.IsStrictTspuTargetHost(sni)) ||
                    DohResolver.IsStrictTspuDestination(buf, recvLen, pkt.IsIPv6);
                bool isKnownQuicBypassIp = !pkt.IsIPv6 && IsKnownGoogleOrDiscordQuicIpv4(pkt.IPv4DstAddr);
                bool isKnownDohHost = !string.IsNullOrEmpty(sni) && DohResolver.NeedsDohOverride(sni);
                bool isKnownBypassIp = DohResolver.IsBypassTargetDestination(buf, recvLen, pkt.IsIPv6);

                // v6.4 Unified Always-On Engine (Tier 1 & Tier 2):
                // Tier 0 (domestic/banks/VK/Yandex/Ozon/WB/Gosuslugi, Anti-Cheat, LAN/DoH, non-throttled games) already returned untouched above.
                // ALL other non-domestic foreign sites NEVER sit passive on packet #1:
                // they immediately receive 100% RFC-valid, zero-fake FakeLessCompactDisorder (or clean 2B in-order prefix split on SNI-less PQ Seg 1),
                // and escalate on the VERY FIRST confirmed DPI RST or TCP retransmit!
                string effectiveSni = !string.IsNullOrEmpty(sni)
                    ? sni
                    : (hasPrevPending ? prevPending.Host : null);
                if (dstIpStr == null) dstIpStr = FormatFlowIpKey(dstIpKey);

                // v2.5.0 HyperDesync Zero-Poison Layer-1 Guard:
                // - NEVER synthetic-RST a SYN-alive IP (or core www.youtube.com)!
                // - Separate Seg1RtoCount & Seg2RtoCount with 400ms dedup (fixes PQ double-counting).
                // - On confirmed ClientHello timeout (max(Seg1,Seg2) >= 2 && >= 1200ms), record timeout & escalate IPv4 into Layer 2 HyperDesync!
                // - Keep synthetic fast-fail RST strictly for explicitly un-SYN-verified / dead blackholes, with hostHint isolation and fixed recovery probe lease.
                bool isSynAlive = IsSynAliveIp(dstIpKey, nowTicks);
                bool isProtectedYoutubeCore = !string.IsNullOrEmpty(effectiveSni) &&
                    (string.Equals(effectiveSni, "www.youtube.com", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(effectiveSni, "youtube.com", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(effectiveSni, "m.youtube.com", StringComparison.OrdinalIgnoreCase));
                bool isClusterGgcTarget = !string.IsNullOrEmpty(effectiveSni) && DohResolver.IsClusterPinnedGgcHost(effectiveSni);
                bool isUniversalBlackholeEligible = pkt.DstPort == 443 && !isPassthroughGame && !isProtectedYoutubeCore &&
                    (isClusterGgcTarget || string.IsNullOrEmpty(effectiveSni) || DohResolver.IsUniversalForeignBypassCandidate(effectiveSni));
                if (!isRetransmit && isUniversalBlackholeEligible && !isSynAlive)
                {
                    BlackholedGgcEntry bhEntry = null;
                    bool hasLocalBh = !_blackholedGgcIps.IsEmpty && _blackholedGgcIps.TryGetValue(dstIpKey, out bhEntry) && bhEntry != null;
                    if (hasLocalBh && nowTicks >= bhEntry.ExpiresAtTicks)
                    {
                        BlackholedGgcEntry expiredBh;
                        _blackholedGgcIps.TryRemove(dstIpKey, out expiredBh);
                        hasLocalBh = false;
                        bhEntry = null;
                    }
                    if (!hasLocalBh && !pkt.IsIPv6 && pkt.IPv4DstAddr != 0 &&
                        IspStrategyCore.IsBlackholedTcp443Ip(pkt.IPv4DstAddr, effectiveSni, false))
                    {
                        if (_blackholedGgcIps.Count >= 512) EvictHalf(_blackholedGgcIps);
                        bhEntry = new BlackholedGgcEntry
                        {
                            ExpiresAtTicks = nowTicks + BlackholedGgcTtlTicks,
                            NextProbeTicks = nowTicks + BlackholedGgcReprobeTicks,
                            ProbeStartedTicks = 0L
                        };
                        _blackholedGgcIps[dstIpKey] = bhEntry;
                        hasLocalBh = true;
                    }
                    if (hasLocalBh && bhEntry != null)
                    {
                        long nextProbe = Interlocked.Read(ref bhEntry.NextProbeTicks);
                        long probeStarted = Interlocked.Read(ref bhEntry.ProbeStartedTicks);
                        bool probeLeaseActive = probeStarted > 0 && nowTicks >= probeStarted &&
                            (nowTicks - probeStarted) < BlackholedProbeInFlightLeaseTicks;
                        if (nowTicks < nextProbe || probeLeaseActive)
                        {
                            int rstLen = PacketDesyncCodec.BuildInboundTcpRstForDataInto(buf, pkt, _mainScratchRst);
                            if (rstLen > 0)
                            {
                                Volatile.Write(ref _lastFastFailRstLenForTest, rstLen);
                                Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                                MultiSegHelloState igMs; _multiSegHelloEnds.TryRemove(flowKey, out igMs);
                                PendingUnknownHello igPh; _recentUnknownHellos.TryRemove(flowKey, out igPh);
                                LastHelloSeqEntry igSq; _lastClientHelloSeqByFlow.TryRemove(flowKey, out igSq);
                                FlushMainPassthroughBatch();
                                InjectInboundPacket(_handle, null, _mainScratchRst, rstLen, pkt.IsIPv6, 6, ref addr);
                                return true;
                            }
                        }
                        else
                        {
                            // Allow recovery probe through WITHOUT blindly pushing NextProbeTicks += 45s before knowing if probe failed!
                            Interlocked.Exchange(ref bhEntry.ProbeStartedTicks, nowTicks);
                        }
                    }
                }

                int prevSeg1Rto = hasPrevPending ? prevPending.Seg1RtoCount : 0;
                int prevSeg2Rto = hasPrevPending ? prevPending.Seg2RtoCount : 0;
                long prevSeg1RtoTicks = hasPrevPending ? prevPending.LastSeg1RtoTicks : 0L;
                long prevSeg2RtoTicks = hasPrevPending ? prevPending.LastSeg2RtoTicks : 0L;
                int nextSeg1Rto = prevSeg1Rto;
                int nextSeg2Rto = prevSeg2Rto;
                long nextSeg1RtoTicks = prevSeg1RtoTicks;
                long nextSeg2RtoTicks = prevSeg2RtoTicks;
                long lastCountedRexmitTicks = hasPrevPending ? prevPending.LastRetransmitCountedTicks : 0L;
                long nextLastRexmitCountedTicks = lastCountedRexmitTicks;

                if (isRetransmit)
                {
                    if (isContRetransmit)
                    {
                        bool dupSeg2 = prevSeg2RtoTicks > 0 && nowTicks >= prevSeg2RtoTicks &&
                            (nowTicks - prevSeg2RtoTicks) < RetransmitSegDedupTicks;
                        if (!dupSeg2)
                        {
                            nextSeg2Rto = prevSeg2Rto + 1;
                            nextSeg2RtoTicks = nowTicks;
                            nextLastRexmitCountedTicks = nowTicks;
                        }
                    }
                    else
                    {
                        bool dupSeg1 = prevSeg1RtoTicks > 0 && nowTicks >= prevSeg1RtoTicks &&
                            (nowTicks - prevSeg1RtoTicks) < RetransmitSegDedupTicks;
                        if (!dupSeg1)
                        {
                            nextSeg1Rto = prevSeg1Rto + 1;
                            nextSeg1RtoTicks = nowTicks;
                            nextLastRexmitCountedTicks = nowTicks;
                        }
                    }
                }
                else if (!isContinuation)
                {
                    nextSeg1Rto = 0;
                    nextSeg2Rto = 0;
                    nextSeg1RtoTicks = 0L;
                    nextSeg2RtoTicks = 0L;
                }

                int nextRetransmitCount = Math.Max(nextSeg1Rto, nextSeg2Rto);
                long firstFlowTicks = (hasPrevPending && prevPending.FirstSentTicks > 0 && withinRetryWindow)
                    ? prevPending.FirstSentTicks
                    : nowTicks;
                long flowElapsedTicks = nowTicks >= firstFlowTicks ? (nowTicks - firstFlowTicks) : 0L;

                bool isLocalIspGgcTarget = !pkt.IsIPv6 && pkt.IPv4DstAddr != 0 &&
                    WintunHybridEngine.IsLocalIspOrNonGoogleGgc(pkt.IPv4DstAddr, effectiveSni);
                bool isGgcBlackholeTarget = isClusterGgcTarget || isLocalIspGgcTarget ||
                    (!string.IsNullOrEmpty(effectiveSni) &&
                     effectiveSni.EndsWith(".googlevideo.com", StringComparison.OrdinalIgnoreCase));
                int requiredRetransmits = isGgcBlackholeTarget ? BlackholedGgcRetransmitThreshold : BlackholedGeneralRetransmitThreshold;
                long requiredElapsedTicks = isGgcBlackholeTarget ? BlackholedGgcMinElapsedTicks : BlackholedGeneralMinElapsedTicks;

                KernelTlsStrategy strategy = IspStrategyCore.GetStrategyForTarget(
                    effectiveSni, dstIpStr, isKnownStrictHost, _mode == KernelBypassMode.Aggressive);

                bool rotatedOnce = hasPrevPending && prevPending.RotatedOnce;
                bool timeoutEscalated = hasPrevPending && prevPending.TimeoutEscalated;
                bool isSniLessPqSeg1 = isClientHello && isMultiSeg && string.IsNullOrEmpty(effectiveSni);
                KernelTlsStrategy failedStratForRetx = (isContRetransmit && hasPrevPending && prevPending.HasContStrategy)
                    ? prevPending.ContStrategyUsed
                    : (hasPrevPending ? prevPending.StrategyUsed : strategy);

                // Confirmed Layer-1 ClientHello timeout (>= 2 separate RTOs on Seg1 or Seg2 and >= 1200ms):
                // escalate IPv4 immediately into Layer 2 HyperDesyncReframer + record timeout strike cleanly (zero synthetic RST on SYN-alive IPs!).
                if (isRetransmit && !timeoutEscalated &&
                    nextRetransmitCount >= HyperEscalateRetransmitThreshold &&
                    flowElapsedTicks >= HyperEscalateMinElapsedTicks)
                {
                    timeoutEscalated = true;
                    if (hasPrevPending && prevPending.UsedUrgOob)
                    {
                        MarkUrgOobBypassed(effectiveSni, dstIpKey, nowTicks);
                    }
                    if (!pkt.IsIPv6 && pkt.IPv4DstAddr != 0u)
                    {
                        ArmHyperDesyncIpv4(pkt.IPv4DstAddr, effectiveSni, false);
                    }
                    if (!rotatedOnce && !isSniLessPqSeg1)
                    {
                        IspStrategyCore.RecordClientHelloTimeout(effectiveSni, dstIpStr, failedStratForRetx);
                        Interlocked.Increment(ref _strategyRotationsCount);
                        rotatedOnce = true;
                    }
                }

                // Synthetic fast-fail RST strictly ONLY for explicitly un-SYN-verified / dead blackholes (NEVER SYN-alive GGCs or www.youtube.com!).
                if (isRetransmit && isUniversalBlackholeEligible && !isSynAlive &&
                    nextRetransmitCount >= requiredRetransmits &&
                    flowElapsedTicks >= requiredElapsedTicks)
                {
                    if (_blackholedGgcIps.Count >= 512) EvictHalf(_blackholedGgcIps);
                    _blackholedGgcIps[dstIpKey] = new BlackholedGgcEntry
                    {
                        ExpiresAtTicks = nowTicks + BlackholedGgcTtlTicks,
                        NextProbeTicks = nowTicks + BlackholedGgcReprobeTicks,
                        ProbeStartedTicks = 0L
                    };
                    if (!pkt.IsIPv6 && pkt.IPv4DstAddr != 0)
                    {
                        IspStrategyCore.RecordBlackholedTcp443Ip(pkt.IPv4DstAddr, effectiveSni);
                        DohResolver.RecordPopHealthFeedback(pkt.IPv4DstAddr, -1, true);
                        if (isGgcBlackholeTarget)
                        {
                            if (isLocalIspGgcTarget)
                                DohResolver.MarkGgcSiblingDead(pkt.IPv4DstAddr, 45);
                            else
                                DohResolver.MarkGgcSiblingDead(pkt.IPv4DstAddr);
                        }
                    }
                    int rstLen = PacketDesyncCodec.BuildInboundTcpRstForDataInto(buf, pkt, _mainScratchRst);
                    if (rstLen > 0)
                    {
                        Volatile.Write(ref _lastFastFailRstLenForTest, rstLen);
                        Interlocked.Increment(ref _blackholedGgcFastFailsCount);
                        MultiSegHelloState igMs; _multiSegHelloEnds.TryRemove(flowKey, out igMs);
                        PendingUnknownHello igPh; _recentUnknownHellos.TryRemove(flowKey, out igPh);
                        LastHelloSeqEntry igSq; _lastClientHelloSeqByFlow.TryRemove(flowKey, out igSq);
                        FlushMainPassthroughBatch();
                        InjectInboundPacket(_handle, null, _mainScratchRst, rstLen, pkt.IsIPv6, 6, ref addr);
                        Log("Авто-DPI: узел " + (string.IsNullOrEmpty(effectiveSni) ? dstIpStr : effectiveSni) +
                            " (" + dstIpStr + ") заблокирован по IP:443 — быстрый переход на резервный сервер.");
                        return true;
                    }
                }

                // Auto-rotate persistent strategy AT MOST ONCE per dead TCP 4-tuple (v6.5.1):
                // On SYN-alive IPs, wait for confirmed ClientHello timeout (recorded above) rather than over-rotating on 1 transient RTO.
                if (isRetransmit)
                {
                    if (!rotatedOnce && !isSniLessPqSeg1 && !isSynAlive)
                    {
                        strategy = IspStrategyCore.RotateStrategyOnFailure(effectiveSni, dstIpStr, failedStratForRetx);
                        Interlocked.Increment(ref _strategyRotationsCount);
                        rotatedOnce = true;
                    }
                    else
                    {
                        strategy = IspStrategyCore.PeekNextUntriedStrategy(effectiveSni, dstIpStr, failedStratForRetx);
                    }

                    int prevTierForSeg = (isContRetransmit && prevPending.ContTierUsed > 0)
                        ? prevPending.ContTierUsed
                        : prevPending.TierUsed;
                    tierVal = Math.Min(3, Math.Max(tierVal, prevTierForSeg + 1));
                    EscalateHostTier(hostKey, tierVal, nowTicks);
                    if (!string.Equals(ipHostKey, hostKey, StringComparison.Ordinal))
                        EscalateHostTier(ipHostKey, tierVal, nowTicks);
                }

                bool isSniLessMultiSeg = isClientHello && string.IsNullOrEmpty(sni) && isMultiSeg;
                bool knownTarget = tierVal > 1 ||
                    isKnownStrictHost ||
                    isKnownQuicBypassIp ||
                    isKnownDohHost ||
                    isKnownBypassIp ||
                    IsAutoLearnedIp(pkt, nowTicks);

                // v6.5.1 PQ ML-KEM ClientHello full Packet-1 + Packet-2 protection:
                // - Any multi-segment PQ ClientHello (SNI in Seg 1 OR Seg 2) to a known target -> promote S0 to S1 ExactSeqBadAckSplit
                //   (full benign Fake ClientHello at S0 + full-length preemptive continuation decoy at S0+L1 + clean in-order split of Seg 1).
                // - Seg 2 continuation exposing strict TSPU SNI -> splits Seg 2 cleanly with RFC-5961-safe S1+ and updates Host to real SNI.
                if (isMultiSeg && knownTarget && strategy == KernelTlsStrategy.FakeLessCompactDisorder)
                {
                    strategy = KernelTlsStrategy.ExactSeqBadAckSplit;
                }
                else if (isContinuation && (isKnownStrictHost || knownTarget) && !isRetransmit &&
                         strategy == KernelTlsStrategy.FakeLessCompactDisorder &&
                         (!hasPrevPending || prevPending.StrategyUsed == KernelTlsStrategy.FakeLessCompactDisorder))
                {
                    strategy = KernelTlsStrategy.ExactSeqBadAckSplit;
                }

                PruneRecentUnknownHellosIfNeeded(nowTicks);
                uint preservedHelloSeq = (isContinuation && hasPrevPending && prevPending.LastSeq != 0) ? prevPending.LastSeq : pkt.TcpSeq;
                int preservedHelloTier = (isContinuation && hasPrevPending && prevPending.TierUsed > 0) ? prevPending.TierUsed : tierVal;
                KernelTlsStrategy preservedHelloStrat = (isContinuation && hasPrevPending && prevPending.TierUsed > 0) ? prevPending.StrategyUsed : strategy;
                uint savedContSeq = hasPrevPending ? prevPending.ContSeq : 0u;
                uint savedCont2Seq = hasPrevPending ? prevPending.Cont2Seq : 0u;
                if (isContinuation)
                {
                    if (savedContSeq == 0 || savedContSeq == pkt.TcpSeq)
                        savedContSeq = pkt.TcpSeq;
                    else
                        savedCont2Seq = pkt.TcpSeq;
                }
                int savedContTier = isContinuation ? tierVal : (hasPrevPending ? prevPending.ContTierUsed : 0);
                bool hasContStrat = isContinuation || (hasPrevPending && prevPending.HasContStrategy);
                KernelTlsStrategy savedContStrat = isContinuation ? strategy : (hasPrevPending ? prevPending.ContStrategyUsed : KernelTlsStrategy.FakeLessCompactDisorder);

                bool useUrgOobNow = !(isSniLessMultiSeg && !knownTarget) &&
                    UseUniversalUrgOobProtocol && !EnableHyperDnsPreArm &&
                    (pkt.IsIPv6 || !IsHyperDesyncArmedIpv4(pkt.IPv4DstAddr, nowTicks)) &&
                    !isRetransmit && !rotatedOnce &&
                    tierVal >= 1 && (!hasPrevPending || !prevPending.RotatedOnce) &&
                    !IsUrgOobBypassed(effectiveSni, dstIpKey, nowTicks);

                TrackLastClientHelloSeq(flowKey, preservedHelloSeq, nowTicks);
                _recentUnknownHellos[flowKey] = new PendingUnknownHello
                {
                    Host = effectiveSni,
                    HostKey = isContinuation && string.IsNullOrEmpty(sni) && hasPrevPending ? prevPending.HostKey : hostKey,
                    DstIp = dstIpKey,
                    LastSeq = preservedHelloSeq,
                    TierUsed = preservedHelloTier,
                    ContSeq = savedContSeq,
                    Cont2Seq = savedCont2Seq,
                    ContTierUsed = savedContTier,
                    SentTicks = nowTicks,
                    FirstSentTicks = firstFlowTicks,
                    LastRetransmitCountedTicks = nextLastRexmitCountedTicks,
                    RetransmitCount = nextRetransmitCount,
                    Seg1RtoCount = nextSeg1Rto,
                    Seg2RtoCount = nextSeg2Rto,
                    LastSeg1RtoTicks = nextSeg1RtoTicks,
                    LastSeg2RtoTicks = nextSeg2RtoTicks,
                    StrategyUsed = preservedHelloStrat,
                    ContStrategyUsed = savedContStrat,
                    HasContStrategy = hasContStrat,
                    RotatedOnce = rotatedOnce,
                    TimeoutEscalated = timeoutEscalated,
                    UsedUrgOob = useUrgOobNow
                };

                if (isSniLessMultiSeg && !knownTarget)
                {
                    // Unknown SNI-less PQ Packet 1: emit ONLY clean 2-byte in-order prefix split (0 fakes) until Packet 2 exposes SNI
                    Volatile.Write(ref _lastEvaluatedStrategy, (int)KernelTlsStrategy.FakeLessCompactDisorder);
                    PacketDesyncCodec.BuildInOrderPrefixSplitInto(buf, recvLen, pkt, 2, _mainPool);
                }
                else
                {
                    bool suppressLayer1ContFakes = false;
                    if (isClientHello && isMultiSeg)
                    {
                        bool emitsPreemptive =
                            strategy != KernelTlsStrategy.FakeLessCompactDisorder &&
                            strategy != KernelTlsStrategy.FakeLessMicroInOrder;
                        int seg1RecLen = ((buf[off + 3] & 0xFF) << 8) | (buf[off + 4] & 0xFF);
                        int totalAnnounced = 5 + seg1RecLen;
                        MultiSegHelloState msState;
                        if (_multiSegHelloEnds.TryGetValue(flowKey, out msState))
                        {
                            msState.PreemptiveContSent = emitsPreemptive;
                            msState.PreemptiveContEndSeq = emitsPreemptive
                                ? PacketDesyncCodec.ComputePreemptiveContEndSeq(
                                    pkt.TcpSeq, pkt.PayloadLength, totalAnnounced, PacketDesyncCodec.ActiveMaxTcpSegmentPayload)
                                : pkt.TcpSeq;
                            msState.LastContSeq = 0u;
                            _multiSegHelloEnds[flowKey] = msState;
                        }
                    }
                    else if (isContinuation && hasSegState)
                    {
                        suppressLayer1ContFakes = segState.PreemptiveContSent && !isContRetransmit &&
                            string.IsNullOrEmpty(sni) &&
                            SeqLessThan(pkt.TcpSeq, segState.PreemptiveContEndSeq);
                        segState.LastContSeq = pkt.TcpSeq;
                        _multiSegHelloEnds[flowKey] = segState;
                    }

                    Volatile.Write(ref _lastEvaluatedStrategy, (int)strategy);
                    byte autoTtl, measuredHops;
                    LookupAutoTtlAndHops(pkt, out autoTtl, out measuredHops);
                    // v3.1.0 Dual-Marker Unified Pure-L4 Universal Protocol: Fake-URG/OOB + Benign-TLS (BadAck+BadSum) + 3-way SNI split
                    // on Packet #1 (tierVal >= 1, even in Standard mode!) for ALL non-domestic, non-anti-cheat, non-game flows (IPv4 + IPv6, 0B Seq/Ack delta).
                    // Automatically falls back to S6->S4->S1->S2->S3 on retransmit/rotation, and bypasses Fake-URG for 15m per host on confirmed DPI RST/timeout.
                    if (useUrgOobNow)
                    {
                        PacketDesyncCodec.BuildUniversalUrgOobSplitInto(
                            buf, recvLen, pkt, isContinuation, sniAbs, sni, _mainPool, suppressLayer1ContFakes,
                            autoTtl, measuredHops);
                    }
                    else
                    {
                        PacketDesyncCodec.BuildDesyncTlsPacketsForStrategyInto(
                            buf, recvLen, pkt, autoTtl, measuredHops, strategy, isContinuation, sniAbs, sni,
                            _mainPool, 0, suppressLayer1ContFakes);
                    }
                }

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
                    !PacketDesyncCodec.IsAntiCheatDomain(httpHost))
                {
                    if (nowTicks == 0) nowTicks = DateTime.UtcNow.Ticks;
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
            if (_lastClientHelloSeqByFlow.Count >= MaxLastHelloSeqEntries)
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
            if (PolymorphicStealthCodec.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort) ||
                TelegramWssFront.IsBypassOwnedLocalPort(pkt.SrcPort, pkt.IsIPv6 ? 0u : pkt.IPv4DstAddr, pkt.DstPort))
            {
                return false;
            }
            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLength;
            if (plen <= 0 || off + plen > recvLen) return false;

            // 1. Verified QUIC Initial Long Header on UDP:443 for bypass targets ->
            //    Skip ONLY on genuinely clean ISPs (IsCleanIsp == true && !DirectQuicBlocked). On any TSPU ISP,
            //    inject batched inbound RFC 9000 QUIC Version Negotiation (0x00000000) + ICMP Port Unreachable in a
            //    SINGLE WinDivertSendEx syscall (<0.2ms, zero redundant checksum pass) so Chrome/Yandex/msquic
            //    switch to desynced TCP HTTP/2 immediately instead of hanging 250-600ms on QUIC Happy Eyeballs!
            if (pkt.DstPort == 443)
            {
                IspTopologyProfile activeProfile = IspStrategyCore.ActiveProfile;
                if ((activeProfile != null && activeProfile.IsCleanIsp && !activeProfile.DirectQuicBlocked) ||
                    IsExcludedDohDest(pkt) ||
                    !PacketDesyncCodec.IsQuicInitial(buf, off, plen) ||
                    !ShouldBlockQuicForDestination(buf, recvLen, pkt))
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

        private sealed class ProbeUserspaceDesyncStream : Stream
        {
            private readonly Socket _socket;
            private readonly Stream _inner;
            private readonly string _targetHost;
            private bool _firstWriteDone;

            public ProbeUserspaceDesyncStream(Socket socket, Stream inner, string targetHost)
            {
                _socket = socket;
                _inner = inner;
                _targetHost = targetHost;
            }

            public override bool CanRead => _inner.CanRead;
            public override bool CanSeek => false;
            public override bool CanWrite => _inner.CanWrite;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() => _inner.Flush();
            public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

            public override void Write(byte[] buffer, int offset, int count)
            {
                if (!_firstWriteDone && count > 5)
                {
                    _firstWriteDone = true;
                    byte[] slice;
                    if (offset == 0 && count == buffer.Length)
                    {
                        slice = buffer;
                    }
                    else
                    {
                        slice = new byte[count];
                        Buffer.BlockCopy(buffer, offset, slice, 0, count);
                    }
                    if (TlsDpiSplitter.LooksLikeClientHello(slice, slice.Length))
                    {
                        TlsDpiSplitter.SendFirstPacketUserspaceV4(_socket, slice, slice.Length,
                            UserspaceDesyncStrategy.Compact4Record, _targetHost);
                        return;
                    }
                }
                _inner.Write(buffer, offset, count);
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            protected override void Dispose(bool disposing)
            {
                if (disposing) _inner.Dispose();
                base.Dispose(disposing);
            }
        }

        public static void StartBackgroundGameIspProbe(Action<string> onLog = null)
        {
            long nowTicks = DateTime.UtcNow.Ticks;
            long prevTicks = Interlocked.Read(ref _lastGameIspProbeTicks);
            if (prevTicks != 0 && (nowTicks - prevTicks) < TimeSpan.FromSeconds(15).Ticks)
                return;
            if (Interlocked.CompareExchange(ref _gameIspProbeRunning, 1, 0) != 0)
                return;

            Interlocked.Exchange(ref _lastGameIspProbeTicks, nowTicks);
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    var targets = new KeyValuePair<string, string>[]
                    {
                        new KeyValuePair<string, string>("ec2.eu-central-1.amazonaws.com", null),
                        new KeyValuePair<string, string>("gamelift.eu-central-1.amazonaws.com", null),
                        new KeyValuePair<string, string>("prod.bhvrdbd.com", null),
                        new KeyValuePair<string, string>("deadbydaylight.com", null),
                        new KeyValuePair<string, string>("roblox.com", null),
                        new KeyValuePair<string, string>("one.one.one.one", "1.1.1.1")
                    };

                    using (var cts = new CancellationTokenSource(3500))
                    {
                        var tasks = new Task<bool>[targets.Length];
                        for (int i = 0; i < targets.Length; i++)
                        {
                            string host = targets[i].Key;
                            string fixedIp = targets[i].Value;
                            tasks[i] = Task.Run(() => ProbeGameTargetForThrottling(host, fixedIp, cts.Token));
                        }

                        var pending = new List<Task<bool>>(tasks);
                        int confirmedThrottledTargets = 0;
                        while (pending.Count > 0 && !cts.IsCancellationRequested)
                        {
                            Task<bool> done = Task.WhenAny(pending).GetAwaiter().GetResult();
                            pending.Remove(done);
                            bool detected = false;
                            try { detected = done.GetAwaiter().GetResult(); } catch { }
                            if (detected)
                            {
                                confirmedThrottledTargets++;
                                if (confirmedThrottledTargets >= 2)
                                {
                                    IspGameThrottlingDetected = true;
                                    if (Interlocked.Exchange(ref _gameProbeLogEmitted, 1) == 0)
                                    {
                                        try { onLog?.Invoke("Авто-детектор ТСПУ: подтверждено замедление игр/AWS (" + confirmedThrottledTargets + " целей) — включён авто-обход игр (0ms на тиках)"); } catch { }
                                    }
                                    try { OnIspGameThrottlingDetected?.Invoke(); } catch { }
                                    cts.Cancel();
                                    break;
                                }
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _gameIspProbeRunning, 0);
                }
            });
        }

        private static bool ProbeGameTargetForThrottling(string host, string fixedIpStr, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return false;
            IPAddress ip = null;
            if (!string.IsNullOrEmpty(fixedIpStr))
            {
                IPAddress.TryParse(fixedIpStr, out ip);
            }
            else
            {
                try
                {
                    IPAddress[] resolved = (UseProactiveDoh || AllowThirdPartyDnsFallback)
                        ? DohResolver.ResolveForProxy(host, 1500)
                        : Dns.GetHostAddresses(host);
                    if (resolved != null)
                    {
                        for (int i = 0; i < resolved.Length; i++)
                        {
                            if (resolved[i] != null && resolved[i].AddressFamily == AddressFamily.InterNetwork &&
                                DohResolver.IsValidPublicUnicastIp(resolved[i]))
                            {
                                ip = resolved[i];
                                break;
                            }
                        }
                    }
                }
                catch { }
            }
            if (ip == null || ct.IsCancellationRequested) return false;

            bool tcpConnectedDirect, fastFailureDirect;
            if (ProbeSingleGameTlsHandshake(ip, 443, host, false, 1500, ct, out tcpConnectedDirect, out fastFailureDirect))
            {
                return false; // Direct TLS succeeded cleanly
            }
            if (ct.IsCancellationRequested) return false;

            bool ignored1, ignored2;
            if (!ProbeSingleGameTlsHandshake(ip, 443, host, true, 1800, ct, out ignored1, out ignored2))
            {
                return false; // Both direct and desync failed (offline or server port closed)
            }

            // Desync succeeded where direct failed; re-verify direct quickly when failure was a slow timeout to rule out jitter
            if (!fastFailureDirect && tcpConnectedDirect && !ct.IsCancellationRequested)
            {
                bool ig1, ig2;
                if (ProbeSingleGameTlsHandshake(ip, 443, host, false, 900, ct, out ig1, out ig2))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool ProbeSingleGameTlsHandshake(IPAddress ip, int port, string sniHost, bool useDesync,
            int timeoutMs, CancellationToken outerCt, out bool tcpConnected, out bool fastFailure)
        {
            tcpConnected = false;
            fastFailure = false;
            if (outerCt.IsCancellationRequested) return false;

            Socket sock = null;
            SslStream ssl = null;
            ushort trackedPort = 0;
            try
            {
                sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                sock.NoDelay = true;
                sock.ReceiveTimeout = timeoutMs;
                sock.SendTimeout = timeoutMs;
                PolymorphicStealthCodec.BindAndTrackBypassPort(sock, out trackedPort);
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, ip);

                using (var cts = CancellationTokenSource.CreateLinkedTokenSource(outerCt))
                {
                    cts.CancelAfter(timeoutMs);
                    using (cts.Token.Register(() => { try { sock?.Close(); } catch { } }))
                    {
                        IAsyncResult ar = sock.BeginConnect(ip, port, null, null);
                        using (WaitHandle wh = ar.AsyncWaitHandle)
                        {
                            if (!wh.WaitOne(timeoutMs) || cts.IsCancellationRequested)
                            {
                                try { sock.Close(); } catch { }
                                return false;
                            }
                        }
                        sock.EndConnect(ar);
                        tcpConnected = true;

                        Stream netStream = new NetworkStream(sock, false);
                        Stream transport = useDesync
                            ? (Stream)new ProbeUserspaceDesyncStream(sock, netStream, sniHost)
                            : netStream;
                        ssl = new SslStream(transport, false, (sender, cert, chain, errors) =>
                        {
                            if (cert == null) return false;
                            if (errors == SslPolicyErrors.None) return true;
                            return sniHost == "one.one.one.one" &&
                                   (errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) == SslPolicyErrors.None;
                        });
                        ssl.AuthenticateAsClient(sniHost, null, DohResolver.SafeClientSslProtocols, false);
                        return true;
                    }
                }
            }
            catch (IOException)
            {
                if (tcpConnected && !outerCt.IsCancellationRequested) fastFailure = true;
                return false;
            }
            catch (SocketException)
            {
                if (tcpConnected && !outerCt.IsCancellationRequested) fastFailure = true;
                return false;
            }
            catch
            {
                return false;
            }
            finally
            {
                try { ssl?.Dispose(); } catch { }
                try { sock?.Close(); } catch { }
                if (trackedPort != 0) PolymorphicStealthCodec.ReleaseBypassOwnedPort(trackedPort);
            }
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

        private static readonly string[] BlockingAntiCheatHelperServices = new string[]
        {
            "EasyAntiCheat",
            "EasyAntiCheat_EOS",
            "BEService",
            "vgc",
            "EAAntiCheat.GameService"
        };

        private static readonly string[] TransientAntiCheatServices = new string[]
        {
            "EasyAntiCheat_EOSSys",
            "EasyAntiCheatSys",
            "EasyAntiCheat",
            "EasyAntiCheat_EOS",
            "BEDaisy",
            "BEService",
            "EAAntiCheat",
            "EAAntiCheat.GameService",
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

        [DllImport("kernel32.dll", EntryPoint = "CloseHandle", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseWin32Handle(IntPtr hObject);

        private const uint TH32CS_SNAPPROCESS = 0x00000002;

        private static bool IsBlockingAntiCheatProcessExeName(string exeName)
        {
            if (string.IsNullOrEmpty(exeName)) return false;
            if (exeName.IndexOf("setup", StringComparison.OrdinalIgnoreCase) >= 0 ||
                exeName.IndexOf("install", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return false;
            }
            return exeName.StartsWith("EasyAntiCheat", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("start_protected_game.exe", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("start_protected_game", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("BEService.exe", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("BEService", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("vgtray.exe", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("vgtray", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("vgc.exe", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("vgc", StringComparison.OrdinalIgnoreCase) ||
                   exeName.StartsWith("EAAntiCheat", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("ACE-Tray.exe", StringComparison.OrdinalIgnoreCase) ||
                   exeName.Equals("SGuard64.exe", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Fast (&lt;0.4ms, zero managed Process allocations) Toolhelp32 process scan for blocking anti-cheat launchers
        /// (start_protected_game, EasyAntiCheat*, BEService, vgc/vgtray, EAAntiCheat*) so WinDivert unloads BEFORE AC opens WFP.
        /// </summary>
        public static string DetectBlockingAntiCheatProcessesFast()
        {
            IntPtr snap = IntPtr.Zero;
            try
            {
                snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (snap == IntPtr.Zero || snap == WinDivertNative.InvalidHandleValue)
                    return "";
                PROCESSENTRY32W entry = new PROCESSENTRY32W();
                entry.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (!Process32FirstW(snap, ref entry))
                    return "";
                do
                {
                    string exe = entry.szExeFile;
                    if (IsBlockingAntiCheatProcessExeName(exe))
                    {
                        return exe;
                    }
                }
                while (Process32NextW(snap, ref entry));
                return "";
            }
            catch
            {
                return "";
            }
            finally
            {
                if (snap != IntPtr.Zero && snap != WinDivertNative.InvalidHandleValue)
                {
                    try { CloseWin32Handle(snap); } catch { }
                }
            }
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
        /// Ultra-fast (&lt;0.3ms) single-SCM-handle scan across all kernel &amp; launcher anti-cheat services that conflict with WinDivert64.sys.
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
                for (int i = 0; i < BlockingAntiCheatHelperServices.Length; i++)
                {
                    if (IsServiceRunningOnScm(scm, BlockingAntiCheatHelperServices[i]))
                        return BlockingAntiCheatHelperServices[i];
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
            // Live diagnostics proved FACEIT can coexist with WinDivertOpen while the 10 blocking kernel AC drivers conflict with WinDivert64.sys.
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
                    for (int i = 0; i < BlockingAntiCheatHelperServices.Length; i++)
                    {
                        if (IsServiceRunningOnScm(scm, BlockingAntiCheatHelperServices[i]))
                            found.Add(BlockingAntiCheatHelperServices[i]);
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
            if (found.Count == 0)
            {
                string fastProc = DetectBlockingAntiCheatProcessesFast();
                if (!string.IsNullOrEmpty(fastProc))
                {
                    found.Add(fastProc);
                }
                else if (includeCoexistingAc)
                {
                    try
                    {
                        foreach (Process proc in Process.GetProcesses())
                        {
                            try
                            {
                                string name = proc.ProcessName ?? "";
                                if (name.IndexOf("FACEIT", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    if (!found.Contains(name)) found.Add(name);
                                }
                            }
                            finally
                            {
                                try { proc.Dispose(); } catch { }
                            }
                        }
                    }
                    catch { }
                }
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
            string fastProc = DetectBlockingAntiCheatProcessesFast();
            if (!string.IsNullOrEmpty(fastProc) &&
                !fastProc.StartsWith("vg", StringComparison.OrdinalIgnoreCase))
            {
                return true;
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
            UnsubscribeGgcPreArmEvent();
            UnsubscribeNetworkEvents();
            if (_hyperReframer != null)
            {
                _hyperReframer.Dispose();
            }
            _tgBridge.Dispose();
            try { _hyperRebuildEvent.Dispose(); } catch { }
        }
    }
}
