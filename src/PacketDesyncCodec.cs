using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace NetPulse.Bypass
{
    public struct ParsedPacket
    {
        public bool IsIPv6;
        public int IpHdrOffset;
        public int IpHdrLength;
        public int TotalLength;
        public byte Protocol;       // 6 = TCP, 17 = UDP
        public byte Ttl;            // IPv4 TTL or IPv6 HopLimit
        public int TtlOffset;
        public int L4Offset;
        public int L4HeaderLength;
        public int PayloadOffset;
        public int PayloadLength;

        public ushort SrcPort;
        public ushort DstPort;
        public uint TcpSeq;
        public uint TcpAck;
        public byte TcpFlags;       // FIN=1, SYN=2, RST=4, PSH=8, ACK=16, URG=32
        public ushort TcpWindow;
        public ushort IpId;

        public uint IPv4SrcAddr;    // host-order uint32 for fast dictionary keying
        public uint IPv4DstAddr;
        public ulong IPv6SrcAddrHi; // upper 64 bits of IPv6 source address
        public ulong IPv6SrcAddrLo; // lower 64 bits of IPv6 source address
        public ulong IPv6SrcAddr => IPv6SrcAddrHi ^ (IPv6SrcAddrLo * 0x9E3779B97F4A7C15UL);
        public ulong IPv6DstAddrHi; // upper 64 bits of IPv6 destination address
        public ulong IPv6DstAddrLo; // lower 64 bits of IPv6 destination address
        public ulong IPv6DstAddr => IPv6DstAddrHi ^ (IPv6DstAddrLo * 0x9E3779B97F4A7C15UL);

        public static bool TryParse(byte[] buf, int len, out ParsedPacket pkt)
        {
            pkt = default(ParsedPacket);
            if (buf == null || len < 20) return false;

            int version = (buf[0] >> 4) & 0x0F;
            if (version == 4)
            {
                int ihl = (buf[0] & 0x0F) * 4;
                if (ihl < 20 || len < ihl) return false;

                int totalLen = ((buf[2] & 0xFF) << 8) | (buf[3] & 0xFF);
                // Windows LSOv2/TSO can leave IPv4 TotalLength == 0 on large outbound offloaded TCP packets (up to 128KB Handle 2/4 recvBuf)
                if (totalLen == 0 && len >= ihl && len <= 131072)
                {
                    totalLen = len;
                }
                if (totalLen < ihl || totalLen > len) return false;

                // Ignore non-zero IP fragments
                int frag = ((buf[6] & 0x1F) << 8) | (buf[7] & 0xFF);
                if (frag != 0) return false;

                pkt.IsIPv6 = false;
                pkt.IpHdrOffset = 0;
                pkt.IpHdrLength = ihl;
                pkt.TotalLength = totalLen;
                pkt.Ttl = buf[8];
                pkt.TtlOffset = 8;
                pkt.IpId = ReadUInt16Be(buf, 4);
                pkt.Protocol = buf[9];
                pkt.L4Offset = ihl;
                pkt.IPv4SrcAddr = ReadUInt32Be(buf, 12);
                pkt.IPv4DstAddr = ReadUInt32Be(buf, 16);
            }
            else if (version == 6)
            {
                if (len < 40) return false;
                int payloadLen = ((buf[4] & 0xFF) << 8) | (buf[5] & 0xFF);
                int totalLen = 40 + payloadLen;
                // Windows LSOv2/TSO can leave IPv6 PayloadLength == 0 on large outbound offloaded TCP packets (up to 128KB Handle 2/4 recvBuf)
                if (payloadLen == 0 && len >= 60 && len <= 131072 &&
                    (buf[6] == 6 || buf[6] == 0 || buf[6] == 43 || buf[6] == 60))
                {
                    totalLen = len;
                }
                if (totalLen > len) return false;

                byte nextHdr = buf[6];
                int offset = 40;
                for (int hop = 0; hop < 8; hop++)
                {
                    if (nextHdr == 6 || nextHdr == 17 || nextHdr == 58) break;
                    if (nextHdr == 0 || nextHdr == 43 || nextHdr == 60) // Hop-by-hop, Routing, Destination
                    {
                        if (offset + 2 > totalLen) return false;
                        nextHdr = buf[offset];
                        int extLen = (buf[offset + 1] + 1) * 8;
                        offset += extLen;
                    }
                    else
                    {
                        return false;
                    }
                }

                pkt.IsIPv6 = true;
                pkt.IpHdrOffset = 0;
                pkt.IpHdrLength = offset;
                pkt.TotalLength = totalLen;
                pkt.Ttl = buf[7];
                pkt.TtlOffset = 7;
                pkt.Protocol = nextHdr;
                pkt.L4Offset = offset;
                pkt.IPv6SrcAddrHi = ReadUInt64Be(buf, 8);
                pkt.IPv6SrcAddrLo = ReadUInt64Be(buf, 16);
                pkt.IPv6DstAddrHi = ReadUInt64Be(buf, 24);
                pkt.IPv6DstAddrLo = ReadUInt64Be(buf, 32);
            }
            else
            {
                return false;
            }

            if (pkt.Protocol == 6) // TCP
            {
                if (pkt.L4Offset + 20 > pkt.TotalLength) return false;
                int tcpHdrLen = ((buf[pkt.L4Offset + 12] >> 4) & 0x0F) * 4;
                if (tcpHdrLen < 20 || pkt.L4Offset + tcpHdrLen > pkt.TotalLength) return false;

                pkt.L4HeaderLength = tcpHdrLen;
                pkt.SrcPort = ReadUInt16Be(buf, pkt.L4Offset);
                pkt.DstPort = ReadUInt16Be(buf, pkt.L4Offset + 2);
                pkt.TcpSeq = ReadUInt32Be(buf, pkt.L4Offset + 4);
                pkt.TcpAck = ReadUInt32Be(buf, pkt.L4Offset + 8);
                pkt.TcpFlags = buf[pkt.L4Offset + 13];
                pkt.TcpWindow = ReadUInt16Be(buf, pkt.L4Offset + 14);
                pkt.PayloadOffset = pkt.L4Offset + tcpHdrLen;
                pkt.PayloadLength = pkt.TotalLength - pkt.PayloadOffset;
                return true;
            }

            if (pkt.Protocol == 17) // UDP
            {
                if (pkt.L4Offset + 8 > pkt.TotalLength) return false;
                int udpLen = ReadUInt16Be(buf, pkt.L4Offset + 4);
                if (udpLen < 8 || pkt.L4Offset + udpLen > pkt.TotalLength) return false;

                pkt.L4HeaderLength = 8;
                pkt.SrcPort = ReadUInt16Be(buf, pkt.L4Offset);
                pkt.DstPort = ReadUInt16Be(buf, pkt.L4Offset + 2);
                pkt.PayloadOffset = pkt.L4Offset + 8;
                pkt.PayloadLength = udpLen - 8;
                return true;
            }

            if ((pkt.Protocol == 1 && !pkt.IsIPv6) || (pkt.Protocol == 58 && pkt.IsIPv6)) // ICMPv4 / ICMPv6
            {
                if (pkt.L4Offset + 8 > pkt.TotalLength) return false;
                pkt.L4HeaderLength = 8;
                pkt.PayloadOffset = pkt.L4Offset + 8;
                pkt.PayloadLength = pkt.TotalLength - pkt.PayloadOffset;
                return true;
            }

            return false;
        }

        public static ushort ReadUInt16Be(byte[] b, int off) =>
            (ushort)(((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF));

        public static uint ReadUInt32Be(byte[] b, int off) =>
            ((uint)(b[off] & 0xFF) << 24) |
            ((uint)(b[off + 1] & 0xFF) << 16) |
            ((uint)(b[off + 2] & 0xFF) << 8) |
            (uint)(b[off + 3] & 0xFF);

        public static ulong ReadUInt64Be(byte[] b, int off) =>
            ((ulong)ReadUInt32Be(b, off) << 32) | ReadUInt32Be(b, off + 4);
    }

    public sealed class DesyncPacketAction
    {
        public byte[] PacketBytes;
        public int PacketLength;
        public int L4Offset;
        public bool BadTcpChecksum;
        public bool IsFake;
    }

    internal sealed class ThreadBufferPool
    {
        private readonly byte[][] _slots;
        private readonly DesyncPacketAction[] _actions;
        private int _nextSlot;

        public readonly List<DesyncPacketAction> ActionList = new List<DesyncPacketAction>(24);
        public readonly List<int> CutsScratch = new List<int>(24);

        public ThreadBufferPool(int slotCount = 40, int slotSize = 2048)
        {
            _slots = new byte[slotCount][];
            _actions = new DesyncPacketAction[slotCount];
            for (int i = 0; i < slotCount; i++)
            {
                _slots[i] = new byte[slotSize];
                _actions[i] = new DesyncPacketAction();
            }
        }

        public void Reset()
        {
            _nextSlot = 0;
            ActionList.Clear();
        }

        public byte[] AcquirePacketBuffer(int minSize)
        {
            if (_nextSlot < _slots.Length && minSize <= _slots[_nextSlot].Length)
            {
                return _slots[_nextSlot];
            }
            return new byte[minSize];
        }

        public DesyncPacketAction AcquireAction(byte[] buf, int len, int l4Offset, bool badTcpChecksum, bool isFake)
        {
            DesyncPacketAction act;
            if (_nextSlot < _actions.Length && ReferenceEquals(buf, _slots[_nextSlot]))
            {
                act = _actions[_nextSlot];
                _nextSlot++;
            }
            else
            {
                act = new DesyncPacketAction();
            }
            act.PacketBytes = buf;
            act.PacketLength = len;
            act.L4Offset = l4Offset;
            act.BadTcpChecksum = badTcpChecksum;
            act.IsFake = isFake;
            return act;
        }
    }

    /// <summary>
    /// Pure managed IPv4/IPv6/TCP/UDP packet manipulation & DPI desync engine:
    /// - TLS Fake ClientHello (pre-templated spoofed SNI max.ru / vk.com / gosuslugi.ru; NEVER valid Seq+Ack+Checksum)
    /// - MultiDisorder out-of-order TCP segmentation strictly enforcing seg.Length &lt;= seg.Offset across ALL segments
    /// - QUIC Initial (ver != 0 + header check) & Discord Voice IP Discovery / STUN / DTLS UDP fake injection
    /// - Transparent DNS (UDP:53) RFC 1035 wire parser & inbound packet reply builder
    /// </summary>
    public static class PacketDesyncCodec
    {
        public const byte TcpFlagFin = 0x01;
        public const byte TcpFlagSyn = 0x02;
        public const byte TcpFlagRst = 0x04;
        public const byte TcpFlagPsh = 0x08;
        public const byte TcpFlagAck = 0x10;
        public const byte TcpFlagUrg = 0x20;

        // Reserve 92B+ header budget (40B IPv6 + 32B TCP TS + 20B MD5Sig) so packets NEVER exceed PPPoE 1492 or L2TP 1400 MTU
        private const int MaxTcpSegmentPayload = 1260;
        private static int _effectiveMaxTcpPayload = 1260;

        public static int EffectiveMaxTcpPayload => System.Threading.Volatile.Read(ref _effectiveMaxTcpPayload);
        internal static int ActiveMaxTcpSegmentPayload => Math.Min(MaxTcpSegmentPayload, EffectiveMaxTcpPayload);

        internal static uint ComputePreemptiveContEndSeq(uint baseSeq, int seg1PayloadLen, int totalAnnouncedLen, int maxSegPayload)
        {
            if (seg1PayloadLen <= 0 || totalAnnouncedLen <= seg1PayloadLen) return baseSeq;
            int remAfterSeg1 = totalAnnouncedLen - seg1PayloadLen;
            int expectedContLen = Math.Min(maxSegPayload, Math.Max(64, remAfterSeg1));
            int remAfterSeg2 = remAfterSeg1 - seg1PayloadLen;
            if (remAfterSeg2 > 0)
            {
                int expectedCont2Len = Math.Min(maxSegPayload, Math.Max(64, remAfterSeg2));
                return unchecked(baseSeq + (uint)seg1PayloadLen + (uint)seg1PayloadLen + (uint)expectedCont2Len);
            }
            return unchecked(baseSeq + (uint)seg1PayloadLen + (uint)expectedContLen);
        }

        public static void SetActiveInterfaceMtu(int interfaceMtu)
        {
            int safePayload = NetworkAccelerator.ComputeSafeTcpPayloadForMtu(interfaceMtu);
            System.Threading.Volatile.Write(ref _effectiveMaxTcpPayload, safePayload);
        }

        private static readonly string[] SpoofFakeSnis = PolymorphicStealthCodec.WhitelistBenignSnis;

        public static string[] GetSpoofFakeSnisForTest() => (string[])PolymorphicStealthCodec.WhitelistBenignSnis.Clone();

        /// <summary>
        /// True only for loopback (127/8, ::1), unspecified (0/8, ::), or multicast/broadcast (224+/4, ff00::/8).
        /// Allows LAN RFC1918 (192.168.0.1, 10.0.0.1, 172.16-31.*) and IPv6 link-local (fe80::/10) router DNS servers!
        /// </summary>
        public static bool IsLoopbackOrMulticastIp(byte[] buf, in ParsedPacket pkt)
        {
            if (!pkt.IsIPv6)
            {
                uint dst = pkt.IPv4DstAddr;
                uint b0 = (dst >> 24) & 0xFF;
                if (b0 == 0 || b0 == 127 || b0 >= 224) return true;
                return false;
            }
            else
            {
                int dstOff = 24;
                if (buf[dstOff] == 0xFF) return true; // ff00::/8 multicast
                bool allZeroPrefix = true;
                for (int i = 0; i < 15; i++)
                {
                    if (buf[dstOff + i] != 0) { allZeroPrefix = false; break; }
                }
                if (allZeroPrefix && buf[dstOff + 15] <= 1) return true; // :: or ::1
                return false;
            }
        }

        public static bool IsExcludedOrPrivateIp(byte[] buf, in ParsedPacket pkt)
        {
            if (!pkt.IsIPv6)
            {
                uint dst = pkt.IPv4DstAddr;
                uint b0 = (dst >> 24) & 0xFF;
                uint b1 = (dst >> 16) & 0xFF;
                if (b0 == 0 || b0 == 10 || b0 == 25 || b0 == 26 || b0 == 127) return true;
                if (b0 == 100 && b1 >= 64 && b1 <= 127) return true; // CGNAT
                if (b0 == 169 && b1 == 254) return true;             // Link-local
                if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;  // RFC1918
                if (b0 == 192 && b1 == 168) return true;             // RFC1918
                if (b0 == 198 && (b1 == 18 || b1 == 19)) return true;// Fake-IP benchmark range (198.18.0.0/15)
                if (b0 >= 224) return true;                          // Multicast / reserved
                return false;
            }
            else
            {
                int dstOff = 24;
                byte a0 = buf[dstOff];
                byte a1 = buf[dstOff + 1];
                if (a0 == 0xFF) return true;                         // ff00::/8 multicast
                if ((a0 & 0xFE) == 0xFC) return true;                // fc00::/7 ULA
                if (a0 == 0xFE && (a1 & 0xC0) == 0x80) return true;  // fe80::/10 link-local
                bool allZeroPrefix = true;
                for (int i = 0; i < 15; i++)
                {
                    if (buf[dstOff + i] != 0) { allZeroPrefix = false; break; }
                }
                if (allZeroPrefix && buf[dstOff + 15] <= 1) return true; // :: or ::1
                return false;
            }
        }

        /// <summary>
        /// Checks whether an IPv4 address (host-order uint32) belongs to official Telegram production DC/CDN subnets.
        /// Covers 149.154.160.0/20, 91.108.4.0/22..91.108.20.0/22, 91.108.56.0/22, 91.105.192.0/23,
        /// 95.161.64.0/20 (incl. 95.161.76.0/24), and 185.76.151.0/24.
        /// </summary>
        public static bool IsTelegramDcIPv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFF;
            uint b1 = (ip >> 16) & 0xFF;
            uint b2 = (ip >> 8) & 0xFF;
            if (b0 == 149 && b1 == 154 && (b2 & 0xF0) == 160) return true; // 149.154.160.0/20
            if (b0 == 91 && b1 == 108 && ((b2 >= 4 && b2 <= 23) || (b2 >= 56 && b2 <= 59))) return true;
            if (b0 == 91 && b1 == 105 && (b2 == 192 || b2 == 193)) return true; // 91.105.192.0/23
            if (b0 == 95 && b1 == 161 && b2 >= 64 && b2 <= 79) return true;     // 95.161.64.0/20 (incl. 95.161.76.0/24)
            if (b0 == 185 && b1 == 76 && b2 == 151) return true;                // 185.76.151.0/24
            if (b0 == 194 && b1 == 221 && b2 == 250) return true;               // 194.221.250.0/24 (DC4)
            return false;
        }

        /// <summary>
        /// Checks whether an IPv4 address (host-order uint32) belongs to Discord's dedicated AS49544 Voice subnet (66.22.192.0/18).
        /// </summary>
        public static bool IsDiscordVoiceCidrIPv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFF;
            uint b1 = (ip >> 16) & 0xFF;
            uint b2 = (ip >> 8) & 0xFF;
            return b0 == 66 && b1 == 22 && b2 >= 192;
        }

        /// <summary>
        /// Checks whether an IPv4 address + UDP destination port belongs to Discord's static dedicated AS49544 voice range
        /// (66.22.192.0/18). Dynamic *.discord.media IPs (including 35.216.0.0/14 GCP endpoints) are learned per-/32 via DoH.
        /// </summary>
        public static bool IsDiscordVoiceRangeIPv4(uint ip, ushort dstPort)
        {
            return IsDiscordVoiceCidrIPv4(ip);
        }

        /// <summary>
        /// Checks whether an IPv4 address + UDP destination port belongs to live-observed Discord Voice Cloudflare Spectrum
        /// (104.29.128.0/19 ports 19000..20000) or Finland GCP europe-north1 (35.217.0.0/16 ports 50000..65535) voice pools.
        /// </summary>
        public static bool IsKnownDiscordSpectrumOrGcpVoiceIPv4(uint ipHostOrder, ushort port)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFF;
            uint b1 = (ipHostOrder >> 16) & 0xFF;
            uint b2 = (ipHostOrder >> 8) & 0xFF;
            if (b0 == 104 && b1 == 29 && b2 >= 128 && b2 <= 159 && port >= 19000 && port <= 20000)
                return true;
            if (b0 == 35 && b1 == 217 && port >= 50000 && port <= 65535)
                return true;
            return false;
        }

        /// <summary>
        /// Major online game gameplay UDP port blocks (0ms passthrough, never receive voice decoys):
        /// Overwatch/Blizzard (1119, 3724, 6113, 26503-26520), DayZ/Arma (2302-2305), Valheim (2456-2458),
        /// Xbox/CoD (3074, 4380), STUN/games (3478-3479), EA/BF (3659), Warframe (4950-4955),
        /// Riot/LoL (5000-5500), GTA (6672), Valorant+DBD/Unreal (7000-8500), Fortnite/Epic (9000-9100),
        /// PUBG/BattlEye (14000-14100), Minecraft Bedrock/Java (19132-19133, 25565), War Thunder/WoT (20000-20020, 32800-32900),
        /// HoYoverse (22101-22102), Steam SDR/CS2/Dota2 (27000-27200), Rust (28015-28016),
        /// Palworld/EFT (30000-30009), FiveM (30120), Apex/EA (37000-40000).
        /// </summary>
        // Single source of truth mirrored in WinDivertEngine.NonGameUdpSrcPortFilter / NonGameUdpDstPortFilter — keep in sync!
        public static bool IsKnownGameUdpPort(ushort port)
        {
            return port == 1119 ||
                   (port >= 2302 && port <= 2305) ||   // DayZ / Arma
                   (port >= 2456 && port <= 2458) ||   // Valheim
                   port == 3074 ||
                   (port >= 3478 && port <= 3479) ||
                   port == 3659 ||
                   port == 3724 ||                     // Overwatch / Blizzard
                   port == 4380 ||
                   (port >= 4950 && port <= 4955) ||   // Warframe
                   (port >= 5000 && port <= 5500) ||   // Riot/LoL + Photon (5055-5058)
                   port == 6113 ||                     // Overwatch / Blizzard
                   port == 6672 ||
                   (port >= 7000 && port <= 8500) ||   // Valorant/DBD/Unreal
                   (port >= 9000 && port <= 9100) ||   // Fortnite/Epic
                   (port >= 14000 && port <= 14100) || // PUBG / BattlEye match
                   (port >= 19132 && port <= 19133) || // Minecraft Bedrock
                   (port >= 20000 && port <= 20020) || // War Thunder / WoT
                   (port >= 22101 && port <= 22102) || // HoYoverse / Genshin
                   port == 25565 ||                    // Minecraft Java
                   (port >= 26503 && port <= 26520) || // Overwatch / Blizzard
                   (port >= 27000 && port <= 27200) || // Steam SDR / CS2 / Dota 2
                   (port >= 28015 && port <= 28016) || // Rust
                   (port >= 30000 && port <= 30009) || // Palworld / EFT
                   port == 30120 ||                    // FiveM
                   (port >= 32800 && port <= 32900) || // War Thunder / WoT
                   (port >= 37000 && port <= 40000);   // Apex / EA
        }

        /// <summary>
        /// Checks whether an IPv6 packet's destination address belongs to official Telegram DC IPv6 prefixes
        /// (2001:b28:f23c::/48, 2001:b28:f23d::/48, 2001:b28:f23f::/48, 2001:67c:4e8::/48, 2a0a:f280::/32).
        /// </summary>
        public static bool IsTelegramDcIPv6Dst(byte[] buf, int len)
        {
            if (buf == null || len < 40 || ((buf[0] >> 4) & 0x0F) != 6) return false;
            // IPv6 DstAddr at offset 24..39
            if (buf[24] == 0x20 && buf[25] == 0x01)
            {
                // 2001:0b28:f23c::/48, 2001:0b28:f23d::/48, or 2001:0b28:f23f::/48
                if (buf[26] == 0x0B && buf[27] == 0x28 && buf[28] == 0xF2 &&
                    (buf[29] == 0x3C || buf[29] == 0x3D || buf[29] == 0x3F))
                    return true;
                // 2001:067c:04e8::/48
                if (buf[26] == 0x06 && buf[27] == 0x7C && buf[28] == 0x04 && buf[29] == 0xE8)
                    return true;
            }
            // 2a0a:f280::/32
            if (buf[24] == 0x2A && buf[25] == 0x0A && buf[26] == 0xF2 && buf[27] == 0x80)
                return true;
            return false;
        }

        public static string FormatIPv4(uint ip)
        {
            return ((ip >> 24) & 0xFF) + "." + ((ip >> 16) & 0xFF) + "." + ((ip >> 8) & 0xFF) + "." + (ip & 0xFF);
        }

        public static bool IsLocalOnlyHostname(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return true;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2) h = h.Substring(1, h.Length - 2);
            if (h.Length == 0 || h == "localhost") return true;
            if (h.IndexOf('.') >= 0 || h.IndexOf(':') >= 0)
            {
                System.Net.IPAddress ip;
                if (System.Net.IPAddress.TryParse(h, out ip))
                    return !DohResolver.IsValidPublicUnicastIp(ip);
            }
            if (!h.Contains(".")) return true;
            return h.EndsWith(".localhost", StringComparison.Ordinal) ||
                   h.EndsWith(".local", StringComparison.Ordinal) ||
                   h.EndsWith(".lan", StringComparison.Ordinal) ||
                   h.EndsWith(".home", StringComparison.Ordinal) ||
                   h.EndsWith(".home.arpa", StringComparison.Ordinal) ||
                   h.EndsWith(".arpa", StringComparison.Ordinal) ||
                   h.EndsWith(".internal", StringComparison.Ordinal) ||
                   h.EndsWith(".mshome.net", StringComparison.Ordinal) ||
                   h.EndsWith(".localdomain", StringComparison.Ordinal) ||
                   h.EndsWith(".corp", StringComparison.Ordinal) ||
                   h.EndsWith(".intranet", StringComparison.Ordinal) ||
                   h.EndsWith(".ts.net", StringComparison.Ordinal) ||
                   h == "wpad" || h.StartsWith("wpad.", StringComparison.Ordinal) ||
                   h == "isatap" || h.StartsWith("isatap.", StringComparison.Ordinal);
        }

        public static bool IsNcsiOrConnectivityDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0) return false;
            return MatchesDomainSuffix(h, "msftconnecttest.com") ||
                   MatchesDomainSuffix(h, "msftncsi.com") ||
                   MatchesDomainSuffix(h, "captive.apple.com") ||
                   MatchesDomainSuffix(h, "detectportal.firefox.com") ||
                   MatchesDomainSuffix(h, "nmcheck.gnome.org") ||
                   MatchesDomainSuffix(h, "networkcheck.kde.org");
        }

        public static bool IsPureDomesticDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2) h = h.Substring(1, h.Length - 2);
            if (h.Length == 0 || h == "localhost") return true;
            if (h.IndexOf('.') >= 0 || h.IndexOf(':') >= 0)
            {
                System.Net.IPAddress ip;
                if (System.Net.IPAddress.TryParse(h, out ip))
                    return !DohResolver.IsValidPublicUnicastIp(ip);
            }
            if (!h.Contains(".")) return true;

            return h.EndsWith(".ru", StringComparison.Ordinal) ||
                   h.EndsWith(".xn--p1ai", StringComparison.Ordinal) ||
                   h.EndsWith(".рф", StringComparison.Ordinal) ||
                   h.EndsWith(".su", StringComparison.Ordinal) ||
                   h.EndsWith(".by", StringComparison.Ordinal) ||
                   h.EndsWith(".kz", StringComparison.Ordinal) ||
                   h.EndsWith(".localhost", StringComparison.Ordinal) ||
                   h.EndsWith(".local", StringComparison.Ordinal) ||
                   h.EndsWith(".lan", StringComparison.Ordinal) ||
                   h.EndsWith(".home", StringComparison.Ordinal) ||
                   h.EndsWith(".home.arpa", StringComparison.Ordinal) ||
                   h.EndsWith(".internal", StringComparison.Ordinal) ||
                   h.EndsWith(".mshome.net", StringComparison.Ordinal) ||
                   h.EndsWith(".localdomain", StringComparison.Ordinal) ||
                   h.EndsWith(".corp", StringComparison.Ordinal) ||
                   h.EndsWith(".intranet", StringComparison.Ordinal) ||
                   h.EndsWith(".ts.net", StringComparison.Ordinal) ||
                   h.EndsWith(".arpa", StringComparison.Ordinal) ||
                   h == "vk.com" || h.EndsWith(".vk.com", StringComparison.Ordinal) ||
                   h == "vk.me" || h.EndsWith(".vk.me", StringComparison.Ordinal) ||
                   h == "vk.cc" || h.EndsWith(".vk.cc", StringComparison.Ordinal) ||
                   h == "vk-cdn.net" || h.EndsWith(".vk-cdn.net", StringComparison.Ordinal) ||
                   h == "vk-portal.net" || h.EndsWith(".vk-portal.net", StringComparison.Ordinal) ||
                   h == "userapi.com" || h.EndsWith(".userapi.com", StringComparison.Ordinal) ||
                   h == "vkuseraudio.net" || h.EndsWith(".vkuseraudio.net", StringComparison.Ordinal) ||
                   h == "vkuservideo.net" || h.EndsWith(".vkuservideo.net", StringComparison.Ordinal) ||
                   h == "vkuserphoto.net" || h.EndsWith(".vkuserphoto.net", StringComparison.Ordinal) ||
                   h == "vkuserlive.net" || h.EndsWith(".vkuserlive.net", StringComparison.Ordinal) ||
                   h == "yandex.net" || h.EndsWith(".yandex.net", StringComparison.Ordinal) ||
                   h == "yandex.com" || h.EndsWith(".yandex.com", StringComparison.Ordinal) ||
                   h == "yandex.st" || h.EndsWith(".yandex.st", StringComparison.Ordinal) ||
                   h == "yastatic.net" || h.EndsWith(".yastatic.net", StringComparison.Ordinal) ||
                   h == "avito.st" || h.EndsWith(".avito.st", StringComparison.Ordinal) ||
                   h == "mycdn.me" || h.EndsWith(".mycdn.me", StringComparison.Ordinal) ||
                   h == "ozonusercontent.com" || h.EndsWith(".ozonusercontent.com", StringComparison.Ordinal) ||
                   h == "wbstatic.net" || h.EndsWith(".wbstatic.net", StringComparison.Ordinal) ||
                   h == "sber.me" || h.EndsWith(".sber.me", StringComparison.Ordinal) ||
                   h == "sberdevices.net" || h.EndsWith(".sberdevices.net", StringComparison.Ordinal) ||
                   h == "max.ru" || h.EndsWith(".max.ru", StringComparison.Ordinal) ||
                   h == "gosuslugi.ru" || h.EndsWith(".gosuslugi.ru", StringComparison.Ordinal) ||
                   h == "sberbank.ru" || h.EndsWith(".sberbank.ru", StringComparison.Ordinal) ||
                   h == "mail.ru" || h.EndsWith(".mail.ru", StringComparison.Ordinal) ||
                   h == "ozon.ru" || h.EndsWith(".ozon.ru", StringComparison.Ordinal) ||
                   h == "wildberries.ru" || h.EndsWith(".wildberries.ru", StringComparison.Ordinal) ||
                   h == "wb.ru" || h.EndsWith(".wb.ru", StringComparison.Ordinal) ||
                   h == "avito.ru" || h.EndsWith(".avito.ru", StringComparison.Ordinal) ||
                   h == "dzen.ru" || h.EndsWith(".dzen.ru", StringComparison.Ordinal) ||
                   h == "ok.ru" || h.EndsWith(".ok.ru", StringComparison.Ordinal) ||
                   h == "ya.ru" || h.EndsWith(".ya.ru", StringComparison.Ordinal) ||
                   h == "rutube.ru" || h.EndsWith(".rutube.ru", StringComparison.Ordinal);
        }

        public static bool IsDomesticDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (IsPureDomesticDomain(h) || BypassProxyEngine.IsDomesticOrDirectHost(h)) return true;

            return h == "max.ru" || h.EndsWith(".max.ru", StringComparison.Ordinal) ||
                   h == "gosuslugi.ru" || h.EndsWith(".gosuslugi.ru", StringComparison.Ordinal) ||
                   h == "sberbank.ru" || h.EndsWith(".sberbank.ru", StringComparison.Ordinal) ||
                   h == "mail.ru" || h.EndsWith(".mail.ru", StringComparison.Ordinal) ||
                   h == "ozon.ru" || h.EndsWith(".ozon.ru", StringComparison.Ordinal) ||
                   h == "wildberries.ru" || h.EndsWith(".wildberries.ru", StringComparison.Ordinal) ||
                   h == "wb.ru" || h.EndsWith(".wb.ru", StringComparison.Ordinal) ||
                   h == "avito.ru" || h.EndsWith(".avito.ru", StringComparison.Ordinal) ||
                   h == "dzen.ru" || h.EndsWith(".dzen.ru", StringComparison.Ordinal) ||
                   h == "ok.ru" || h.EndsWith(".ok.ru", StringComparison.Ordinal) ||
                   h == "ya.ru" || h.EndsWith(".ya.ru", StringComparison.Ordinal) ||
                   h == "rutube.ru" || h.EndsWith(".rutube.ru", StringComparison.Ordinal) ||
                   h == "vk.me" || h.EndsWith(".vk.me", StringComparison.Ordinal) ||
                   h == "vk-cdn.net" || h.EndsWith(".vk-cdn.net", StringComparison.Ordinal) ||
                   h.EndsWith(".рф", StringComparison.Ordinal) ||
                   h.EndsWith(".lan", StringComparison.Ordinal) ||
                   h.EndsWith(".home", StringComparison.Ordinal) ||
                   h.EndsWith(".internal", StringComparison.Ordinal) ||
                   h.EndsWith(".mshome.net", StringComparison.Ordinal) ||
                   h.EndsWith(".localdomain", StringComparison.Ordinal) ||
                   h.EndsWith(".arpa", StringComparison.Ordinal) ||
                   !h.Contains(".");
        }

        public static byte ComputeMeasuredHops(byte serverSynAckTtl)
        {
            if (serverSynAckTtl == 0) return 0;
            int origTtl = serverSynAckTtl <= 64 ? 64 : (serverSynAckTtl <= 128 ? 128 : 255);
            int hops = origTtl - serverSynAckTtl;
            if (hops < 1) hops = 1;
            if (hops > 64) hops = 64;
            return (byte)hops;
        }

        public static byte ComputeAutoTtl(byte serverSynAckTtl)
        {
            if (serverSynAckTtl == 0) return 10;
            int origTtl = serverSynAckTtl <= 64 ? 64 : (serverSynAckTtl <= 128 ? 128 : 255);
            int hops = origTtl - serverSynAckTtl;
            int ttl = hops - 2;
            if (ttl < 3) ttl = 3;
            if (ttl > 18) ttl = 18;
            return (byte)ttl;
        }

        /// <summary>
        /// Matches YouTube video CDN hosts: *.googlevideo.com / googlevideo.com AND *.c.youtube.com / c.youtube.com.
        /// </summary>
        public static bool IsGoogleVideoOrCdnHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.');
            return MatchesDomainSuffix(h, "googlevideo.com") ||
                   MatchesDomainSuffix(h, "c.youtube.com");
        }

        public static bool IsYoutubeOrGoogleVideoHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.');
            return MatchesDomainSuffix(h, "googlevideo.com") ||
                   MatchesDomainSuffix(h, "youtube.com") ||
                   MatchesDomainSuffix(h, "youtube-nocookie.com") ||
                   MatchesDomainSuffix(h, "ytimg.com") ||
                   MatchesDomainSuffix(h, "ggpht.com") ||
                   MatchesDomainSuffix(h, "youtu.be") ||
                   MatchesDomainSuffix(h, "youtubei.googleapis.com") ||
                   MatchesDomainSuffix(h, "jnn-pa.googleapis.com") ||
                   MatchesDomainSuffix(h, "yt3.googleusercontent.com") ||
                   MatchesDomainSuffix(h, "lh3.googleusercontent.com") ||
                   MatchesDomainSuffix(h, "suggestqueries.google.com");
        }

        public static bool IsDiscordHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return host == "discord.com" || host.EndsWith(".discord.com", StringComparison.Ordinal) ||
                   host == "discordapp.com" || host.EndsWith(".discordapp.com", StringComparison.Ordinal) ||
                   host == "discordapp.net" || host.EndsWith(".discordapp.net", StringComparison.Ordinal) ||
                   host == "discord.gg" || host.EndsWith(".discord.gg", StringComparison.Ordinal) ||
                   host == "discord.media" || host.EndsWith(".discord.media", StringComparison.Ordinal) ||
                   host == "discord.co" || host.EndsWith(".discord.co", StringComparison.Ordinal) ||
                   host == "dis.gd" || host.EndsWith(".dis.gd", StringComparison.Ordinal) ||
                   host == "discordcdn.com" || host.EndsWith(".discordcdn.com", StringComparison.Ordinal);
        }

        private static readonly string[] PassthroughGameDomains = new string[]
        {
            "easyanticheat.net",
            "easy.ac",
            "eac-cdn.com",
            "bhvrdbd.com",
            "bhvrinteractive.com",
            "deadbydaylight.com",
            "epicgames.com",
            "epicgames.dev",
            "epicgames.net",
            "epic.gm",
            "fortnite.com",
            "unrealengine.com",
            "steampowered.com",
            "steamcommunity.com",
            "steamcontent.com",
            "steamstatic.com",
            "steamserver.net",
            "steamgames.com",
            "steam-chat.com",
            "valvesoftware.com",
            "vivox.com",
            "playfabapi.com",
            "playfab.com",
            "multiplay.com",
            "hathora.dev",
            "edgegap.com",
            "photonengine.com",
            "photoncloud.com",
            "roblox.com",
            "rbxcdn.com",
            "parsec.app",
            "battleye.com",
            "riotgames.com",
            "riotcdn.net",
            "valorant.com",
            "leagueoflegends.com",
            "apexlegends.com",
            "xboxlive.com",
            "xbox.com",
            "gamepass.com",
            "login.live.com",
            "microsoft.com",
            "msftauth.net",
            "msauth.net",
            "delivery.mp.microsoft.com",
            "windowsupdate.com",
            "epicgames-download1.akamaized.net",
            "steamstatic-a.akamaihd.net",
            "playstation.net",
            "nintendo.net",
            "rockstargames.com",
            "ubisoft.com",
            "ubi.com",
            "ea.com",
            "origin.com",
            "blizzard.com",
            "battle.net",
            "facepunch.com",
            "escapefromtarkov.com",
            "wargaming.net",
            "gaijin.net",
            "hoyoverse.com",
            "mihoyo.com",
            "activision.com",
            "callofduty.com",
            "bungie.net",
            "krafton.com",
            "pubg.com",
            "minecraft.net",
            "mojang.com",
            "unity3d.com",
            "i3d.net",
            "zenlayer.com",
            "supercell.com",
            "2k.com",
            "take2games.com",
            "warnerbros.com",
            "pvp.net",
            "rgpub.io",
            "playvalorant.com",
            "steamusercontent.com",
            "steam-api.com",
            "csgo.com",
            "dota2.com",
            "deadlock.com",
            "rbxinfra.net",
            "rbx.com",
            "robloxlabs.com",
            "demonware.net",
            "callofduty.net",
            "tarkov.com",
            "battlestategames.com",
            "bsg-online.com",
            "warframe.com",
            "digitalextremes.com",
            "respawn.com",
            "dayz.com",
            "bistudio.com",
            "bohemia.net",
            "worldoftanks.com",
            "warthunder.com",
            "gaijinent.com",
            "hoyolab.com",
            "kurogames.com",
            "supercell.net",
            "garena.com",
            "playstation.com",
            "sonyentertainmentnetwork.com",
            "xboxservices.com",
            "agones.dev"
        };

        private static bool MatchesDomainSuffix(string host, string domain)
        {
            if (host.Length == domain.Length)
                return string.Equals(host, domain, StringComparison.OrdinalIgnoreCase);
            return host.Length > domain.Length &&
                   host[host.Length - domain.Length - 1] == '.' &&
                   string.Compare(host, host.Length - domain.Length, domain, 0, domain.Length, StringComparison.OrdinalIgnoreCase) == 0;
        }

        public static bool IsAntiCheatDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.');
            return MatchesDomainSuffix(h, "easyanticheat.net") ||
                   MatchesDomainSuffix(h, "easy.ac") ||
                   MatchesDomainSuffix(h, "eac-cdn.com") ||
                   MatchesDomainSuffix(h, "eac-prod.on.epicgames.com") ||
                   MatchesDomainSuffix(h, "battleye.com") ||
                   MatchesDomainSuffix(h, "faceit.com") ||
                   MatchesDomainSuffix(h, "vanguard.riotgames.com") ||
                   MatchesDomainSuffix(h, "vgk.riotgames.com") ||
                   MatchesDomainSuffix(h, "vgc.riotgames.com") ||
                   MatchesDomainSuffix(h, "eaanticheat.com") ||
                   MatchesDomainSuffix(h, "anticheatexpert.com") ||
                   MatchesDomainSuffix(h, "byfron.com") ||
                   MatchesDomainSuffix(h, "hyperion.roblox.com") ||
                   MatchesDomainSuffix(h, "nprotect.com") ||
                   MatchesDomainSuffix(h, "nprotect.net") ||
                   MatchesDomainSuffix(h, "inca.co.kr") ||
                   MatchesDomainSuffix(h, "wellbia.com") ||
                   MatchesDomainSuffix(h, "xigncode.com") ||
                   MatchesDomainSuffix(h, "ricochet.callofduty.com") ||
                   MatchesDomainSuffix(h, "evenbalance.com") ||
                   MatchesDomainSuffix(h, "punkbuster.com") ||
                   MatchesDomainSuffix(h, "equ8.com") ||
                   MatchesDomainSuffix(h, "denuvo.com") ||
                   MatchesDomainSuffix(h, "codefusion.technology") ||
                   MatchesDomainSuffix(h, "irdeto.com");
        }

        public static bool IsPkiOrStrictHttpHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.Length == 0) return false;
            return h.StartsWith("ocsp.", StringComparison.Ordinal) ||
                   h.StartsWith("ocsp2.", StringComparison.Ordinal) ||
                   h.StartsWith("crl.", StringComparison.Ordinal) ||
                   h.StartsWith("crl3.", StringComparison.Ordinal) ||
                   h.StartsWith("crl4.", StringComparison.Ordinal) ||
                   h.StartsWith("crt.", StringComparison.Ordinal) ||
                   h.StartsWith("aia.", StringComparison.Ordinal) ||
                   h.StartsWith("cdp.", StringComparison.Ordinal) ||
                   h.IndexOf(".ocsp.", StringComparison.Ordinal) >= 0 ||
                   h.IndexOf(".crl.", StringComparison.Ordinal) >= 0 ||
                   MatchesDomainSuffix(h, "o.lencr.org") ||
                   MatchesDomainSuffix(h, "c.lencr.org") ||
                   MatchesDomainSuffix(h, "pki.goog") ||
                   MatchesDomainSuffix(h, "digicert.com") ||
                   MatchesDomainSuffix(h, "sectigo.com") ||
                   MatchesDomainSuffix(h, "globalsign.com") ||
                   MatchesDomainSuffix(h, "amazontrust.com") ||
                   MatchesDomainSuffix(h, "usertrust.com") ||
                   MatchesDomainSuffix(h, "entrust.net") ||
                   MatchesDomainSuffix(h, "comodoca.com") ||
                   MatchesDomainSuffix(h, "godaddy.com") ||
                   MatchesDomainSuffix(h, "identrust.com") ||
                   MatchesDomainSuffix(h, "msocsp.com");
        }

        /// <summary>
        /// Blocked/throttled streaming, social, CDN, and AI targets that must use full hop-independent
        /// Tier 3 StrictTspuMultiFooling (MultiDisorder + BadSeq/MD5Sig/TcpTs + AutoTTL+BadSum) immediately on packet #1.
        /// </summary>
        public static bool IsStrictTspuTargetHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.');
            if (IsAntiCheatDomain(h) || IsPureDomesticDomain(h) || IsPassthroughGameDomain(h)) return false;
            return MatchesDomainSuffix(h, "googlevideo.com") ||
                   MatchesDomainSuffix(h, "youtube.com") ||
                   MatchesDomainSuffix(h, "youtube-nocookie.com") ||
                   MatchesDomainSuffix(h, "ytimg.com") ||
                   MatchesDomainSuffix(h, "ggpht.com") ||
                   MatchesDomainSuffix(h, "youtu.be") ||
                   MatchesDomainSuffix(h, "youtubei.googleapis.com") ||
                   MatchesDomainSuffix(h, "jnn-pa.googleapis.com") ||
                   MatchesDomainSuffix(h, "yt3.googleusercontent.com") ||
                   MatchesDomainSuffix(h, "lh3.googleusercontent.com") ||
                   MatchesDomainSuffix(h, "suggestqueries.google.com") ||
                   MatchesDomainSuffix(h, "instagram.com") ||
                   MatchesDomainSuffix(h, "cdninstagram.com") ||
                   MatchesDomainSuffix(h, "fbcdn.net") ||
                   MatchesDomainSuffix(h, "facebook.com") ||
                   MatchesDomainSuffix(h, "meta.com") ||
                   MatchesDomainSuffix(h, "soundcloud.com") ||
                   MatchesDomainSuffix(h, "sndcdn.com") ||
                   MatchesDomainSuffix(h, "soundcloud.cloud") ||
                   MatchesDomainSuffix(h, "sc-static.net") ||
                   MatchesDomainSuffix(h, "soundcloud.app.goo.gl") ||
                   MatchesDomainSuffix(h, "canva.com") ||
                   MatchesDomainSuffix(h, "discord.com") ||
                   MatchesDomainSuffix(h, "discordapp.com") ||
                   MatchesDomainSuffix(h, "discordapp.net") ||
                   MatchesDomainSuffix(h, "discord.gg") ||
                   MatchesDomainSuffix(h, "discord.media") ||
                   MatchesDomainSuffix(h, "discordcdn.com") ||
                   MatchesDomainSuffix(h, "x.com") ||
                   MatchesDomainSuffix(h, "twitter.com") ||
                   MatchesDomainSuffix(h, "twimg.com") ||
                   MatchesDomainSuffix(h, "pornhub.com") ||
                   MatchesDomainSuffix(h, "phncdn.com") ||
                   MatchesDomainSuffix(h, "chatgpt.com") ||
                   MatchesDomainSuffix(h, "openai.com") ||
                   MatchesDomainSuffix(h, "oaistatic.com") ||
                   MatchesDomainSuffix(h, "oaiusercontent.com") ||
                   MatchesDomainSuffix(h, "claude.ai") ||
                   MatchesDomainSuffix(h, "anthropic.com") ||
                   MatchesDomainSuffix(h, "twitch.tv") ||
                   MatchesDomainSuffix(h, "ttvnw.net") ||
                   MatchesDomainSuffix(h, "jtvnw.net") ||
                   MatchesDomainSuffix(h, "tiktok.com") ||
                   MatchesDomainSuffix(h, "spotify.com") ||
                   MatchesDomainSuffix(h, "scdn.co") ||
                   MatchesDomainSuffix(h, "spotifycdn.com") ||
                   MatchesDomainSuffix(h, "netflix.com") ||
                   MatchesDomainSuffix(h, "rutracker.org") ||
                   MatchesDomainSuffix(h, "ntc.party") ||
                   MatchesDomainSuffix(h, "medium.com");
        }

        /// <summary>
        /// SoundCloud core, API, media, and static asset domains (used for zero-OOB CloudFront protection and QUIC fallback).
        /// </summary>
        public static bool IsSoundCloudHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.');
            if (h.Length == 0) return false;
            return MatchesDomainSuffix(h, "soundcloud.com") ||
                   MatchesDomainSuffix(h, "sndcdn.com") ||
                   MatchesDomainSuffix(h, "soundcloud.cloud") ||
                   MatchesDomainSuffix(h, "sc-static.net") ||
                   MatchesDomainSuffix(h, "soundcloud.app.goo.gl");
        }

        /// <summary>
        /// SoundCloud and CloudFront edges that silently drop TCP MSG_OOB (URG) bytes
        /// (live-verified v2.1.2: zero-OOB 4-record + 16B TCP micro-chunking Compact4Tcp16 wins 4/4 SoundCloud hosts
        /// including i1.sndcdn.com and soundcloud.com in ~170-260ms with 0 OOB / 0 fake packets).
        /// </summary>
        public static bool IsOobHostileOrCloudFrontHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.');
            if (h.Length == 0) return false;
            return IsSoundCloudHost(h) ||
                   MatchesDomainSuffix(h, "cloudfront.net");
        }

        public static bool IsRakNetGameHandshake(byte[] buf, int offset, int len)
        {
            // RakNet OpenConnectionRequest1 (Roblox, Minecraft Bedrock, etc.): 0x05 + 16-byte offline magic
            if (buf == null || offset < 0 || len < 20 || offset + 20 > buf.Length) return false;
            return buf[offset] == 0x05 &&
                   buf[offset + 1] == 0x00 && buf[offset + 2] == 0xFF && buf[offset + 3] == 0xFF &&
                   buf[offset + 4] == 0x00 && buf[offset + 5] == 0xFE && buf[offset + 6] == 0xFE &&
                   buf[offset + 7] == 0xFE && buf[offset + 8] == 0xFE &&
                   buf[offset + 9] == 0xFD && buf[offset + 10] == 0xFD &&
                   buf[offset + 11] == 0xFD && buf[offset + 12] == 0xFD;
        }

        /// <summary>
        /// v6.5 RFC-standard 100% Zero-Fake, Zero-BadChecksum, Zero-Reorder In-Order 2-Segment TLS Prefix Split
        /// for Anti-Cheat HTTPS CDNs &amp; SNI-less PQ Packet 1. Produces strictly ascending TCP sequence numbers,
        /// full original TTL, valid checksums, and bit-exact payload reassembly.
        /// </summary>
        public static List<DesyncPacketAction> BuildInOrderPrefixSplit(
            byte[] origBuf, int origLen, in ParsedPacket pkt, int prefixBytes = 2)
        {
            var actions = new List<DesyncPacketAction>(4);
            BuildInOrderPrefixSplitCore(origBuf, origLen, pkt, prefixBytes, actions, null);
            return actions;
        }

        internal static void BuildInOrderPrefixSplitInto(
            byte[] origBuf, int origLen, in ParsedPacket pkt, int prefixBytes, ThreadBufferPool pool)
        {
            pool.Reset();
            BuildInOrderPrefixSplitCore(origBuf, origLen, pkt, prefixBytes, pool.ActionList, pool);
        }

        private static void BuildInOrderPrefixSplitCore(
            byte[] origBuf, int origLen, in ParsedPacket pkt, int prefixBytes,
            List<DesyncPacketAction> actions, ThreadBufferPool pool)
        {
            int payloadOff = pkt.PayloadOffset;
            int payloadLen = pkt.PayloadLength;
            if (payloadLen <= 4 || origBuf == null || payloadOff + payloadLen > origLen) return;

            int maxCut = Math.Min(4, payloadLen - 1);
            int baseCut = Math.Max(1, Math.Min(prefixBytes, payloadLen - 1));
            int cut = baseCut <= maxCut
                ? PolymorphicStealthCodec.JitterSplitOffset(baseCut, 1, maxCut)
                : baseCut;
            int maxSeg = Math.Min(MaxTcpSegmentPayload, EffectiveMaxTcpPayload);
            int curOff = 0;
            int idDelta = 1;
            int[] bounds = new int[] { cut, payloadLen };
            for (int b = 0; b < bounds.Length; b++)
            {
                int targetEnd = bounds[b];
                while (curOff < targetEnd)
                {
                    int chunk = Math.Min(maxSeg, targetEnd - curOff);
                    bool isFinal = (curOff + chunk >= payloadLen);
                    byte segFlags = isFinal
                        ? (byte)(pkt.TcpFlags | TcpFlagAck | TcpFlagPsh)
                        : (byte)((pkt.TcpFlags & ~TcpFlagPsh) | TcpFlagAck);
                    actions.Add(BuildTcpSegmentAction(origBuf, pkt, origBuf, payloadOff + curOff, chunk,
                        unchecked(pkt.TcpSeq + (uint)curOff), pkt.TcpAck, segFlags, pkt.Ttl, false, idDelta++, false, false, pool));
                    curOff += chunk;
                }
            }
        }

        /// <summary>
        /// v6.5 RFC-standard 100% Zero-Fake, Zero-BadChecksum, Zero-Reorder In-Order 3-Segment SLD Split
        /// for games &amp; game CDNs (DBD, AWS GameLift/EC2, Roblox, Steam, Epic, Riot, Battle.net) on Packet #1:
        /// Cuts cleanly at byte 1 (breaking TLS header framing) and inside the SNI Second-Level Domain
        /// with strictly ascending TCP sequence numbers, full original TTL, valid checksums, and bit-exact reassembly.
        /// </summary>
        public static List<DesyncPacketAction> BuildInOrderSldSplit(
            byte[] origBuf, int origLen, in ParsedPacket pkt, bool isContinuation = false)
        {
            var actions = new List<DesyncPacketAction>(4);
            BuildInOrderSldSplitCore(origBuf, origLen, pkt, isContinuation, null, actions, null);
            return actions;
        }

        internal static void BuildInOrderSldSplitInto(
            byte[] origBuf, int origLen, in ParsedPacket pkt, bool isContinuation, int[] preScannedSniAbs, ThreadBufferPool pool)
        {
            pool.Reset();
            BuildInOrderSldSplitCore(origBuf, origLen, pkt, isContinuation, preScannedSniAbs, pool.ActionList, pool);
        }

        private static void BuildInOrderSldSplitCore(
            byte[] origBuf, int origLen, in ParsedPacket pkt, bool isContinuation,
            int[] preScannedSniAbs, List<DesyncPacketAction> actions, ThreadBufferPool pool)
        {
            int payloadOff = pkt.PayloadOffset;
            int payloadLen = pkt.PayloadLength;
            if (payloadLen <= 4 || origBuf == null || payloadOff + payloadLen > origLen) return;

            int[] sni = preScannedSniAbs;
            if (sni == null)
            {
                if (!isContinuation)
                {
                    sni = TlsDpiSplitter.FindTlsSniSpan(origBuf, payloadOff, payloadLen);
                }
                else
                {
                    string ignoredHost;
                    sni = FindSniSpanInContinuation(origBuf, payloadOff, payloadLen, out ignoredHost);
                }
            }

            int sniMid = -1;
            int sldMid = -1;
            if (sni != null && sni[1] > sni[0])
            {
                int rs = sni[0] - payloadOff;
                int re = sni[1] - payloadOff;
                if (rs >= 0 && re <= payloadLen && re > rs)
                {
                    sniMid = rs + Math.Max(1, (re - rs) / 2);
                    int sm = TlsDpiSplitter.FindSldMidpoint(origBuf, sni[0], sni[1]) - payloadOff;
                    sldMid = (sm > 1 && sm < payloadLen)
                        ? JitterInsideSld(origBuf, payloadOff, sni[0], sni[1], sm, payloadLen)
                        : PolymorphicStealthCodec.JitterSplitOffset(sniMid, Math.Max(2, rs + 1), Math.Min(payloadLen - 1, Math.Max(2, re - 1)));
                }
            }

            int maxSegPayload = Math.Min(MaxTcpSegmentPayload, EffectiveMaxTcpPayload);
            EmitInOrderSldSplitSegments(origBuf, pkt, payloadOff, payloadLen,
                sniMid, sldMid, maxSegPayload, 1, actions, pool);
        }

        /// <summary>
        /// Zero-Lag In-Order 2-Segment SNI Split for blocked games &amp; general apps (DBD, Roblox, Fortnite, AWS, Cloudflare):
        /// Produces strictly in-order RFC-valid TCP segments split cleanly at SNI midpoint with ZERO fake packets,
        /// ZERO BadTcpChecksum, ZERO MD5Sig, and ZERO out-of-order disorder -> 0ms gameplay impact &amp; 100% CGNAT/router-safe.
        /// </summary>
        internal static void BuildZeroLagInOrderSniSplitInto(
            byte[] origBuf, int origLen, in ParsedPacket pkt, int[] preScannedSniAbs, ThreadBufferPool pool)
        {
            pool.Reset();
            int payloadOff = pkt.PayloadOffset;
            int payloadLen = pkt.PayloadLength;
            if (payloadLen <= 8 || origBuf == null || payloadOff + payloadLen > origLen) return;

            int[] sni = preScannedSniAbs ?? TlsDpiSplitter.FindTlsSniSpan(origBuf, payloadOff, payloadLen);
            int splitPoint;
            if (sni != null && sni[1] > sni[0])
            {
                int relStart = sni[0] - payloadOff;
                int relEnd = sni[1] - payloadOff;
                if (relStart >= 0 && relEnd <= payloadLen && relEnd > relStart)
                {
                    splitPoint = relStart + Math.Max(1, (relEnd - relStart) / 2);
                }
                else
                {
                    splitPoint = Math.Min(payloadLen / 2, 48);
                }
            }
            else
            {
                splitPoint = Math.Min(payloadLen / 2, 48);
            }

            if (splitPoint < 2) splitPoint = 2;
            if (splitPoint >= payloadLen - 1) return;

            int maxSeg = Math.Min(MaxTcpSegmentPayload, EffectiveMaxTcpPayload);
            int curOff = 0;
            int idDelta = 1;
            int[] bounds = new int[] { splitPoint, payloadLen };
            for (int b = 0; b < bounds.Length; b++)
            {
                int targetEnd = bounds[b];
                while (curOff < targetEnd)
                {
                    int chunk = Math.Min(maxSeg, targetEnd - curOff);
                    bool isFinal = (curOff + chunk >= payloadLen);
                    byte segFlags = isFinal
                        ? (byte)(pkt.TcpFlags | TcpFlagAck | TcpFlagPsh)
                        : (byte)((pkt.TcpFlags & ~TcpFlagPsh) | TcpFlagAck);
                    pool.ActionList.Add(BuildTcpSegmentAction(origBuf, pkt, origBuf, payloadOff + curOff, chunk,
                        unchecked(pkt.TcpSeq + (uint)curOff), pkt.TcpAck, segFlags, pkt.Ttl, false, idDelta++, false, false, pool));
                    curOff += chunk;
                }
            }
        }

        public static bool IsPassthroughGameDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host;
            if (char.IsWhiteSpace(h[0]) || char.IsWhiteSpace(h[h.Length - 1]))
                h = h.Trim();
            if (h.Length > 0 && h[h.Length - 1] == '.')
                h = h.TrimEnd('.');
            if (h.Length == 0) return false;

            for (int i = 0; i < PassthroughGameDomains.Length; i++)
            {
                if (MatchesDomainSuffix(h, PassthroughGameDomains[i]))
                    return true;
            }
            // Match AWS GameLift & EC2 game server endpoints (e.g. gamelift.eu-central-1.amazonaws.com, ec2.eu-central-1.amazonaws.com)
            // without matching shared AWS web API/S3 endpoints (e.g. api.amazonaws.com, s3.amazonaws.com).
            if (MatchesDomainSuffix(h, "amazonaws.com") &&
                (h.StartsWith("gamelift.", StringComparison.OrdinalIgnoreCase) ||
                 h.IndexOf(".gamelift.", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 h.StartsWith("ec2.", StringComparison.OrdinalIgnoreCase) ||
                 h.IndexOf(".ec2.", StringComparison.OrdinalIgnoreCase) >= 0))
            {
                return true;
            }
            return false;
        }

        public static bool IsQuicInitial(byte[] buf, int offset, int len)
        {
            if (buf == null || offset < 0 || len < 1200 || offset + len > buf.Length) return false;
            byte first = buf[offset];
            // Long Header form bit (0x80); allow RFC 9287 GREASE fixed bit (0x40) 0 or 1.
            if ((first & 0x80) == 0) return false;

            // Version field bytes [1..4] must be non-zero (not Version Negotiation) and match Initial packet type
            uint ver = ParsedPacket.ReadUInt32Be(buf, offset + 1);
            if (ver == 0) return false;
            if (ver == 0x00000001u)
            {
                if ((first & 0x30) != 0x00) return false; // QUIC v1 Initial type == 0
            }
            else if (ver == 0x6B3343CFu)
            {
                if ((first & 0x30) != 0x10) return false; // QUIC v2 Initial type == 1 (RFC 9369)
            }
            else if ((ver & 0xFFFFFF00u) != 0xFF000000u)
            {
                return false; // Reject non-QUIC TURN/DTLS/game UDP:443 packets
            }

            int dcidLen = buf[offset + 5] & 0xFF;
            if (dcidLen > 20 || 6 + dcidLen >= len) return false;
            int scidLen = buf[offset + 6 + dcidLen] & 0xFF;
            if (scidLen > 20 || 7 + dcidLen + scidLen >= len) return false;
            return true;
        }

        public static bool IsDiscordIpDiscovery(byte[] buf, int offset, int len, ushort dstPort)
        {
            if (buf == null || offset < 0 || len != 74 || offset + 74 > buf.Length) return false;
            if (dstPort < 1024 || dstPort > 65535) return false;
            if (buf[offset] != 0x00 || buf[offset + 1] != 0x01 ||
                buf[offset + 2] != 0x00 || buf[offset + 3] != 0x46)
                return false;
            // Disambiguate from STUN packets whose magic cookie sits at bytes 4..7
            return !(buf[offset + 4] == 0x21 && buf[offset + 5] == 0x12 &&
                     buf[offset + 6] == 0xA4 && buf[offset + 7] == 0x42);
        }

        /// <summary>
        /// Detects Discord Voice 8-byte UDP keepalive ping/pong payloads (plen == 8, distinct from >=12B SRTP/RTCP,
        /// >=13B DTLS, >=20B STUN, and 74B IP Discovery). Rejects all-zero 8-byte frames to avoid false positives.
        /// </summary>
        public static bool IsDiscordKeepalivePing8B(byte[] buf, int offset, int len)
        {
            if (buf == null || offset < 0 || len != 8 || offset + 8 > buf.Length) return false;
            for (int i = 0; i < 8; i++)
            {
                if (buf[offset + i] != 0) return true;
            }
            return false;
        }

        public static bool IsStunPacket(byte[] buf, int offset, int len)
        {
            if (buf == null || offset < 0 || len < 20 || offset + len > buf.Length) return false;
            if (buf[offset] >= 0x40) return false;
            return buf[offset + 4] == 0x21 && buf[offset + 5] == 0x12 &&
                   buf[offset + 6] == 0xA4 && buf[offset + 7] == 0x42;
        }

        public static bool IsDtlsHandshake(byte[] buf, int offset, int len)
        {
            if (buf == null || offset < 0 || len < 13 || offset + len > buf.Length) return false;
            return buf[offset] == 0x16 && buf[offset + 1] == 0xFE &&
                   (buf[offset + 2] == 0xFD || buf[offset + 2] == 0xFF);
        }

        /// <summary>
        /// Zero-allocation parser extracting IPv4 (A) and IPv6 (AAAA) answer addresses from an RFC 1035 DNS wire response.
        /// </summary>
        public static void ExtractDnsAnswerIps(
            byte[] wire, int wireLen,
            uint[] ipv4Out, out int ipv4Count,
            ulong[] ipv6HiOut, ulong[] ipv6LoOut, out int ipv6Count)
        {
            ExtractDnsAnswerIps(wire, 0, wireLen, ipv4Out, out ipv4Count, ipv6HiOut, ipv6LoOut, out ipv6Count);
        }

        public static void ExtractDnsAnswerIps(
            byte[] wire, int offset, int wireLen,
            uint[] ipv4Out, out int ipv4Count,
            ulong[] ipv6HiOut, ulong[] ipv6LoOut, out int ipv6Count)
        {
            ipv4Count = 0;
            ipv6Count = 0;
            if (wire == null || offset < 0 || wireLen < 12 || offset + wireLen > wire.Length) return;

            int end = offset + wireLen;
            int qdCount = ((wire[offset + 4] & 0xFF) << 8) | (wire[offset + 5] & 0xFF);
            int anCount = ((wire[offset + 6] & 0xFF) << 8) | (wire[offset + 7] & 0xFF);
            if (anCount <= 0) return;

            int pos = offset + 12;
            for (int q = 0; q < qdCount; q++)
            {
                if (!SkipDnsName(wire, end, ref pos) || pos + 4 > end) return;
                pos += 4;
            }

            int max4 = ipv4Out != null ? ipv4Out.Length : 0;
            int max6 = (ipv6HiOut != null && ipv6LoOut != null) ? Math.Min(ipv6HiOut.Length, ipv6LoOut.Length) : 0;

            for (int a = 0; a < anCount; a++)
            {
                if (!SkipDnsName(wire, end, ref pos) || pos + 10 > end) return;
                ushort rrType = ParsedPacket.ReadUInt16Be(wire, pos);
                ushort rrClass = ParsedPacket.ReadUInt16Be(wire, pos + 2);
                ushort rdLen = ParsedPacket.ReadUInt16Be(wire, pos + 8);
                pos += 10;
                if (pos + rdLen > end) return;

                if (rrClass == 1)
                {
                    if (rrType == 1 && rdLen == 4 && ipv4Count < max4)
                    {
                        ipv4Out[ipv4Count++] = ParsedPacket.ReadUInt32Be(wire, pos);
                    }
                    else if (rrType == 28 && rdLen == 16 && ipv6Count < max6)
                    {
                        ipv6HiOut[ipv6Count] = ParsedPacket.ReadUInt64Be(wire, pos);
                        ipv6LoOut[ipv6Count] = ParsedPacket.ReadUInt64Be(wire, pos + 8);
                        ipv6Count++;
                    }
                }
                pos += rdLen;
            }
        }

        private const int MaxDynamicBlockpageIpv4s = 128;
        private static readonly ConcurrentDictionary<uint, byte> _dynamicBlockpageIpv4s =
            new ConcurrentDictionary<uint, byte>();

        /// <summary>
        /// Rejects known Russian ISP RKN blockpage IPv4 prefixes (195.82.146.0/24, 217.10.34.0/24)
        /// plus runtime-learned ISP sinkhole/blockpage IPs (bounded cap 128).
        /// </summary>
        public static bool IsKnownIspBlockpageIpv4(uint ipHostOrder)
        {
            if (ipHostOrder == 0) return false;
            uint b0 = (ipHostOrder >> 24) & 0xFF;
            uint b1 = (ipHostOrder >> 16) & 0xFF;
            uint b2 = (ipHostOrder >> 8) & 0xFF;
            if (b0 == 195 && b1 == 82 && b2 == 146) return true; // 195.82.146.0/24
            if (b0 == 217 && b1 == 10 && b2 == 34) return true;  // 217.10.34.0/24
            return !_dynamicBlockpageIpv4s.IsEmpty && _dynamicBlockpageIpv4s.ContainsKey(ipHostOrder);
        }

        public static void RecordDynamicBlockpageIpv4(uint ipHostOrder)
        {
            if (ipHostOrder == 0) return;
            if (_dynamicBlockpageIpv4s.Count >= MaxDynamicBlockpageIpv4s)
            {
                int target = Math.Max(1, _dynamicBlockpageIpv4s.Count / 2);
                foreach (var kv in _dynamicBlockpageIpv4s)
                {
                    if (target-- <= 0) break;
                    byte ignored;
                    _dynamicBlockpageIpv4s.TryRemove(kv.Key, out ignored);
                }
            }
            _dynamicBlockpageIpv4s[ipHostOrder] = 1;
        }

        internal static void ClearDynamicBlockpageIpv4s()
        {
            _dynamicBlockpageIpv4s.Clear();
        }

        public static bool IsSinkholeOrBogonIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFF;
            uint b1 = (ipHostOrder >> 16) & 0xFF;
            if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224) return true;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return true;
            if (b0 == 169 && b1 == 254) return true;
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
            if (b0 == 192 && b1 == 168) return true;
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return true;
            if (IsKnownIspBlockpageIpv4(ipHostOrder)) return true;
            return false;
        }

        public static bool IsSinkholeOrBogonIpv6(ulong hi, ulong lo)
        {
            if (hi == 0 && lo <= 1) return true; // :: or ::1
            byte a0 = (byte)((hi >> 56) & 0xFF);
            byte a1 = (byte)((hi >> 48) & 0xFF);
            if (a0 == 0xFF) return true;                        // ff00::/8 multicast
            if ((a0 & 0xFE) == 0xFC) return true;               // fc00::/7 ULA
            if (a0 == 0xFE && (a1 & 0xC0) == 0x80) return true; // fe80::/10 link-local
            return false;
        }

        public static bool HasSinkholeOrBogonDnsAnswer(byte[] wire, int offset, int wireLen, string qname)
        {
            if (wire == null || offset < 0 || wireLen < 12 || offset + wireLen > wire.Length) return false;
            if (!string.IsNullOrEmpty(qname) && (IsPureDomesticDomain(qname) || IsAntiCheatDomain(qname)))
                return false;

            uint[] v4 = new uint[8];
            ulong[] v6Hi = new ulong[8];
            ulong[] v6Lo = new ulong[8];
            int c4, c6;
            ExtractDnsAnswerIps(wire, offset, wireLen, v4, out c4, v6Hi, v6Lo, out c6);
            for (int i = 0; i < c4; i++)
            {
                if (IsSinkholeOrBogonIpv4(v4[i])) return true;
            }
            for (int i = 0; i < c6; i++)
            {
                if (IsSinkholeOrBogonIpv6(v6Hi[i], v6Lo[i])) return true;
            }
            return false;
        }

        private static bool SkipDnsName(byte[] wire, int len, ref int pos)
        {
            for (int guard = 0; guard < 128 && pos < len; guard++)
            {
                byte b = wire[pos];
                if (b == 0)
                {
                    pos++;
                    return true;
                }
                if ((b & 0xC0) == 0xC0)
                {
                    if (pos + 2 > len) return false;
                    pos += 2;
                    return true;
                }
                int labelLen = b & 0x3F;
                pos += 1 + labelLen;
                if (pos > len) return false;
            }
            return false;
        }

        /// <summary>
        /// Builds a polymorphic TLS 1.3 ClientHello (randomized GREASE, X25519 key_share, shuffled extensions, SNI, padding).
        /// </summary>
        public static byte[] BuildFakeTlsClientHello(string spoofSni = null, int minTotalLength = 656)
        {
            return PolymorphicStealthCodec.BuildPolymorphicTlsClientHello(spoofSni);
        }

        /// <summary>
        /// Generates a 1200..1280-byte RFC 9001 QUIC v1 Initial Long Header packet encrypted with AES-128-GCM + Header Protection.
        /// </summary>
        public static byte[] BuildFakeQuicInitialPayload(string spoofSni = null)
        {
            return PolymorphicStealthCodec.BuildPolymorphicQuicInitial(spoofSni);
        }

        /// <summary>
        /// Scans a multi-packet Post-Quantum ClientHello continuation TCP segment (Packet 2+)
        /// for an embedded TLS SNI extension (0x0000 [extLen:2] [listLen:2] 0x00 [nameLen:2] [ascii-host]).
        /// Returns [sniStart, sniEnd) within buf and outputs the lowercase hostname, or null if absent.
        /// </summary>
        public static int[] FindSniSpanInContinuation(byte[] buf, int len, out string hostname)
        {
            return FindSniSpanInContinuation(buf, 0, len, out hostname);
        }

        public static int[] FindSniSpanInContinuation(byte[] buf, int offset, int len, out string hostname)
        {
            hostname = null;
            if (buf == null || offset < 0 || len < 12 || offset + len > buf.Length) return null;
            int limit = offset + len;
            for (int i = offset; i <= limit - 11; i++)
            {
                if (buf[i] != 0x00 || buf[i + 1] != 0x00) continue;
                int extLen = ((buf[i + 2] & 0xFF) << 8) | (buf[i + 3] & 0xFF);
                int listLen = ((buf[i + 4] & 0xFF) << 8) | (buf[i + 5] & 0xFF);
                if (extLen < 7 || extLen > 260 || listLen != extLen - 2) continue;
                if (buf[i + 6] != 0x00) continue; // host_name type = 0
                int nameLen = ((buf[i + 7] & 0xFF) << 8) | (buf[i + 8] & 0xFF);
                if (nameLen < 4 || nameLen > 253 || nameLen != listLen - 3) continue;
                int start = i + 9;
                int end = start + nameLen;
                if (end > limit) continue;

                bool hasDot = false;
                bool valid = true;
                for (int k = start; k < end; k++)
                {
                    int c = buf[k] & 0xFF;
                    if (c == '.') hasDot = true;
                    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                              (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
                    if (!ok) { valid = false; break; }
                }
                if (valid && hasDot)
                {
                    hostname = Encoding.ASCII.GetString(buf, start, nameLen).ToLowerInvariant();
                    return new int[] { start, end };
                }
            }
            return FindSplitBoundarySniTailInContinuation(buf, offset, len, out hostname);
        }

        /// <summary>
        /// Secondary boundary-split SNI detector for PQ ClientHello Packet 2+:
        /// when the TLS SNI header (0x0000 .. nameLen) landed near the tail of Seg 1 (e.g. byte 1445..1459)
        /// and only the domain suffix (e.g. "e.googlevideo.com" or "youtube.com") starts at the head of Seg 2,
        /// locates that ASCII domain span so Seg 2 still cuts right across the SLD!
        /// </summary>
        private static readonly string[] SplitBoundaryTargetSuffixes = new string[]
        {
            "googlevideo.com",
            "youtube.com",
            "ytimg.com",
            "googleapis.com",
            "googleusercontent.com",
            "discord.com",
            "discordapp.com",
            "discord.gg",
            "discord.media",
            "instagram.com",
            "cdninstagram.com",
            "facebook.com",
            "fbcdn.net",
            "twitter.com",
            "twimg.com",
            "cloudflare.com"
        };

        public static int[] FindSplitBoundarySniTailInContinuation(byte[] buf, int offset, int len, out string hostname)
        {
            hostname = null;
            if (buf == null || offset < 0 || len < 4 || offset + len > buf.Length) return null;
            // Only scan the first 96 bytes of Seg 2 where a Seg-1/Seg-2 boundary-straddling SNI tail can appear
            int scanLimit = offset + Math.Min(len, 96);
            int bufEnd = offset + len;
            for (int s = 0; s < SplitBoundaryTargetSuffixes.Length; s++)
            {
                string suffix = SplitBoundaryTargetSuffixes[s];
                int slen = suffix.Length;
                if (scanLimit - offset < slen) continue;
                for (int i = offset; i <= scanLimit - slen; i++)
                {
                    bool match = true;
                    for (int k = 0; k < slen; k++)
                    {
                        byte b = buf[i + k];
                        if (b >= 'A' && b <= 'Z') b = (byte)(b + 32);
                        if (b != (byte)suffix[k]) { match = false; break; }
                    }
                    if (!match) continue;
                    // Expand left across valid DNS hostname characters up to segment start
                    int start = i;
                    while (start > offset)
                    {
                        int c = buf[start - 1] & 0xFF;
                        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                  (c >= '0' && c <= '9') || c == '.' || c == '-';
                        if (!ok) break;
                        start--;
                    }
                    int end = i + slen;
                    // Reject if followed by another ASCII letter/digit (e.g. ".comx")
                    if (end < bufEnd)
                    {
                        int nextC = buf[end] & 0xFF;
                        if ((nextC >= 'a' && nextC <= 'z') || (nextC >= 'A' && nextC <= 'Z') || (nextC >= '0' && nextC <= '9'))
                            continue;
                    }
                    string raw = Encoding.ASCII.GetString(buf, start, end - start).TrimStart('.').ToLowerInvariant();
                    if (raw.Length >= slen)
                    {
                        hostname = raw;
                        return new int[] { start, end };
                    }
                }
            }

            // Universal fallback: scan first 96B for ANY valid ASCII DNS hostname tail ([a-z0-9-]+\.[a-z]{2,12}, len 4..64)
            int pos = offset;
            while (pos < scanLimit)
            {
                int c0 = buf[pos] & 0xFF;
                bool isDnsChar = (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') ||
                                 (c0 >= '0' && c0 <= '9') || c0 == '.' || c0 == '-';
                if (!isDnsChar)
                {
                    pos++;
                    continue;
                }

                int runStart = pos;
                int origRunStart = pos;
                int runCap = Math.Min(bufEnd, scanLimit + 32);
                while (pos < runCap)
                {
                    int c = buf[pos] & 0xFF;
                    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                              (c >= '0' && c <= '9') || c == '.' || c == '-';
                    if (!ok) break;
                    pos++;
                }
                int runEnd = pos;

                // Trim leading/trailing dots and hyphens while keeping exact buffer indices
                while (runStart < runEnd && (buf[runStart] == (byte)'.' || buf[runStart] == (byte)'-')) runStart++;
                while (runEnd > runStart && (buf[runEnd - 1] == (byte)'.' || buf[runEnd - 1] == (byte)'-')) runEnd--;

                int candLen = runEnd - runStart;
                if (candLen < 4 || candLen > 64) continue;
                if (runEnd < bufEnd)
                {
                    int nextC = buf[runEnd] & 0xFF;
                    if ((nextC >= 'a' && nextC <= 'z') || (nextC >= 'A' && nextC <= 'Z') || (nextC >= '0' && nextC <= '9'))
                        continue;
                }

                int lastDot = -1;
                int prevDot = runStart - 1;
                bool validLabels = true;
                int labelLen = 0;
                for (int k = runStart; k < runEnd; k++)
                {
                    byte b = buf[k];
                    if (b == (byte)'.')
                    {
                        if (labelLen == 0 || labelLen > 63 || buf[k - 1] == (byte)'-')
                        {
                            validLabels = false;
                            break;
                        }
                        prevDot = lastDot >= 0 ? lastDot : prevDot;
                        lastDot = k;
                        labelLen = 0;
                    }
                    else
                    {
                        if (labelLen == 0 && b == (byte)'-')
                        {
                            validLabels = false;
                            break;
                        }
                        labelLen++;
                    }
                }
                if (!validLabels || lastDot <= runStart || labelLen < 2 || labelLen > 12) continue;

                // TLD must be strictly ASCII letters [a-z]{2,12}
                bool tldAlpha = true;
                for (int k = lastDot + 1; k < runEnd; k++)
                {
                    int tc = buf[k] & 0xFF;
                    if (!((tc >= 'a' && tc <= 'z') || (tc >= 'A' && tc <= 'Z')))
                    {
                        tldAlpha = false;
                        break;
                    }
                }
                if (!tldAlpha) continue;

                // SLD must contain at least one ASCII letter and reject truncated 1-char suffixes (e.g. "r.com" from "otm-r.com")
                // and segment-boundary-truncated 1-dot tails (e.g. "ud.com" from "myqcloud.com") while keeping >=2-dot tails intact.
                if ((runStart == offset || (origRunStart == offset && buf[offset] == (byte)'-')) && prevDot < runStart) continue;
                int sldStart = prevDot >= runStart ? (prevDot + 1) : runStart;
                int sldLen = lastDot - sldStart;
                if (sldLen < 2 || (runStart == offset && candLen < 6)) continue;
                bool sldHasLetter = false;
                for (int k = sldStart; k < lastDot; k++)
                {
                    int sc = buf[k] & 0xFF;
                    if ((sc >= 'a' && sc <= 'z') || (sc >= 'A' && sc <= 'Z'))
                    {
                        sldHasLetter = true;
                        break;
                    }
                }
                if (!sldHasLetter) continue;

                string cand = Encoding.ASCII.GetString(buf, runStart, candLen).ToLowerInvariant();
                if (IsPureDomesticDomain(cand) || IsAntiCheatDomain(cand) ||
                    IsLocalOnlyHostname(cand) || IsNcsiOrConnectivityDomain(cand))
                {
                    continue;
                }

                hostname = cand;
                return new int[] { runStart, runEnd };
            }
            return null;
        }

        internal enum TlsDesyncTier : int
        {
            AutoTtlInOrderSplit = 1,
            AutoTtlCompactDisorder = 2,
            StrictTspuMultiFooling = 3
        }

        private static int JitterInsideSld(byte[] buf, int payloadOff, int sniAbsStart, int sniAbsEnd, int sldMidRel, int payloadLen)
        {
            if (sldMidRel <= 2 || sldMidRel >= payloadLen) return sldMidRel;
            int relStart = sniAbsStart - payloadOff;
            int relEnd = sniAbsEnd - payloadOff;
            int lastDot = -1;
            for (int i = sniAbsEnd - 1; i >= sniAbsStart; i--)
            {
                if (buf[i] == (byte)'.') { lastDot = i - payloadOff; break; }
            }
            int prevDot = relStart - 1;
            for (int i = payloadOff + lastDot - 1; lastDot > relStart && i >= sniAbsStart; i--)
            {
                if (buf[i] == (byte)'.') { prevDot = i - payloadOff; break; }
            }
            int minSafe = (lastDot > relStart + 2) ? Math.Max(2, prevDot + 2) : Math.Max(2, relStart + 1);
            int maxSafe = (lastDot > minSafe + 1) ? (lastDot - 1) : Math.Min(payloadLen - 1, Math.Max(minSafe, relEnd - 1));
            if (maxSafe <= minSafe) return sldMidRel;
            return PolymorphicStealthCodec.JitterSplitOffset(sldMidRel, minSafe, maxSafe);
        }

        /// <summary>
        /// Compatibility entry points delegating directly to NetPulse V4.0 Phantom-Shift L4.
        /// </summary>
        public const int StrictTspuDesyncRepeats = 2;
        public const int SeqOverlapMinBytes = 256;
        public const int SeqOverlapMaxBytes = 680;
        public const ushort DefaultServerHelloWindowClamp = 2;
        public const ushort SafeUnknownWsServerHelloWindowClamp = 256;
        public const ushort DefaultServerHelloSynMss = 536;

        public static List<DesyncPacketAction> BuildDesyncTlsPackets(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte autoTtl, bool aggressive, bool isContinuation = false)
        {
            return BuildPhantomShiftTls(origBuf, origLen, pkt, isContinuation, false, false);
        }

        internal static void BuildDesyncTlsPacketsInto(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte autoTtl, bool aggressive, bool isContinuation,
            int[] preScannedSniAbs, string preScannedSniHost, ThreadBufferPool pool)
        {
            BuildPhantomShiftTlsInto(origBuf, origLen, pkt, isContinuation, preScannedSniAbs, preScannedSniHost, pool, false, false);
        }

        internal static void BuildDesyncTlsPacketsForTierInto(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte autoTtl, byte measuredHops,
            TlsDesyncTier tier, bool isContinuation,
            int[] preScannedSniAbs, string preScannedSniHost, ThreadBufferPool pool)
        {
            BuildPhantomShiftTlsInto(origBuf, origLen, pkt, isContinuation, preScannedSniAbs, preScannedSniHost, pool, false, false);
        }

        public static List<DesyncPacketAction> BuildDesyncTlsPacketsForStrategy(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte autoTtl, byte measuredHops,
            KernelTlsStrategy strategy, bool isContinuation = false)
        {
            return BuildPhantomShiftTls(origBuf, origLen, pkt, isContinuation, false, false);
        }

        internal static void BuildDesyncTlsPacketsForStrategyInto(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte autoTtl, byte measuredHops,
            KernelTlsStrategy strategy, bool isContinuation,
            int[] preScannedSniAbs, string preScannedSniHost, ThreadBufferPool pool,
            int overrideTotalHelloLen = 0, bool suppressContinuationFakes = false)
        {
            BuildPhantomShiftTlsInto(origBuf, origLen, pkt, isContinuation, preScannedSniAbs, preScannedSniHost, pool, suppressContinuationFakes, false);
        }

        private static void EmitInOrderSldSplitSegments(
            byte[] origBuf, in ParsedPacket pkt, int payloadOff, int payloadLen,
            int sniMid, int sldMid, int maxSegPayload, int baseIpIdDelta,
            List<DesyncPacketAction> actions, ThreadBufferPool pool, bool isContinuation = false)
        {
            List<int> cuts = pool != null ? pool.CutsScratch : new List<int>(8);
            cuts.Clear();
            if (payloadLen > 2) cuts.Add(1);
            if (isContinuation && sldMid <= 2 && sniMid <= 2 && payloadLen > 12)
            {
                // Split-boundary safeguard: shatter any SNI tail landing in the first bytes of PQ Seg 2
                cuts.Add(Math.Min(12, Math.Max(4, payloadLen / 8)));
            }
            int mid = sldMid > 2 ? sldMid : (sniMid > 2 ? sniMid : Math.Max(2, payloadLen / 2));
            if (mid > 2 && mid < payloadLen && (cuts.Count == 0 || mid > cuts[cuts.Count - 1])) cuts.Add(mid);

            int[] cutsArr = BuildInOrderCuts(payloadLen, cuts, maxSegPayload, out int cutCount);
            int segCount = cutCount - 1;
            for (int i = 0; i < segCount; i++)
            {
                int chOff = cutsArr[i];
                int chLen = cutsArr[i + 1] - chOff;
                uint segSeq = unchecked(pkt.TcpSeq + (uint)chOff);
                byte segFlags = (i == segCount - 1)
                    ? (byte)(pkt.TcpFlags | TcpFlagAck | TcpFlagPsh)
                    : (byte)((pkt.TcpFlags & ~TcpFlagPsh) | TcpFlagAck);
                actions.Add(BuildTcpSegmentAction(origBuf, pkt, origBuf, payloadOff + chOff, chLen,
                    segSeq, pkt.TcpAck, segFlags, pkt.Ttl, false, baseIpIdDelta + i, false, false, pool));
            }
        }

        private static int[] BuildInOrderCuts(int payloadLen, List<int> desiredCuts, int maxChunkSize, out int cutCount)
        {
            int[] cuts = _tlsCutScratch;
            if (cuts == null || cuts.Length < 48)
            {
                cuts = new int[48];
                _tlsCutScratch = cuts;
            }

            int count = 0;
            cuts[count++] = 0;
            if (payloadLen <= 2)
            {
                cuts[count++] = payloadLen;
                cutCount = count;
                return cuts;
            }

            int prev = 0;
            desiredCuts.Sort();
            for (int i = 0; i < desiredCuts.Count; i++)
            {
                int target = desiredCuts[i];
                if (target <= prev) continue;
                if (target >= payloadLen) break;
                while (target - prev > maxChunkSize)
                {
                    prev += maxChunkSize;
                    cuts = AppendCut(cuts, ref count, prev);
                }
                if (target > prev)
                {
                    cuts = AppendCut(cuts, ref count, target);
                    prev = target;
                }
            }

            while (payloadLen - prev > maxChunkSize)
            {
                prev += maxChunkSize;
                cuts = AppendCut(cuts, ref count, prev);
            }
            if (payloadLen > prev)
            {
                cuts = AppendCut(cuts, ref count, payloadLen);
            }

            _tlsCutScratch = cuts;
            cutCount = count;
            return cuts;
        }

        [ThreadStatic]
        private static int[] _tlsCutScratch;

        private static int[] AppendCut(int[] cuts, ref int count, int val)
        {
            if (count >= cuts.Length)
            {
                int[] bigger = new int[cuts.Length * 2];
                Array.Copy(cuts, bigger, count);
                cuts = bigger;
            }
            cuts[count++] = val;
            return cuts;
        }

        /// <summary>
        /// Rewrites an IPv4/TCP packet in-place for transparent local NAT redirection (Telegram DC -> local WSS bridge
        /// and bridge reply -> Telegram.exe), normalizes IPv4 TotalLength (for LSOv2 packets), and recalculates checksums.
        /// </summary>
        public static bool RewriteIpv4TcpNat(byte[] pktBuf, int pktLen, uint newSrcIp, ushort newSrcPort, uint newDstIp, ushort newDstPort)
        {
            if (pktBuf == null || pktLen < 40 || pktLen > 65535 || ((pktBuf[0] >> 4) & 0x0F) != 4) return false;
            int ihl = (pktBuf[0] & 0x0F) * 4;
            if (ihl < 20 || pktLen < ihl + 20 || pktBuf[9] != 6) return false;

            WriteUInt16Be(pktBuf, 2, (ushort)pktLen);
            WriteUInt32Be(pktBuf, 12, newSrcIp);
            WriteUInt32Be(pktBuf, 16, newDstIp);
            WriteUInt16Be(pktBuf, ihl, newSrcPort);
            WriteUInt16Be(pktBuf, ihl + 2, newDstPort);
            UpdateChecksums(pktBuf, pktLen);
            return true;
        }

        /// <summary>
        /// Splits an oversized LSOv2/TSO IPv4/TCP NAT packet (e.g. 8-64 KB photo/media chunk) into
        /// standard Ethernet MTU-safe (&lt;= maxSegmentPayload) IPv4/TCP segments with NAT addresses,
        /// properly incremented TCP sequence numbers, PSH/FIN preserved only on the final segment,
        /// and recalculated IPv4 + TCP checksums so Windows inbound injection never drops large media bursts.
        /// </summary>
        public static List<byte[]> SegmentIpv4TcpNatPacket(byte[] origBuf, int origLen, in ParsedPacket pkt,
            uint newSrcIp, ushort newSrcPort, uint newDstIp, ushort newDstPort, int maxSegmentPayload = 1440)
        {
            var segments = new List<byte[]>(4);
            if (origBuf == null || pkt.IsIPv6 || pkt.Protocol != 6 || pkt.PayloadLength <= 0)
                return segments;

            int ipHdrLen = pkt.IpHdrLength;
            int tcpHdrLen = pkt.L4HeaderLength;
            int hdrLen = ipHdrLen + tcpHdrLen;
            int payloadOff = pkt.PayloadOffset;
            int payloadLen = pkt.PayloadLength;
            if (payloadOff + payloadLen > origLen) return segments;

            int mss = Math.Max(536, Math.Min(maxSegmentPayload, 1460));
            ushort origIpId = ParsedPacket.ReadUInt16Be(origBuf, 4);
            byte baseFlags = pkt.TcpFlags;
            int sent = 0;
            int segIdx = 0;

            while (sent < payloadLen)
            {
                int chunk = Math.Min(mss, payloadLen - sent);
                bool isLast = (sent + chunk >= payloadLen);
                int totalLen = hdrLen + chunk;

                byte[] seg = new byte[totalLen];
                WriteNatSegmentInto(origBuf, pkt, payloadOff + sent, chunk, (ushort)(origIpId + segIdx),
                    newSrcIp, newSrcPort, newDstIp, newDstPort, unchecked(pkt.TcpSeq + (uint)sent),
                    isLast ? baseFlags : (byte)(baseFlags & ~(TcpFlagPsh | TcpFlagFin)), seg);
                segments.Add(seg);

                sent += chunk;
                segIdx++;
            }

            return segments;
        }

        internal static void SegmentIpv4TcpNatPacketInto(byte[] origBuf, int origLen, in ParsedPacket pkt,
            uint newSrcIp, ushort newSrcPort, uint newDstIp, ushort newDstPort, int maxSegmentPayload, ThreadBufferPool pool)
        {
            pool.Reset();
            if (origBuf == null || pkt.IsIPv6 || pkt.Protocol != 6 || pkt.PayloadLength <= 0)
                return;

            int ipHdrLen = pkt.IpHdrLength;
            int tcpHdrLen = pkt.L4HeaderLength;
            int hdrLen = ipHdrLen + tcpHdrLen;
            int payloadOff = pkt.PayloadOffset;
            int payloadLen = pkt.PayloadLength;
            if (payloadOff + payloadLen > origLen) return;

            int mss = Math.Max(536, Math.Min(maxSegmentPayload, 1460));
            ushort origIpId = ParsedPacket.ReadUInt16Be(origBuf, 4);
            byte baseFlags = pkt.TcpFlags;
            int sent = 0;
            int segIdx = 0;

            while (sent < payloadLen)
            {
                int chunk = Math.Min(mss, payloadLen - sent);
                bool isLast = (sent + chunk >= payloadLen);
                int totalLen = hdrLen + chunk;

                byte[] seg = pool.AcquirePacketBuffer(totalLen);
                WriteNatSegmentInto(origBuf, pkt, payloadOff + sent, chunk, (ushort)(origIpId + segIdx),
                    newSrcIp, newSrcPort, newDstIp, newDstPort, unchecked(pkt.TcpSeq + (uint)sent),
                    isLast ? baseFlags : (byte)(baseFlags & ~(TcpFlagPsh | TcpFlagFin)), seg);
                pool.ActionList.Add(pool.AcquireAction(seg, totalLen, ipHdrLen, false, false));

                sent += chunk;
                segIdx++;
            }
        }

        private static void WriteNatSegmentInto(byte[] origBuf, in ParsedPacket pkt, int chunkSrcOff, int chunkLen,
            ushort ipId, uint newSrcIp, ushort newSrcPort, uint newDstIp, ushort newDstPort, uint seq, byte segFlags, byte[] seg)
        {
            int ipHdrLen = pkt.IpHdrLength;
            int tcpHdrLen = pkt.L4HeaderLength;
            int hdrLen = ipHdrLen + tcpHdrLen;
            int totalLen = hdrLen + chunkLen;

            Buffer.BlockCopy(origBuf, 0, seg, 0, ipHdrLen);
            Buffer.BlockCopy(origBuf, pkt.L4Offset, seg, ipHdrLen, tcpHdrLen);
            Buffer.BlockCopy(origBuf, chunkSrcOff, seg, hdrLen, chunkLen);

            WriteUInt16Be(seg, 2, (ushort)totalLen);
            WriteUInt16Be(seg, 4, ipId);
            WriteUInt32Be(seg, 12, newSrcIp);
            WriteUInt32Be(seg, 16, newDstIp);

            WriteUInt16Be(seg, ipHdrLen, newSrcPort);
            WriteUInt16Be(seg, ipHdrLen + 2, newDstPort);
            WriteUInt32Be(seg, ipHdrLen + 4, seq);
            seg[ipHdrLen + 13] = segFlags;

            UpdateChecksums(seg, totalLen);
        }

        /// <summary>
        /// Builds an inbound TCP RST+ACK packet replying to an outbound TCP SYN (used to fail-fast unreachable IPv6
        /// Telegram DC sockets on IPv4-only networks so Telegram.exe switches to IPv4 in < 1 ms).
        /// </summary>
        public static byte[] BuildInboundTcpRstForSyn(byte[] origSynPkt, in ParsedPacket pkt)
        {
            if (origSynPkt == null || pkt.Protocol != 6) return null;
            int totalLen = (pkt.IsIPv6 ? 40 : 20) + 20;
            byte[] rst = new byte[totalLen];
            BuildInboundTcpRstForSynInto(origSynPkt, pkt, rst);
            return rst;
        }

        internal static int BuildInboundTcpRstForSynInto(byte[] origSynPkt, in ParsedPacket pkt, byte[] rst)
        {
            if (origSynPkt == null || pkt.Protocol != 6 || rst == null) return 0;
            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            int totalLen = ipHdrLen + 20;
            if (rst.Length < totalLen) return 0;
            Array.Clear(rst, 0, totalLen);

            if (!pkt.IsIPv6)
            {
                rst[0] = 0x45;
                WriteUInt16Be(rst, 2, (ushort)totalLen);
                WriteUInt16Be(rst, 4, (ushort)(pkt.SrcPort ^ 0x5A5A));
                rst[6] = 0x40;
                rst[8] = 64;
                rst[9] = 6;
                Buffer.BlockCopy(origSynPkt, 16, rst, 12, 4);
                Buffer.BlockCopy(origSynPkt, 12, rst, 16, 4);
            }
            else
            {
                rst[0] = 0x60;
                WriteUInt16Be(rst, 4, 20);
                rst[6] = 6;
                rst[7] = 64;
                Buffer.BlockCopy(origSynPkt, 24, rst, 8, 16);
                Buffer.BlockCopy(origSynPkt, 8, rst, 24, 16);
            }

            WriteUInt16Be(rst, ipHdrLen, pkt.DstPort);
            WriteUInt16Be(rst, ipHdrLen + 2, pkt.SrcPort);
            WriteUInt32Be(rst, ipHdrLen + 4, 0u);
            WriteUInt32Be(rst, ipHdrLen + 8, unchecked(pkt.TcpSeq + 1u));
            rst[ipHdrLen + 12] = 0x50; // Data offset = 20 bytes
            rst[ipHdrLen + 13] = (byte)(TcpFlagRst | TcpFlagAck);
            UpdateChecksums(rst, totalLen);
            return totalLen;
        }

        /// <summary>
        /// Builds an inbound TCP SYN|ACK (0x12, Seq=S, Ack=cli_seq+1, Win=65535) paired with an immediate
        /// inbound TCP RST|ACK (0x14, Seq=S+1, Ack=cli_seq+1, Win=0) for both IPv4 (40B) and IPv6 (60B).
        /// Forces Windows tcpip.sys to abort an unreachable SYN in 1-4ms (1 SYN) instead of ~2042ms (5 SYNs).
        /// </summary>
        internal static bool BuildInboundTcpSynAckAndRstForSynInto(
            byte[] origSynPkt, in ParsedPacket pkt,
            byte[] synAckOut, out int synAckLen,
            byte[] rstOut, out int rstLen)
        {
            synAckLen = 0;
            rstLen = 0;
            if (origSynPkt == null || pkt.Protocol != 6 || synAckOut == null || rstOut == null)
                return false;

            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            int totalLen = ipHdrLen + 20;
            if (origSynPkt.Length < ipHdrLen || synAckOut.Length < totalLen || rstOut.Length < totalLen)
                return false;

            Array.Clear(synAckOut, 0, totalLen);
            if (!pkt.IsIPv6)
            {
                synAckOut[0] = 0x45;
                WriteUInt16Be(synAckOut, 2, (ushort)totalLen);
                WriteUInt16Be(synAckOut, 4, (ushort)(pkt.SrcPort ^ 0x5A58));
                synAckOut[6] = 0x40;
                synAckOut[8] = 64;
                synAckOut[9] = 6;
                Buffer.BlockCopy(origSynPkt, 16, synAckOut, 12, 4);
                Buffer.BlockCopy(origSynPkt, 12, synAckOut, 16, 4);
            }
            else
            {
                synAckOut[0] = 0x60;
                WriteUInt16Be(synAckOut, 4, 20);
                synAckOut[6] = 6;
                synAckOut[7] = 64;
                Buffer.BlockCopy(origSynPkt, 24, synAckOut, 8, 16);
                Buffer.BlockCopy(origSynPkt, 8, synAckOut, 24, 16);
            }

            uint serverIsn = unchecked(((uint)PolymorphicStealthCodec.NextUInt16() << 16) |
                                       PolymorphicStealthCodec.NextUInt16());
            if (serverIsn == 0u || serverIsn == 0xFFFFFFFFu) serverIsn = 0x5A3C1901u;
            uint clientAck = unchecked(pkt.TcpSeq + 1u);

            WriteUInt16Be(synAckOut, ipHdrLen, pkt.DstPort);
            WriteUInt16Be(synAckOut, ipHdrLen + 2, pkt.SrcPort);
            WriteUInt32Be(synAckOut, ipHdrLen + 4, serverIsn);
            WriteUInt32Be(synAckOut, ipHdrLen + 8, clientAck);
            synAckOut[ipHdrLen + 12] = 0x50; // Data offset = 20 bytes
            synAckOut[ipHdrLen + 13] = (byte)(TcpFlagSyn | TcpFlagAck);
            WriteUInt16Be(synAckOut, ipHdrLen + 14, 65535);
            UpdateChecksums(synAckOut, totalLen);

            Buffer.BlockCopy(synAckOut, 0, rstOut, 0, totalLen);
            if (!pkt.IsIPv6)
            {
                WriteUInt16Be(rstOut, 4, (ushort)(pkt.SrcPort ^ 0x5A59));
                rstOut[10] = 0;
                rstOut[11] = 0;
            }
            WriteUInt32Be(rstOut, ipHdrLen + 4, unchecked(serverIsn + 1u));
            WriteUInt32Be(rstOut, ipHdrLen + 8, clientAck);
            rstOut[ipHdrLen + 13] = (byte)(TcpFlagRst | TcpFlagAck);
            WriteUInt16Be(rstOut, ipHdrLen + 14, 0);
            rstOut[ipHdrLen + 16] = 0;
            rstOut[ipHdrLen + 17] = 0;
            UpdateChecksums(rstOut, totalLen);

            synAckLen = totalLen;
            rstLen = totalLen;
            return true;
        }

        /// <summary>
        /// Builds an RFC 793 exact-sequence inbound TCP RST+ACK matching an established outbound data packet
        /// (Seq = pkt.TcpAck, Ack = pkt.TcpSeq + pkt.PayloadLength) so a local browser socket immediately
        /// aborts a TSPU port-443 blackholed GGC IP and triggers instant player fallback_host failover (&lt;200ms).
        /// </summary>
        internal static int BuildInboundTcpRstForDataInto(byte[] origDataPkt, in ParsedPacket pkt, byte[] rst)
        {
            if (origDataPkt == null || pkt.Protocol != 6 || rst == null) return 0;
            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            int totalLen = ipHdrLen + 20;
            if (rst.Length < totalLen) return 0;
            Array.Clear(rst, 0, totalLen);

            if (!pkt.IsIPv6)
            {
                rst[0] = 0x45;
                WriteUInt16Be(rst, 2, (ushort)totalLen);
                WriteUInt16Be(rst, 4, (ushort)(pkt.SrcPort ^ 0x5A5B));
                rst[6] = 0x40;
                rst[8] = 64;
                rst[9] = 6;
                Buffer.BlockCopy(origDataPkt, 16, rst, 12, 4);
                Buffer.BlockCopy(origDataPkt, 12, rst, 16, 4);
            }
            else
            {
                rst[0] = 0x60;
                WriteUInt16Be(rst, 4, 20);
                rst[6] = 6;
                rst[7] = 64;
                Buffer.BlockCopy(origDataPkt, 24, rst, 8, 16);
                Buffer.BlockCopy(origDataPkt, 8, rst, 24, 16);
            }

            WriteUInt16Be(rst, ipHdrLen, pkt.DstPort);
            WriteUInt16Be(rst, ipHdrLen + 2, pkt.SrcPort);
            WriteUInt32Be(rst, ipHdrLen + 4, pkt.TcpAck);
            WriteUInt32Be(rst, ipHdrLen + 8, unchecked(pkt.TcpSeq + (uint)Math.Max(1, pkt.PayloadLength)));
            rst[ipHdrLen + 12] = 0x50;
            rst[ipHdrLen + 13] = (byte)(TcpFlagRst | TcpFlagAck);
            UpdateChecksums(rst, totalLen);
            return totalLen;
        }

        /// <summary>
        /// Builds a 40B IPv4 / 60B IPv6 inbound TCP RST|ACK directly from a tracked flow tuple and sequence numbers
        /// (SrcIp=remote, DstIp=local, SrcPort=remotePort, DstPort=localPort, Seq=serverNextSeq, Ack=clientNextSeq, Window=0, TTL=64)
        /// for active timer-driven 1-shot ServerHello deadline ECMP-Rehash on silent TSPU ECMP blades.
        /// </summary>
        internal static int BuildInboundTcpRstFromTupleInto(
            bool isIPv6,
            uint localIpv4HostOrder, uint remoteIpv4HostOrder,
            ulong localIpv6Hi, ulong localIpv6Lo,
            ulong remoteIpv6Hi, ulong remoteIpv6Lo,
            ushort localPort, ushort remotePort,
            uint serverNextSeq, uint clientNextSeq,
            byte[] rst)
        {
            if (rst == null) return 0;
            int ipHdrLen = isIPv6 ? 40 : 20;
            int totalLen = ipHdrLen + 20;
            if (rst.Length < totalLen) return 0;
            Array.Clear(rst, 0, totalLen);

            if (!isIPv6)
            {
                rst[0] = 0x45;
                WriteUInt16Be(rst, 2, (ushort)totalLen);
                WriteUInt16Be(rst, 4, (ushort)(localPort ^ 0x5A5F));
                rst[6] = 0x40;
                rst[8] = 64;
                rst[9] = 6;
                WriteUInt32Be(rst, 12, remoteIpv4HostOrder);
                WriteUInt32Be(rst, 16, localIpv4HostOrder);
            }
            else
            {
                rst[0] = 0x60;
                WriteUInt16Be(rst, 4, 20);
                rst[6] = 6;
                rst[7] = 64;
                WriteUInt32Be(rst, 8, (uint)(remoteIpv6Hi >> 32));
                WriteUInt32Be(rst, 12, (uint)(remoteIpv6Hi & 0xFFFFFFFFu));
                WriteUInt32Be(rst, 16, (uint)(remoteIpv6Lo >> 32));
                WriteUInt32Be(rst, 20, (uint)(remoteIpv6Lo & 0xFFFFFFFFu));
                WriteUInt32Be(rst, 24, (uint)(localIpv6Hi >> 32));
                WriteUInt32Be(rst, 28, (uint)(localIpv6Hi & 0xFFFFFFFFu));
                WriteUInt32Be(rst, 32, (uint)(localIpv6Lo >> 32));
                WriteUInt32Be(rst, 36, (uint)(localIpv6Lo & 0xFFFFFFFFu));
            }

            WriteUInt16Be(rst, ipHdrLen, remotePort);
            WriteUInt16Be(rst, ipHdrLen + 2, localPort);
            WriteUInt32Be(rst, ipHdrLen + 4, serverNextSeq);
            WriteUInt32Be(rst, ipHdrLen + 8, clientNextSeq);
            rst[ipHdrLen + 12] = 0x50;
            rst[ipHdrLen + 13] = (byte)(TcpFlagRst | TcpFlagAck);
            UpdateChecksums(rst, totalLen);
            return totalLen;
        }

        /// <summary>
        /// Builds a 0-payload inbound TCP RST+ACK preserving the captured inbound packet's exact direction
        /// (SrcIp, DstIp, SrcPort, DstPort, Seq=pkt.TcpSeq, Ack=pkt.TcpAck — NO src/dst swap).
        /// Used to tear down a local socket cleanly when a forged inbound HTTP/1.1 302 block page is dropped on port 443.
        /// </summary>
        internal static int BuildInboundTcpRstPreserveDirectionInto(byte[] inboundBuf, in ParsedPacket pkt, byte[] outPkt)
        {
            if (inboundBuf == null || pkt.Protocol != 6 || outPkt == null) return 0;
            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            int totalLen = ipHdrLen + 20;
            if (inboundBuf.Length < ipHdrLen || outPkt.Length < totalLen) return 0;
            Array.Clear(outPkt, 0, totalLen);

            if (!pkt.IsIPv6)
            {
                outPkt[0] = 0x45;
                WriteUInt16Be(outPkt, 2, (ushort)totalLen);
                WriteUInt16Be(outPkt, 4, (ushort)(pkt.DstPort ^ 0x5A5D));
                outPkt[6] = 0x40;
                outPkt[8] = 64;
                outPkt[9] = 6;
                Buffer.BlockCopy(inboundBuf, 12, outPkt, 12, 4);
                Buffer.BlockCopy(inboundBuf, 16, outPkt, 16, 4);
            }
            else
            {
                outPkt[0] = 0x60;
                WriteUInt16Be(outPkt, 4, 20);
                outPkt[6] = 6;
                outPkt[7] = 64;
                Buffer.BlockCopy(inboundBuf, 8, outPkt, 8, 16);
                Buffer.BlockCopy(inboundBuf, 24, outPkt, 24, 16);
            }

            WriteUInt16Be(outPkt, ipHdrLen, pkt.SrcPort);
            WriteUInt16Be(outPkt, ipHdrLen + 2, pkt.DstPort);
            WriteUInt32Be(outPkt, ipHdrLen + 4, pkt.TcpSeq);
            WriteUInt32Be(outPkt, ipHdrLen + 8, pkt.TcpAck);
            outPkt[ipHdrLen + 12] = 0x50;
            outPkt[ipHdrLen + 13] = (byte)(TcpFlagRst | TcpFlagAck);
            UpdateChecksums(outPkt, totalLen);
            return totalLen;
        }

        /// <summary>
        /// Builds an inbound RFC 4443 ICMPv6 Destination Unreachable (Type=1, Code=icmpCode; default 0=No route, 1=Admin Prohibited)
        /// echoing the invoking outbound IPv6 TCP SYN header + TCP header, with valid IPv6 pseudo-header checksum.
        /// Used as fail-fast fallback when Windows drops or rejects inbound IPv6 TCP RST+ACK for Telegram DC SYNs.
        /// </summary>
        public static int BuildInboundIcmpv6DestUnreachableForSynInto(byte[] origOutboundIpv6Syn, in ParsedPacket pkt, byte[] outBuf, byte icmpCode = 0)
        {
            if (origOutboundIpv6Syn == null || outBuf == null || !pkt.IsIPv6 || pkt.Protocol != 6)
                return 0;
            if (pkt.IpHdrLength < 40 || pkt.L4Offset < 40)
                return 0;
            int origAvail = Math.Min(pkt.TotalLength, origOutboundIpv6Syn.Length);
            int tcpHdrLen = pkt.L4HeaderLength >= 20 ? pkt.L4HeaderLength : 20;
            if (origAvail < pkt.L4Offset + 20)
                return 0;
            int innerCopyLen = Math.Min(origAvail, pkt.L4Offset + tcpHdrLen);
            if (innerCopyLen > 1232) innerCopyLen = 1232;

            int icmpLen = 8 + innerCopyLen;
            int totalLen = 40 + icmpLen;
            if (outBuf.Length < totalLen)
                return 0;

            Array.Clear(outBuf, 0, 48);
            outBuf[0] = 0x60;
            WriteUInt16Be(outBuf, 4, (ushort)icmpLen);
            outBuf[6] = 58; // NextHdr = ICMPv6
            outBuf[7] = 64; // HopLimit
            Buffer.BlockCopy(origOutboundIpv6Syn, 24, outBuf, 8, 16); // Src = original Dst
            Buffer.BlockCopy(origOutboundIpv6Syn, 8, outBuf, 24, 16); // Dst = original Src

            outBuf[40] = 1;        // Type = Destination Unreachable
            outBuf[41] = icmpCode; // Code = 0 (No route) or 1 (Administratively prohibited)
            Buffer.BlockCopy(origOutboundIpv6Syn, 0, outBuf, 48, innerCopyLen);

            UpdateChecksums(outBuf, totalLen);
            return totalLen;
        }

        /// <summary>
        /// Builds a valid outbound zero-payload TCP ACK with a tightly clamped TCP receive window (wsize)
        /// for hosts that suffered confirmed mid-stream 16KB TSPU RSTs, forcing ServerHello/Certificate
        /// fragmentation across multiple segments to defeat stateful DPI handshake inspection.
        /// </summary>
        private static bool TryReadTcpTimestampOption(byte[] pktBuf, int l4Offset, int l4HdrLen, out uint tsVal, out uint tsEcr)
        {
            tsVal = 0;
            tsEcr = 0;
            if (pktBuf == null || l4HdrLen <= 20) return false;
            int pos = l4Offset + 20;
            int end = l4Offset + l4HdrLen;
            if (end > pktBuf.Length || pos >= end) return false;
            while (pos < end)
            {
                byte kind = pktBuf[pos];
                if (kind == 0) break;
                if (kind == 1)
                {
                    pos++;
                    continue;
                }
                if (pos + 1 >= end) break;
                int optLen = pktBuf[pos + 1];
                if (optLen < 2 || pos + optLen > end) break;
                if (kind == 8 && optLen == 10)
                {
                    tsVal = ParsedPacket.ReadUInt32Be(pktBuf, pos + 2);
                    tsEcr = ParsedPacket.ReadUInt32Be(pktBuf, pos + 6);
                    return true;
                }
                pos += optLen;
            }
            return false;
        }

        public static byte[] BuildWindowClampAck(byte[] origOutboundPkt, ParsedPacket pkt, ushort clampedWindow = DefaultServerHelloWindowClamp)
        {
            if (origOutboundPkt == null || pkt.Protocol != 6) return null;
            uint tsVal, tsEcr;
            bool hasTs = TryReadTcpTimestampOption(origOutboundPkt, pkt.L4Offset, pkt.L4HeaderLength, out tsVal, out tsEcr);
            int totalLen = (pkt.IsIPv6 ? 40 : 20) + (hasTs ? 32 : 20);
            byte[] ack = new byte[totalLen];
            int written = BuildWindowClampAckInto(origOutboundPkt, pkt, clampedWindow, ack);
            return written > 0 ? ack : null;
        }

        internal static int BuildWindowClampAckInto(byte[] origOutboundPkt, ParsedPacket pkt, ushort clampedWindow, byte[] outAck)
        {
            if (origOutboundPkt == null || pkt.Protocol != 6 || outAck == null) return 0;
            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            uint tsVal, tsEcr;
            bool hasTs = TryReadTcpTimestampOption(origOutboundPkt, pkt.L4Offset, pkt.L4HeaderLength, out tsVal, out tsEcr);
            int tcpHdrLen = hasTs ? 32 : 20;
            int totalLen = ipHdrLen + tcpHdrLen;
            if (outAck.Length < totalLen || origOutboundPkt.Length < pkt.IpHdrLength + 20) return 0;
            Array.Clear(outAck, 0, totalLen);

            ushort safeWin = clampedWindow < 1 ? (ushort)1 : clampedWindow;
            byte ttl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;

            if (!pkt.IsIPv6)
            {
                ushort origId = ParsedPacket.ReadUInt16Be(origOutboundPkt, 4);
                outAck[0] = 0x45;
                WriteUInt16Be(outAck, 2, (ushort)totalLen);
                WriteUInt16Be(outAck, 4, (ushort)(origId + 31));
                outAck[6] = 0x40;
                outAck[8] = ttl;
                outAck[9] = 6;
                Buffer.BlockCopy(origOutboundPkt, 12, outAck, 12, 4);
                Buffer.BlockCopy(origOutboundPkt, 16, outAck, 16, 4);
            }
            else
            {
                outAck[0] = 0x60;
                WriteUInt16Be(outAck, 4, (ushort)tcpHdrLen);
                outAck[6] = 6;
                outAck[7] = ttl;
                Buffer.BlockCopy(origOutboundPkt, 8, outAck, 8, 16);
                Buffer.BlockCopy(origOutboundPkt, 24, outAck, 24, 16);
            }

            WriteUInt16Be(outAck, ipHdrLen, pkt.SrcPort);
            WriteUInt16Be(outAck, ipHdrLen + 2, pkt.DstPort);
            WriteUInt32Be(outAck, ipHdrLen + 4, unchecked(pkt.TcpSeq + (uint)Math.Max(0, pkt.PayloadLength)));
            WriteUInt32Be(outAck, ipHdrLen + 8, pkt.TcpAck);
            outAck[ipHdrLen + 12] = (byte)((tcpHdrLen / 4) << 4);
            outAck[ipHdrLen + 13] = TcpFlagAck;
            WriteUInt16Be(outAck, ipHdrLen + 14, safeWin);
            if (hasTs)
            {
                outAck[ipHdrLen + 20] = 1; // NOP
                outAck[ipHdrLen + 21] = 1; // NOP
                outAck[ipHdrLen + 22] = 8; // Timestamps kind
                outAck[ipHdrLen + 23] = 10; // Timestamps len
                WriteUInt32Be(outAck, ipHdrLen + 24, tsVal);
                WriteUInt32Be(outAck, ipHdrLen + 28, tsEcr);
            }
            UpdateChecksums(outAck, totalLen);
            return totalLen;
        }

        /// <summary>
        /// Clamps the TCP receive window field of an outbound packet in-place and recalculates checksums.
        /// </summary>
        public static bool ClampTcpWindowInPlace(byte[] pktBuf, int pktLen, ParsedPacket pkt, ushort clampedWindow = DefaultServerHelloWindowClamp)
        {
            if (pktBuf == null || pkt.Protocol != 6 || pktLen < pkt.L4Offset + 20 || pktLen > pktBuf.Length)
                return false;
            ushort safeWin = clampedWindow < 1 ? (ushort)1 : clampedWindow;
            WriteUInt16Be(pktBuf, pkt.L4Offset + 14, safeWin);
            UpdateChecksums(pktBuf, pktLen);
            return true;
        }

        /// <summary>
        /// Clamps the TCP Maximum Segment Size (MSS, option kind=2 len=4) on an outbound TCP SYN packet in-place
        /// to force ServerHello/Certificate fragmentation against stateful 16KB DPI throttling, recalculating checksums.
        /// </summary>
        public static bool ClampSynMss(byte[] synBuf, int synLen, ParsedPacket pkt, ushort maxMss = DefaultServerHelloSynMss)
        {
            if (synBuf == null || pkt.Protocol != 6 || (pkt.TcpFlags & TcpFlagSyn) == 0)
                return false;
            if (pkt.L4HeaderLength <= 20 || pkt.L4Offset + pkt.L4HeaderLength > synLen || synLen > synBuf.Length)
                return false;
            ushort clamped = maxMss < 88 ? (ushort)88 : (maxMss > 1460 ? (ushort)1460 : maxMss);
            int pos = pkt.L4Offset + 20;
            int end = pkt.L4Offset + pkt.L4HeaderLength;
            while (pos < end)
            {
                byte kind = synBuf[pos];
                if (kind == 0) break;
                if (kind == 1)
                {
                    pos++;
                    continue;
                }
                if (pos + 1 >= end) break;
                int optLen = synBuf[pos + 1];
                if (optLen < 2 || pos + optLen > end) break;
                if (kind == 2 && optLen == 4)
                {
                    ushort curMss = ParsedPacket.ReadUInt16Be(synBuf, pos + 2);
                    if (curMss > clamped)
                    {
                        WriteUInt16Be(synBuf, pos + 2, clamped);
                        UpdateChecksums(synBuf, synLen);
                        return true;
                    }
                    return false;
                }
                pos += optLen;
            }
            return false;
        }

        /// <summary>
        /// Builds an inbound ICMPv4 (Type 3, Code 3: Destination Unreachable / Port Unreachable) or
        /// ICMPv6 (Type 1, Code 4: Port Unreachable) packet matching an outbound UDP:443 QUIC packet.
        /// Injecting this inbound causes Windows tcpip.sys to immediately return WSAECONNRESET (&lt;1 ms)
        /// so Chrome/Edge/browsers fall back from QUIC to TCP HTTP/2 instantaneously with zero timeout stall.
        /// </summary>
        public static byte[] BuildInboundIcmpPortUnreachable(byte[] origUdpPkt, int origLen, in ParsedPacket origPkt)
        {
            if (origUdpPkt == null || origPkt.Protocol != 17 || origLen < origPkt.IpHdrLength + 8)
                return null;
            int innerCopyLen = Math.Min(origLen, origPkt.IpHdrLength + 8);
            if (origPkt.IsIPv6 && innerCopyLen > 1232) innerCopyLen = 1232;
            int totalLen = (origPkt.IsIPv6 ? 40 : 20) + 8 + innerCopyLen;
            byte[] pkt = new byte[totalLen];
            BuildInboundIcmpPortUnreachableInto(origUdpPkt, origLen, origPkt, pkt);
            return pkt;
        }

        internal static int BuildInboundIcmpPortUnreachableInto(byte[] origUdpPkt, int origLen, in ParsedPacket origPkt, byte[] pkt)
        {
            if (origUdpPkt == null || pkt == null || origPkt.Protocol != 17 || origLen < origPkt.IpHdrLength + 8)
                return 0;

            int innerCopyLen = Math.Min(origLen, origPkt.IpHdrLength + 8);
            ushort finalizedInnerUdpSum = ComputeFullUdpChecksumReadOnly(origUdpPkt, origLen, origPkt);

            if (!origPkt.IsIPv6)
            {
                int icmpLen = 8 + innerCopyLen;
                int totalLen = 20 + icmpLen;
                if (pkt.Length < totalLen) return 0;
                Array.Clear(pkt, 0, 28);

                pkt[0] = 0x45;
                WriteUInt16Be(pkt, 2, (ushort)totalLen);
                WriteUInt16Be(pkt, 4, (ushort)(origPkt.SrcPort ^ 0x3377));
                pkt[6] = 0x40; // DF
                pkt[8] = 64;   // TTL
                pkt[9] = 1;    // Protocol = ICMPv4
                Buffer.BlockCopy(origUdpPkt, 16, pkt, 12, 4); // Src = original Dst
                Buffer.BlockCopy(origUdpPkt, 12, pkt, 16, 4); // Dst = original Src

                pkt[20] = 3; // Type = Destination Unreachable
                pkt[21] = 3; // Code = Port Unreachable
                Buffer.BlockCopy(origUdpPkt, 0, pkt, 28, innerCopyLen);

                // Finalize inner IPv4 header + UDP checksums so NIC checksum offload (RxTxEnabled)
                // unfinalized values never cause Windows mpsdrv.sys / tcpip.sys to drop synthetic ICMP.
                int innerBase = 28;
                int innerIhl = origPkt.IpHdrLength;
                if (innerIhl >= 20 && innerCopyLen >= innerIhl + 8)
                {
                    pkt[innerBase + 10] = 0; pkt[innerBase + 11] = 0;
                    ushort innerIpSum = ComputeOnesComplementSum(pkt, innerBase, innerIhl, 0);
                    WriteUInt16Be(pkt, innerBase + 10, innerIpSum);
                    if (finalizedInnerUdpSum != 0)
                    {
                        WriteUInt16Be(pkt, innerBase + innerIhl + 6, finalizedInnerUdpSum);
                    }
                }

                UpdateChecksums(pkt, totalLen);
                return totalLen;
            }
            else
            {
                if (innerCopyLen > 1232) innerCopyLen = 1232;
                int icmpLen = 8 + innerCopyLen;
                int totalLen = 40 + icmpLen;
                if (pkt.Length < totalLen) return 0;
                Array.Clear(pkt, 0, 48);

                pkt[0] = 0x60;
                WriteUInt16Be(pkt, 4, (ushort)icmpLen);
                pkt[6] = 58; // NextHdr = ICMPv6
                pkt[7] = 64; // HopLimit
                Buffer.BlockCopy(origUdpPkt, 24, pkt, 8, 16);  // Src = original Dst
                Buffer.BlockCopy(origUdpPkt, 8, pkt, 24, 16);  // Dst = original Src

                pkt[40] = 1; // Type = Destination Unreachable
                pkt[41] = 4; // Code = Port Unreachable
                Buffer.BlockCopy(origUdpPkt, 0, pkt, 48, innerCopyLen);
                if (finalizedInnerUdpSum != 0 && innerCopyLen >= origPkt.IpHdrLength + 8)
                {
                    WriteUInt16Be(pkt, 48 + origPkt.IpHdrLength + 6, finalizedInnerUdpSum);
                }

                UpdateChecksums(pkt, totalLen);
                return totalLen;
            }
        }

        /// <summary>
        /// Builds an inbound RFC 9000 §17.2.1 QUIC Version Negotiation (Version = 0x00000000, GREASE 0x0A0A0A0A)
        /// matching an outbound QUIC Initial packet's DCID/SCID so stateful Windows Firewall never drops it
        /// and Chrome/Edge/msquic abort QUIC and fall back to TCP HTTP/2 in &lt;0.5ms.
        /// </summary>
        public static byte[] BuildInboundQuicVersionNegotiation(byte[] origUdpPkt, int origLen, in ParsedPacket origPkt)
        {
            if (origUdpPkt == null || origPkt.Protocol != 17 || origPkt.PayloadLength < 8 ||
                origPkt.PayloadOffset + origPkt.PayloadLength > origLen)
                return null;

            int off = origPkt.PayloadOffset;
            int plen = origPkt.PayloadLength;
            int dcidLen = origUdpPkt[off + 5] & 0xFF;
            if (dcidLen > 20 || 6 + dcidLen >= plen) return null;
            int scidLen = origUdpPkt[off + 6 + dcidLen] & 0xFF;
            if (scidLen > 20 || 7 + dcidLen + scidLen > plen) return null;

            int vnLen = 11 + scidLen + dcidLen;
            int totalLen = (origPkt.IsIPv6 ? 40 : 20) + 8 + vnLen;
            byte[] pkt = new byte[totalLen];
            int written = BuildInboundQuicVersionNegotiationInto(origUdpPkt, origLen, origPkt, pkt);
            return written > 0 ? pkt : null;
        }

        internal static int BuildInboundQuicVersionNegotiationInto(byte[] origUdpPkt, int origLen, in ParsedPacket origPkt, byte[] outPkt)
        {
            if (origUdpPkt == null || outPkt == null || origPkt.Protocol != 17 ||
                origPkt.PayloadLength < 8 || origPkt.PayloadOffset + origPkt.PayloadLength > origLen)
                return 0;

            int off = origPkt.PayloadOffset;
            int plen = origPkt.PayloadLength;
            int dcidLen = origUdpPkt[off + 5] & 0xFF;
            if (dcidLen > 20 || 6 + dcidLen >= plen) return 0;
            int scidLen = origUdpPkt[off + 6 + dcidLen] & 0xFF;
            if (scidLen > 20 || 7 + dcidLen + scidLen > plen) return 0;

            int vnPayloadLen = 1 + 4 + 1 + scidLen + 1 + dcidLen + 4;
            int ipHdrLen = origPkt.IsIPv6 ? 40 : 20;
            int udpLen = 8 + vnPayloadLen;
            int totalLen = ipHdrLen + udpLen;
            if (outPkt.Length < totalLen) return 0;

            if (!origPkt.IsIPv6)
            {
                outPkt[0] = 0x45;
                outPkt[1] = 0x00;
                WriteUInt16Be(outPkt, 2, (ushort)totalLen);
                WriteUInt16Be(outPkt, 4, PolymorphicStealthCodec.NextUInt16());
                outPkt[6] = 0x40;
                outPkt[7] = 0x00;
                outPkt[8] = (byte)(52 + (PolymorphicStealthCodec.NextUInt16() % 10)); // realistic server TTL 52..61
                outPkt[9] = 17;  // UDP
                outPkt[10] = 0; outPkt[11] = 0;
                Buffer.BlockCopy(origUdpPkt, 16, outPkt, 12, 4); // Src = original Dst
                Buffer.BlockCopy(origUdpPkt, 12, outPkt, 16, 4); // Dst = original Src
            }
            else
            {
                outPkt[0] = 0x60;
                outPkt[1] = 0x00; outPkt[2] = 0x00; outPkt[3] = 0x00;
                WriteUInt16Be(outPkt, 4, (ushort)udpLen);
                outPkt[6] = 17;  // UDP
                outPkt[7] = (byte)(52 + (PolymorphicStealthCodec.NextUInt16() % 10)); // realistic HopLimit 52..61
                Buffer.BlockCopy(origUdpPkt, 24, outPkt, 8, 16);
                Buffer.BlockCopy(origUdpPkt, 8, outPkt, 24, 16);
            }

            WriteUInt16Be(outPkt, ipHdrLen, origPkt.DstPort);
            WriteUInt16Be(outPkt, ipHdrLen + 2, origPkt.SrcPort);
            WriteUInt16Be(outPkt, ipHdrLen + 4, (ushort)udpLen);
            outPkt[ipHdrLen + 6] = 0;
            outPkt[ipHdrLen + 7] = 0;

            int q = ipHdrLen + 8;
            outPkt[q] = (byte)(0xC0 | ((PolymorphicStealthCodec.NextUInt16() ^ origUdpPkt[off]) & 0x3F)); // Long header form + random unused bits
            outPkt[q + 1] = 0x00; outPkt[q + 2] = 0x00; outPkt[q + 3] = 0x00; outPkt[q + 4] = 0x00; // Version = 0
            outPkt[q + 5] = (byte)scidLen; // VN Dst CID = Client SCID
            if (scidLen > 0)
            {
                Buffer.BlockCopy(origUdpPkt, off + 7 + dcidLen, outPkt, q + 6, scidLen);
            }
            outPkt[q + 6 + scidLen] = (byte)dcidLen; // VN Src CID = Client DCID
            if (dcidLen > 0)
            {
                Buffer.BlockCopy(origUdpPkt, off + 6, outPkt, q + 7 + scidLen, dcidLen);
            }
            int vOff = q + 7 + scidLen + dcidLen;
            WriteUInt32Be(outPkt, vOff, PolymorphicStealthCodec.PickRandomQuicGreaseVersion());

            UpdateChecksums(outPkt, totalLen);
            return totalLen;
        }

        /// <summary>
        /// Builds raw RFC 9000 QUIC Version Negotiation UDP payload bytes (without IP/UDP headers)
        /// for instant &lt;1ms HTTP/3 -&gt; TCP HTTP/2 fallback in SOCKS5 UDP ASSOCIATE relay mode.
        /// </summary>
        public static byte[] BuildQuicVersionNegotiationPayload(byte[] origQuicPayload, int offset, int len)
        {
            if (origQuicPayload == null || offset < 0 || len < 8 || offset + len > origQuicPayload.Length)
                return null;
            int dcidLen = origQuicPayload[offset + 5] & 0xFF;
            if (dcidLen > 20 || 6 + dcidLen >= len) return null;
            int scidLen = origQuicPayload[offset + 6 + dcidLen] & 0xFF;
            if (scidLen > 20 || 7 + dcidLen + scidLen > len) return null;

            int vnLen = 11 + scidLen + dcidLen;
            byte[] vn = new byte[vnLen];
            vn[0] = (byte)(0xC0 | ((PolymorphicStealthCodec.NextUInt16() ^ origQuicPayload[offset]) & 0x3F));
            vn[1] = 0; vn[2] = 0; vn[3] = 0; vn[4] = 0; // Version = 0 (Version Negotiation)
            vn[5] = (byte)scidLen;
            if (scidLen > 0)
            {
                Buffer.BlockCopy(origQuicPayload, offset + 7 + dcidLen, vn, 6, scidLen);
            }
            vn[6 + scidLen] = (byte)dcidLen;
            if (dcidLen > 0)
            {
                Buffer.BlockCopy(origQuicPayload, offset + 6, vn, 7 + scidLen, dcidLen);
            }
            WriteUInt32Be(vn, 7 + scidLen + dcidLen, PolymorphicStealthCodec.PickRandomQuicGreaseVersion());
            return vn;
        }

        internal static int DetermineBatchPacketLength(byte[] buf, int offset, int remaining, bool isLastInBatch)
        {
            if (buf == null || offset < 0 || remaining < 20 || offset > buf.Length - remaining) return 0;
            int version = (buf[offset] >> 4) & 0x0F;
            if (version == 4)
            {
                int ihl = (buf[offset] & 0x0F) * 4;
                if (ihl < 20 || ihl > remaining) return 0;
                int totalLen = ParsedPacket.ReadUInt16Be(buf, offset + 2);
                if (totalLen == 0)
                {
                    // Mid-batch LSOv2/zero TotalLength cannot be framed safely; signal caller to drop back to single-packet recv.
                    return isLastInBatch ? remaining : 0;
                }
                return (totalLen >= ihl && totalLen <= remaining) ? totalLen : 0;
            }
            if (version == 6)
            {
                if (remaining < 40) return 0;
                int payloadLen = ParsedPacket.ReadUInt16Be(buf, offset + 4);
                if (payloadLen == 0)
                {
                    // Mid-batch IPv6 jumbogram/LSOv2 zero PayloadLength cannot be framed safely; signal single-packet fallback.
                    return isLastInBatch ? remaining : 0;
                }
                int totalLen = 40 + payloadLen;
                return (totalLen >= 40 && totalLen <= remaining) ? totalLen : 0;
            }
            return 0;
        }

        private static ushort ComputeFullUdpChecksumReadOnly(byte[] origBuf, int origLen, in ParsedPacket origPkt)
        {
            int totalEnd = Math.Min(origLen, origPkt.TotalLength);
            int l4Off = origPkt.IpHdrLength;
            int udpLen = totalEnd - l4Off;
            if (udpLen < 8 || totalEnd > origBuf.Length) return 0;

            uint sum = 0;
            if (!origPkt.IsIPv6)
            {
                if (l4Off < 20) return 0;
                for (int i = 12; i < 20; i += 2)
                    sum += (uint)(((origBuf[i] & 0xFF) << 8) | (origBuf[i + 1] & 0xFF));
                sum += 17u;
                sum += (uint)udpLen;
            }
            else
            {
                if (l4Off < 40) return 0;
                for (int i = 8; i < 40; i += 2)
                    sum += (uint)(((origBuf[i] & 0xFF) << 8) | (origBuf[i + 1] & 0xFF));
                sum += (uint)udpLen;
                sum += 17u;
            }

            // Sum UDP SrcPort, DstPort, Length (skipping [6..7] checksum), then UDP payload bytes
            sum += (uint)(((origBuf[l4Off] & 0xFF) << 8) | (origBuf[l4Off + 1] & 0xFF));
            sum += (uint)(((origBuf[l4Off + 2] & 0xFF) << 8) | (origBuf[l4Off + 3] & 0xFF));
            sum += (uint)(((origBuf[l4Off + 4] & 0xFF) << 8) | (origBuf[l4Off + 5] & 0xFF));
            ushort udpSum = ComputeOnesComplementSum(origBuf, l4Off + 8, udpLen - 8, sum);
            return udpSum == 0 ? (ushort)0xFFFF : udpSum;
        }

        /// <summary>
        /// Builds fake + case-mixed Host + disordered real TCP segments for plain HTTP (TCP:80).
        /// NEVER emits a fake packet with valid Seq + valid Ack + valid Checksum simultaneously.
        /// </summary>
        public static List<DesyncPacketAction> BuildDesyncHttpPackets(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte autoTtl)
        {
            var actions = new List<DesyncPacketAction>(12);
            byte inferredHops = (autoTtl >= 4 && autoTtl <= 18) ? (byte)Math.Min(64, autoTtl + 2) : (byte)0;
            BuildDesyncHttpPacketsCore(origBuf, origLen, pkt, autoTtl, inferredHops, actions, null);
            return actions;
        }

        internal static void BuildDesyncHttpPacketsInto(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte autoTtl, ThreadBufferPool pool)
        {
            byte inferredHops = (autoTtl >= 4 && autoTtl <= 18) ? (byte)Math.Min(64, autoTtl + 2) : (byte)0;
            BuildDesyncHttpPacketsInto(origBuf, origLen, pkt, autoTtl, inferredHops, pool);
        }

        internal static void BuildDesyncHttpPacketsInto(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte autoTtl, byte measuredHops, ThreadBufferPool pool)
        {
            pool.Reset();
            BuildDesyncHttpPacketsCore(origBuf, origLen, pkt, autoTtl, measuredHops, pool.ActionList, pool);
        }

        private static void BuildDesyncHttpPacketsCore(
            byte[] origBuf, int origLen, in ParsedPacket pkt, byte autoTtl, byte measuredHops,
            List<DesyncPacketAction> actions, ThreadBufferPool pool)
        {
            int payloadOff = pkt.PayloadOffset;
            int payloadLen = pkt.PayloadLength;
            if (payloadLen < 16 || origBuf == null || payloadOff + payloadLen > origLen) return;

            int maxSegPayload = Math.Min(MaxTcpSegmentPayload, EffectiveMaxTcpPayload);
            byte ackPshFlags = (byte)(TcpFlagAck | TcpFlagPsh);
            byte noAckPshFlags = TcpFlagPsh;
            int tsSmallDelta = -unchecked((int)PolymorphicStealthCodec.NextBadTcpTsDelta(false));

            // 1) NoAck HTTP decoy (ACK=0, valid TCP checksum, full TTL)
            byte[] fakeHttp1 = PolymorphicStealthCodec.BuildPolymorphicAsciiHttpPadding(maxSegPayload);
            actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeHttp1, 0, fakeHttp1.Length,
                pkt.TcpSeq, pkt.TcpAck, noAckPshFlags, pkt.Ttl, false, 1, false, true, pool));

            // 2) BadSum HTTP decoy (ACK=1, corrupted TCP checksum, full TTL)
            byte[] fakeHttp2 = PolymorphicStealthCodec.BuildPolymorphicAsciiHttpPadding(maxSegPayload);
            actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeHttp2, 0, fakeHttp2.Length,
                pkt.TcpSeq, pkt.TcpAck, ackPshFlags, pkt.Ttl, false, 2, true, true, pool));

            // 3) BadSeq + PAWS HTTP decoy (SEQ + len <= S0, valid checksum, full TTL, no MD5Sig)
            byte[] fakeHttp3 = PolymorphicStealthCodec.BuildPolymorphicAsciiHttpPadding(maxSegPayload);
            uint badHttpDelta = Math.Max(PolymorphicStealthCodec.NextBadSeqDelta(), (uint)(fakeHttp3.Length + 2048));
            uint badHttpSeq = unchecked(pkt.TcpSeq - badHttpDelta);
            actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeHttp3, 0, fakeHttp3.Length,
                badHttpSeq, pkt.TcpAck, ackPshFlags, pkt.Ttl, false, 3, false, true, pool, tsSmallDelta));

            int hostHeaderRelOff = FindHttpHostHeaderOffset(origBuf, payloadOff, payloadLen);
            int hostSplit = FindHttpHostValueMidpoint(origBuf, payloadOff, payloadLen);

            byte[] hostCaseBytes = null;
            if (hostHeaderRelOff >= 0)
            {
                hostCaseBytes = new byte[] { (byte)'H', (byte)'o', (byte)'s', (byte)'t' };
                PolymorphicStealthCodec.RandomizeHttpHostHeaderCase(hostCaseBytes, 0);
            }

            // Interleaved 2-Window MTU-safe Disorder (maxConsecutiveDupAck <= 2 at every MTU):
            // Window 1: [1..firstCut] -> [0..1]
            int firstHttpCut = PolymorphicStealthCodec.JitterSplitOffset(3, 2, Math.Max(2, Math.Min(6, payloadLen - 2)));
            int ipId = 10;
            EmitHttpRealSegment(origBuf, pkt, payloadOff, payloadLen, 1, firstHttpCut - 1,
                hostHeaderRelOff, hostCaseBytes, ref ipId, actions, pool);
            EmitHttpRealSegment(origBuf, pkt, payloadOff, payloadLen, 0, 1,
                hostHeaderRelOff, hostCaseBytes, ref ipId, actions, pool);

            // Window 2: [cutMid..tailEnd] -> [firstCut..cutMid] in-order -> [tailEnd..payloadLen] in-order
            int cutMid = (hostSplit > firstHttpCut + 1 && hostSplit < payloadLen)
                ? hostSplit
                : (firstHttpCut + Math.Max(1, (payloadLen - firstHttpCut) / 2));
            if (cutMid > firstHttpCut && cutMid < payloadLen)
            {
                int tailEnd = Math.Min(payloadLen, cutMid + maxSegPayload);
                EmitHttpRealSegment(origBuf, pkt, payloadOff, payloadLen, cutMid, tailEnd - cutMid,
                    hostHeaderRelOff, hostCaseBytes, ref ipId, actions, pool);
                EmitHttpRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, firstHttpCut, cutMid, maxSegPayload,
                    hostHeaderRelOff, hostCaseBytes, ref ipId, actions, pool);
                EmitHttpRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, tailEnd, payloadLen, maxSegPayload,
                    hostHeaderRelOff, hostCaseBytes, ref ipId, actions, pool);
            }
            else
            {
                EmitHttpRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, firstHttpCut, payloadLen, maxSegPayload,
                    hostHeaderRelOff, hostCaseBytes, ref ipId, actions, pool);
            }
        }

        private static void EmitHttpRealSegment(
            byte[] origBuf, in ParsedPacket pkt, int payloadOff, int payloadLen,
            int segStart, int segLen, int hostHeaderRelOff, byte[] hostCaseBytes,
            ref int ipId, List<DesyncPacketAction> actions, ThreadBufferPool pool)
        {
            if (segLen <= 0) return;
            bool isFinal = (segStart + segLen >= payloadLen);
            byte segFlags = isFinal
                ? (byte)((pkt.TcpFlags & ~TcpFlagUrg) | TcpFlagAck | TcpFlagPsh)
                : (byte)((pkt.TcpFlags & ~(TcpFlagPsh | TcpFlagUrg)) | TcpFlagAck);
            uint segSeq = unchecked(pkt.TcpSeq + (uint)segStart);
            actions.Add(BuildTcpSegmentActionWithHostMangle(origBuf, pkt, origBuf, payloadOff + segStart, segLen,
                segStart, hostHeaderRelOff, hostCaseBytes, segSeq, pkt.TcpAck, segFlags, pkt.Ttl, ipId++, pool));
        }

        private static void EmitHttpRealRangeInOrder(
            byte[] origBuf, in ParsedPacket pkt, int payloadOff, int payloadLen,
            int rangeStart, int rangeEnd, int maxSegPayload, int hostHeaderRelOff, byte[] hostCaseBytes,
            ref int ipId, List<DesyncPacketAction> actions, ThreadBufferPool pool)
        {
            int pos = rangeStart;
            while (pos < rangeEnd)
            {
                int take = Math.Min(maxSegPayload, rangeEnd - pos);
                EmitHttpRealSegment(origBuf, pkt, payloadOff, payloadLen, pos, take,
                    hostHeaderRelOff, hostCaseBytes, ref ipId, actions, pool);
                pos += take;
            }
        }

        private static int FindHttpHostHeaderOffset(byte[] buf, int offset, int len)
        {
            byte b0 = buf[offset];
            if (b0 != (byte)'G' && b0 != (byte)'P' && b0 != (byte)'H' &&
                b0 != (byte)'C' && b0 != (byte)'O' && b0 != (byte)'D')
                return -1;

            int end = offset + len;
            int headerLimit = end - 6;
            for (int i = offset; i < end - 3; i++)
            {
                if (buf[i] == (byte)'\r' && buf[i + 1] == (byte)'\n' &&
                    buf[i + 2] == (byte)'\r' && buf[i + 3] == (byte)'\n')
                {
                    headerLimit = Math.Min(headerLimit, i);
                    break;
                }
            }

            for (int i = offset; i < headerLimit; i++)
            {
                if (buf[i] == (byte)'\n'
                    && (buf[i + 1] == (byte)'H' || buf[i + 1] == (byte)'h')
                    && (buf[i + 2] == (byte)'o' || buf[i + 2] == (byte)'O')
                    && (buf[i + 3] == (byte)'s' || buf[i + 3] == (byte)'S')
                    && (buf[i + 4] == (byte)'t' || buf[i + 4] == (byte)'T')
                    && buf[i + 5] == (byte)':')
                {
                    return i - offset;
                }
            }
            return -1;
        }

        private static int FindHttpHostValueMidpoint(byte[] buf, int offset, int len)
        {
            int hdrRel = FindHttpHostHeaderOffset(buf, offset, len);
            if (hdrRel < 0) return -1;
            int valStart = hdrRel + 6;
            while (valStart < len && buf[offset + valStart] == (byte)' ') valStart++;
            int valEnd = valStart;
            while (valEnd < len && buf[offset + valEnd] != (byte)'\r' && buf[offset + valEnd] != (byte)'\n') valEnd++;
            int mid = valStart + Math.Max(1, (valEnd - valStart) / 2);
            return Math.Min(len - 1, mid);
        }

        private static DesyncPacketAction BuildUrgOobFakeAction(
            byte[] origBuf, in ParsedPacket pkt,
            byte fakeByte, uint seq, uint ack, byte baseFlags, byte ttl,
            int ipIdDelta, bool corruptTcpChecksum, ThreadBufferPool pool)
        {
            byte[] single = new byte[] { fakeByte };
            byte urgFlags = (byte)(baseFlags | TcpFlagUrg);
            int ipHdrLen = pkt.IpHdrLength;
            int tcpHdrLen = pkt.L4HeaderLength;
            int totalLen = ipHdrLen + tcpHdrLen + 1;
            byte[] outPkt = pool != null ? pool.AcquirePacketBuffer(totalLen) : new byte[totalLen];
            WriteTcpSegmentInto(origBuf, pkt, single, 0, 1,
                seq, ack, urgFlags, ttl, false, ipIdDelta, outPkt);
            // Set TCP Urgent Pointer = 1 (RFC 793 / 6093 single-byte OOB marker)
            WriteUInt16Be(outPkt, ipHdrLen + 18, 1);
            UpdateChecksums(outPkt, totalLen);
            if (corruptTcpChecksum)
            {
                CorruptTcpChecksum(outPkt, ipHdrLen);
            }
            if (pool != null)
            {
                return pool.AcquireAction(outPkt, totalLen, ipHdrLen, corruptTcpChecksum, true);
            }
            return new DesyncPacketAction
            {
                PacketBytes = outPkt,
                PacketLength = totalLen,
                L4Offset = ipHdrLen,
                BadTcpChecksum = corruptTcpChecksum,
                IsFake = true
            };
        }

        /// <summary>
        /// NetPulse V5.1 Phantom-Shift V5.1 Universal Protocol (public allocation-backed helper for diagnostics/tests).
        /// Unified TCP-MD5 (Option 19, RFC 2385 — preserving existing TSopt, valid TCP checksum, exact pkt.TcpAck, full pkt.Ttl)
        /// opaque lead + preemptive PQ + SLD-mask decoys paired with dual-label (subMid+sldMid) reverse micro-disorder.
        /// Fallback to D4_FUT future BadAck (+[0x10000000..0x1FFFFFFF]) ONLY when pkt.L4HeaderLength &gt; 40 (Option 19 won't fit).
        /// For Local ISP-GGCs (6 &lt;= measuredHops &lt;= 14): also adds 1x AutoTTL(measuredHops - 2) opaque lead decoy.
        /// For Google-ASN EU-GGCs (measuredHops &gt;= 13): also adds 1x AutoTTL(clamp(measuredHops - 4, 8, 11)) Google-SNI FakeTLS decoy.
        /// Guarantees: 0 D2_PAST BadAck, 0 BadSum, 0 NoAck, 0 URG, 0 BadSeq+PAWS, 0 max.ru FakeTLS on TCP,
        /// 0 HTTP-in-443 decoys, PSH strictly on last-emitted real segment, and maxConsecutiveDupAck &lt;= 1
        /// across every MTU (including 576B PPPoE) and 1-seg / 2-seg / 3-seg PQ ClientHellos.
        /// </summary>
        public static List<DesyncPacketAction> BuildPhantomShiftTls(
            byte[] origBuf, int origLen, in ParsedPacket pkt,
            bool isContinuation = false, bool jitterMid = false, bool suppressContinuationFakes = false,
            bool omitFakes = false, byte measuredHops = 0, bool isLocalIspGgc = false, bool isEuGgc = false)
        {
            var actions = new List<DesyncPacketAction>(24);
            BuildPhantomShiftTlsCore(origBuf, origLen, pkt, isContinuation, null, null,
                actions, null, suppressContinuationFakes, jitterMid, omitFakes,
                measuredHops, isLocalIspGgc, isEuGgc);
            return actions;
        }

        internal static void BuildPhantomShiftTlsInto(
            byte[] origBuf, int origLen, in ParsedPacket pkt,
            bool isContinuation, int[] preScannedSniAbs, string preScannedSniHost,
            ThreadBufferPool pool, bool suppressContinuationFakes = false, bool jitterMid = false,
            bool omitFakes = false, byte measuredHops = 0, bool isLocalIspGgc = false, bool isEuGgc = false)
        {
            pool.Reset();
            BuildPhantomShiftTlsCore(origBuf, origLen, pkt, isContinuation, preScannedSniAbs, preScannedSniHost,
                pool.ActionList, pool, suppressContinuationFakes, jitterMid, omitFakes,
                measuredHops, isLocalIspGgc, isEuGgc);
        }

        private static void ComputeDualLabelSniCuts(
            byte[] origBuf, int payloadOff, int payloadLen, int[] sni, int minCut,
            bool jitterMid, bool isContinuation,
            out int cutSub, out int cutSld, out bool hasDualCut)
        {
            cutSub = -1;
            cutSld = -1;
            hasDualCut = false;

            if (sni != null && sni[1] > sni[0])
            {
                int rs = sni[0] - payloadOff;
                int re = sni[1] - payloadOff;
                if (rs >= 0 && re <= payloadLen && re > rs)
                {
                    int firstDot = -1;
                    int lastDot = -1;
                    for (int i = sni[0]; i < sni[1]; i++)
                    {
                        if (origBuf[i] == (byte)'.')
                        {
                            if (firstDot < 0) firstDot = i;
                            lastDot = i;
                        }
                    }

                    int sm = TlsDpiSplitter.FindSldMidpoint(origBuf, sni[0], sni[1]) - payloadOff;
                    int sldCand = (sm >= minCut && sm < payloadLen) ? sm : (rs + Math.Max(1, (re - rs) / 2));
                    if (jitterMid)
                    {
                        int lo = Math.Max(minCut, rs + 1);
                        int hi = Math.Min(payloadLen - 1, Math.Max(lo, re - 1));
                        if (lastDot > sni[0])
                        {
                            int prevDot = sni[0] - 1;
                            for (int i = lastDot - 1; i >= sni[0]; i--)
                            {
                                if (origBuf[i] == (byte)'.') { prevDot = i; break; }
                            }
                            int sldLo = Math.Max(minCut, (prevDot + 1 - payloadOff) + 1);
                            int sldHi = Math.Min(payloadLen - 1, Math.Max(sldLo, (lastDot - payloadOff) - 1));
                            if (sldHi >= sldLo) { lo = sldLo; hi = sldHi; }
                        }
                        sldCand = PolymorphicStealthCodec.JitterSplitOffset(sldCand, lo, hi);
                    }
                    if (sldCand >= minCut && sldCand < payloadLen)
                    {
                        cutSld = sldCand;
                    }

                    // Dual-label split when SNI has >= 3 labels (firstDot < lastDot): cut inside first subdomain label too!
                    if (firstDot > sni[0] && lastDot > firstDot && cutSld > minCut + 1)
                    {
                        int firstLabelLen = firstDot - sni[0];
                        int subCand = rs + Math.Max(1, firstLabelLen / 2);
                        if (jitterMid && firstLabelLen >= 3)
                        {
                            int subLo = Math.Max(minCut, rs + 1);
                            int subHi = Math.Min(cutSld - 2, (firstDot - payloadOff) - 1);
                            if (subHi >= subLo)
                            {
                                subCand = PolymorphicStealthCodec.JitterSplitOffset(subCand, subLo, subHi);
                            }
                        }
                        if (subCand >= minCut && subCand < cutSld - 1)
                        {
                            cutSub = subCand;
                            hasDualCut = true;
                        }
                    }
                }
            }

            if (cutSld < minCut || cutSld >= payloadLen)
            {
                int baseCut = isContinuation
                    ? Math.Min(12, Math.Max(minCut, payloadLen / 2))
                    : Math.Max(minCut, payloadLen - 16);
                cutSld = (jitterMid && payloadLen > minCut + 6)
                    ? PolymorphicStealthCodec.JitterSplitOffset(baseCut, minCut, payloadLen - 1)
                    : baseCut;
                if (cutSld < minCut) cutSld = minCut;
                if (cutSld >= payloadLen) cutSld = payloadLen - 1;
            }
        }

        private static int NextPhantomIpIdStep()
        {
            return 1 + (PolymorphicStealthCodec.NextUInt16() % 7);
        }

        private static int JitterDecoyLength(int baseLen, int maxSegPayload, bool upwardOnly = false)
        {
            int cap = Math.Max(64, maxSegPayload);
            if (upwardOnly)
            {
                int floorLen = Math.Min(cap, Math.Max(64, baseLen));
                int add = PolymorphicStealthCodec.NextUInt16() % 97; // 0..96B upward so decoy always covers >= baseLen
                return Math.Min(cap, floorLen + add);
            }
            int delta = 32 + (PolymorphicStealthCodec.NextUInt16() % 65); // 32..96B
            bool subtract = (PolymorphicStealthCodec.NextUInt16() & 1) != 0;
            int res = subtract ? (baseLen - delta) : (baseLen + delta);
            if (res < 64) res = 64;
            if (res > cap) res = cap;
            return res;
        }

        internal static bool HasTcpTimestampOption(byte[] buf, in ParsedPacket pkt)
        {
            uint ignoredVal, ignoredEcr;
            return TryReadTcpTimestampOption(buf, pkt.L4Offset, pkt.L4HeaderLength, out ignoredVal, out ignoredEcr);
        }

        private static uint NextV5FutureBadAckDelta()
        {
            // D4_FUT fallback [0x10000000u..0x1FFFFFFFu] ONLY when pkt.L4HeaderLength > 40 (TCP Option 19 won't fit in 60B TCP header).
            uint hi = (uint)(PolymorphicStealthCodec.NextUInt16() & 0x0FFFu);
            uint lo = (uint)PolymorphicStealthCodec.NextUInt16();
            return 0x10000000u | (hi << 16) | lo;
        }

        private static void BuildPhantomShiftTlsCore(
            byte[] origBuf, int origLen, in ParsedPacket pkt,
            bool isContinuation, int[] preScannedSniAbs, string preScannedSniHost,
            List<DesyncPacketAction> actions, ThreadBufferPool pool,
            bool suppressContinuationFakes, bool jitterMid, bool omitFakes,
            byte measuredHops, bool isLocalIspGgc, bool isEuGgc)
        {
            int payloadOff = pkt.PayloadOffset;
            int payloadLen = pkt.PayloadLength;
            int minPayload = isContinuation ? 1 : 5;
            if (payloadLen < minPayload || origBuf == null || payloadOff + payloadLen > origLen) return;

            int[] sni = preScannedSniAbs;
            if (sni == null && preScannedSniHost == null)
            {
                if (!isContinuation)
                {
                    sni = TlsDpiSplitter.FindTlsSniSpan(origBuf, payloadOff, payloadLen);
                }
                else
                {
                    string tmpHost;
                    sni = FindSniSpanInContinuation(origBuf, payloadOff, payloadLen, out tmpHost);
                }
            }

            int sniStartRel = -1;
            int sniEndRel = -1;
            if (sni != null && sni[1] > sni[0])
            {
                int rs = sni[0] - payloadOff;
                int re = sni[1] - payloadOff;
                if (rs >= 0 && re <= payloadLen && re > rs)
                {
                    sniStartRel = rs;
                    sniEndRel = re;
                }
            }

            int maxSegPayload = Math.Min(MaxTcpSegmentPayload, EffectiveMaxTcpPayload);
            bool canMd5 = pkt.L4HeaderLength <= 40;
            // Safeguard #1: Account for +20B TCP Option 19 header so MD5 decoys never exceed MTU!
            int decoyMaxPayload = canMd5 ? Math.Max(64, maxSegPayload - 20) : maxSegPayload;
            byte ackPshFlags = (byte)(TcpFlagAck | TcpFlagPsh);
            bool emitFakes = !omitFakes && !(isContinuation && suppressContinuationFakes);
            bool hasSniInSeg = sniStartRel >= 0 && sniEndRel > sniStartRel;
            int decoyTargetLen = Math.Min(decoyMaxPayload, Math.Max(224, sniEndRel > 0 ? sniEndRel + 16 : 224));
            int ipId = NextPhantomIpIdStep();

            // NetPulse V5.1 Phantom-Shift V5.1 Unified L4 Core:
            // Universal TCP-MD5 (Option 19, preserving TSopt, valid TCP checksum, exact pkt.TcpAck, full pkt.Ttl) opaque decoys
            // (falling back to D4_FUT future BadAck ONLY when pkt.L4HeaderLength > 40 so Option 19 won't fit in 60B header).
            // ZERO D2_PAST BadAck, ZERO NoAck, ZERO URG, ZERO BadSum, ZERO BadSeq+PAWS, ZERO max.ru FakeTLS on TCP, ZERO HTTP-in-443.
            if (emitFakes)
            {
                if (!isContinuation)
                {
                    // Decoy #1: Lead opaque TCP-MD5 decoy at pkt.TcpSeq
                    uint leadAck = canMd5 ? pkt.TcpAck : unchecked(pkt.TcpAck + NextV5FutureBadAckDelta());
                    byte[] fakeLead = PolymorphicStealthCodec.BuildPolymorphicOpaqueNonTlsPadding(
                        decoyMaxPayload, JitterDecoyLength(decoyTargetLen, decoyMaxPayload));
                    actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeLead, 0, fakeLead.Length,
                        pkt.TcpSeq, leadAck, ackPshFlags, pkt.Ttl, canMd5, ipId, false, true, pool));
                    ipId += NextPhantomIpIdStep();

                    // Local ISP-GGC TCP fallback: 1x AutoTTL(measuredHops - 2) opaque lead decoy with Option 19 TCP-MD5
                    // (belt-and-suspenders: expires before local GGC AND safely dropped on asymmetric routes!)
                    if (isLocalIspGgc && !isEuGgc && measuredHops >= 6 && measuredHops <= 14)
                    {
                        byte localTtl = (byte)(measuredHops - 2);
                        int localLen = Math.Min(decoyMaxPayload, Math.Max(224, sniEndRel > 0 ? sniEndRel + 16 : 224));
                        uint localAck = canMd5 ? pkt.TcpAck : unchecked(pkt.TcpAck + NextV5FutureBadAckDelta());
                        byte[] fakeLocal = PolymorphicStealthCodec.BuildPolymorphicOpaqueNonTlsPadding(
                            decoyMaxPayload, JitterDecoyLength(localLen, decoyMaxPayload));
                        actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeLocal, 0, fakeLocal.Length,
                            pkt.TcpSeq, localAck, ackPshFlags, localTtl, canMd5, ipId, false, true, pool));
                        ipId += NextPhantomIpIdStep();
                    }
                    // Google-ASN EU-GGC TCP: 1x Google-SNI FakeTLS decoy with Option 19 TCP-MD5 + full TTL (NEVER max.ru!);
                    // falls back to AutoTTL(clamp(measuredHops - 4, 8, 11)) only when TCP header lacks space for Option 19.
                    else if (isEuGgc && measuredHops >= 13)
                    {
                        byte euTtl = canMd5 ? pkt.Ttl : (byte)Math.Max(8, Math.Min(11, measuredHops - 4));
                        uint euAck = canMd5 ? pkt.TcpAck : unchecked(pkt.TcpAck + NextV5FutureBadAckDelta());
                        byte[] fakeGoogleTls = PolymorphicStealthCodec.BuildPolymorphicTlsClientHello("www.google.com");
                        int fakeGoogleLen = Math.Min(fakeGoogleTls.Length, decoyMaxPayload);
                        actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeGoogleTls, 0, fakeGoogleLen,
                            pkt.TcpSeq, euAck, ackPshFlags, euTtl, canMd5, ipId, false, true, pool));
                        ipId += NextPhantomIpIdStep();
                    }

                    // Preemptive PQ Continuation TCP-MD5 decoys at Seg 2 / Seg 3 offsets (upward-only jitter)
                    if (payloadLen >= 11 &&
                        origBuf[payloadOff] == 0x16 && origBuf[payloadOff + 1] == 0x03 && origBuf[payloadOff + 5] == 0x01)
                    {
                        int announcedRecLen = ((origBuf[payloadOff + 3] & 0xFF) << 8) | (origBuf[payloadOff + 4] & 0xFF);
                        int totalAnnounced = 5 + announcedRecLen;
                        if (announcedRecLen <= 16384 && totalAnnounced > payloadLen)
                        {
                            uint contSeq = unchecked(pkt.TcpSeq + (uint)payloadLen);
                            int remAfter1 = totalAnnounced - payloadLen;
                            int contLen = Math.Min(decoyMaxPayload, Math.Max(64, remAfter1));
                            uint cont1Ack = canMd5 ? pkt.TcpAck : unchecked(pkt.TcpAck + NextV5FutureBadAckDelta());
                            byte[] fakeCont1 = PolymorphicStealthCodec.BuildPolymorphicOpaqueNonTlsPadding(
                                decoyMaxPayload, JitterDecoyLength(contLen, decoyMaxPayload, upwardOnly: true));
                            actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeCont1, 0, fakeCont1.Length,
                                contSeq, cont1Ack, ackPshFlags, pkt.Ttl, canMd5, ipId, false, true, pool));
                            ipId += NextPhantomIpIdStep();

                            int remAfter2 = remAfter1 - payloadLen;
                            if (remAfter2 > 0)
                            {
                                uint cont2Seq = unchecked(contSeq + (uint)payloadLen);
                                int cont2Len = Math.Min(decoyMaxPayload, Math.Max(64, remAfter2));
                                uint cont2Ack = canMd5 ? pkt.TcpAck : unchecked(pkt.TcpAck + NextV5FutureBadAckDelta());
                                byte[] fakeCont2 = PolymorphicStealthCodec.BuildPolymorphicOpaqueNonTlsPadding(
                                    decoyMaxPayload, JitterDecoyLength(cont2Len, decoyMaxPayload, upwardOnly: true));
                                actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeCont2, 0, fakeCont2.Length,
                                    cont2Seq, cont2Ack, ackPshFlags, pkt.Ttl, canMd5, ipId, false, true, pool));
                                ipId += NextPhantomIpIdStep();
                            }
                        }
                    }
                }
                else
                {
                    // PQ Continuation TCP-MD5 decoy at pkt.TcpSeq (when not suppressed by Seg 1 preemptive span)
                    int contTargetLen = Math.Min(decoyMaxPayload, Math.Max(64, payloadLen));
                    uint contAck = canMd5 ? pkt.TcpAck : unchecked(pkt.TcpAck + NextV5FutureBadAckDelta());
                    byte[] fakeCont = PolymorphicStealthCodec.BuildPolymorphicOpaqueNonTlsPadding(
                        decoyMaxPayload, JitterDecoyLength(contTargetLen, decoyMaxPayload, upwardOnly: true));
                    actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeCont, 0, fakeCont.Length,
                        pkt.TcpSeq, contAck, ackPshFlags, pkt.Ttl, canMd5, ipId, false, true, pool));
                    ipId += NextPhantomIpIdStep();
                }
            }

            // Real Payload: Interleaved 3-Window Dual-Label MTU-Safe Micro-Disorder
            // Guarantees: URG=0, UrgPtr=0, valid checksum, maxConsecutiveDupAck <= 1, PSH strictly on last-emitted real segment, total actions <= 32.
            int firstRealActionIdx = actions.Count;
            if (!isContinuation)
            {
                if (payloadLen <= 5)
                {
                    EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, 1, payloadLen - 1, ref ipId, actions, pool);
                    EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, 0, 1, ref ipId, actions, pool);
                }
                else
                {
                    // Window 1: [1..5] (1 DupACK) -> [0..1] (fills [0..5], resets DupACK=0)
                    EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, 1, 4, ref ipId, actions, pool);
                    EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, 0, 1, ref ipId, actions, pool);

                    if (payloadLen == 6)
                    {
                        EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, 5, 1, ref ipId, actions, pool);
                    }
                    else
                    {
                        int cutSub, cutSld;
                        bool hasDualCut;
                        ComputeDualLabelSniCuts(origBuf, payloadOff, payloadLen, sni, 6, jitterMid, false,
                            out cutSub, out cutSld, out hasDualCut);

                        // Single-seg SLD-mask TCP-MD5 decoy covering SNI tail (both 3-label dual-cut and 2-label single-cut)
                        if (emitFakes && hasSniInSeg && actions.Count < 24)
                        {
                            int maskStart = hasDualCut ? cutSub : cutSld;
                            int maskBaseLen = Math.Min(decoyMaxPayload, Math.Max(64, sniEndRel - maskStart + 16));
                            int maskLen = JitterDecoyLength(maskBaseLen, decoyMaxPayload);
                            uint sldAck = canMd5 ? pkt.TcpAck : unchecked(pkt.TcpAck + NextV5FutureBadAckDelta());
                            byte[] fakeSldMask = PolymorphicStealthCodec.BuildPolymorphicOpaqueNonTlsPadding(decoyMaxPayload, maskLen);
                            actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeSldMask, 0, fakeSldMask.Length,
                                unchecked(pkt.TcpSeq + (uint)maskStart), sldAck, ackPshFlags, pkt.Ttl, canMd5, ipId, false, true, pool));
                            ipId += NextPhantomIpIdStep();
                        }

                        if (hasDualCut)
                        {
                            // Window 2a: [cutSub..midEnd] (1 DupACK) -> [5..cutSub] in-order (fills [5..midEnd], DupACK=0) -> [midEnd..cutSld]
                            int midEnd = Math.Min(cutSld, cutSub + maxSegPayload);
                            EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, cutSub, midEnd - cutSub, ref ipId, actions, pool);
                            EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, 5, cutSub, maxSegPayload, ref ipId, actions, pool);
                            EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, midEnd, cutSld, maxSegPayload, ref ipId, actions, pool);

                            // Window 2b: [cutSld+2..tailEnd] (1 DupACK) -> [cutSld..cutSld+2] (fills [cutSld..tailEnd], DupACK=0) -> [tailEnd..payloadLen]
                            if (payloadLen - cutSld >= 3)
                            {
                                int tailStart = cutSld + 2;
                                int tailEnd = Math.Min(payloadLen, tailStart + maxSegPayload);
                                EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, tailStart, tailEnd - tailStart, ref ipId, actions, pool);
                                EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, cutSld, 2, ref ipId, actions, pool);
                                EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, tailEnd, payloadLen, maxSegPayload, ref ipId, actions, pool);
                            }
                            else
                            {
                                EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, cutSld, payloadLen, maxSegPayload, ref ipId, actions, pool);
                            }
                        }
                        else
                        {
                            int tailEnd = Math.Min(payloadLen, cutSld + maxSegPayload);
                            EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, cutSld, tailEnd - cutSld, ref ipId, actions, pool);
                            EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, 5, cutSld, maxSegPayload, ref ipId, actions, pool);
                            EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, tailEnd, payloadLen, maxSegPayload, ref ipId, actions, pool);
                        }
                    }
                }
            }
            else
            {
                if (payloadLen <= 1)
                {
                    EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, 0, payloadLen, ref ipId, actions, pool);
                }
                else
                {
                    int cutSub, cutSld;
                    bool hasDualCut;
                    ComputeDualLabelSniCuts(origBuf, payloadOff, payloadLen, sni, 1, jitterMid, true,
                        out cutSub, out cutSld, out hasDualCut);

                    // ALWAYS emit SLD-mask TCP-MD5 decoy on Seg 2/3 when SNI is present (even if suppressContinuationFakes == true!)
                    if (!omitFakes && hasSniInSeg && actions.Count < 24)
                    {
                        int maskStart = hasDualCut ? cutSub : cutSld;
                        int maskBaseLen = Math.Min(decoyMaxPayload, Math.Max(64, sniEndRel - maskStart + 16));
                        int maskLen = JitterDecoyLength(maskBaseLen, decoyMaxPayload);
                        uint sldAck = canMd5 ? pkt.TcpAck : unchecked(pkt.TcpAck + NextV5FutureBadAckDelta());
                        byte[] fakeSldMask = PolymorphicStealthCodec.BuildPolymorphicOpaqueNonTlsPadding(decoyMaxPayload, maskLen);
                        actions.Add(BuildTcpSegmentAction(origBuf, pkt, fakeSldMask, 0, fakeSldMask.Length,
                            unchecked(pkt.TcpSeq + (uint)maskStart), sldAck, ackPshFlags, pkt.Ttl, canMd5, ipId, false, true, pool));
                        ipId += NextPhantomIpIdStep();
                    }

                    if (hasDualCut)
                    {
                        int midEnd = Math.Min(cutSld, cutSub + maxSegPayload);
                        EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, cutSub, midEnd - cutSub, ref ipId, actions, pool);
                        EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, 0, cutSub, maxSegPayload, ref ipId, actions, pool);
                        EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, midEnd, cutSld, maxSegPayload, ref ipId, actions, pool);

                        if (payloadLen - cutSld >= 3)
                        {
                            int tailStart = cutSld + 2;
                            int tailEnd = Math.Min(payloadLen, tailStart + maxSegPayload);
                            EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, tailStart, tailEnd - tailStart, ref ipId, actions, pool);
                            EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, cutSld, 2, ref ipId, actions, pool);
                            EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, tailEnd, payloadLen, maxSegPayload, ref ipId, actions, pool);
                        }
                        else
                        {
                            EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, cutSld, payloadLen, maxSegPayload, ref ipId, actions, pool);
                        }
                    }
                    else
                    {
                        int tailEnd = Math.Min(payloadLen, cutSld + maxSegPayload);
                        EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, cutSld, tailEnd - cutSld, ref ipId, actions, pool);
                        EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, 0, cutSld, maxSegPayload, ref ipId, actions, pool);
                        EmitPhantomShiftRealRangeInOrder(origBuf, pkt, payloadOff, payloadLen, tailEnd, payloadLen, maxSegPayload, ref ipId, actions, pool);
                    }
                }
            }

            // Preserve TcpFlagPsh strictly on the last-emitted real segment (closing the window without delayed-ACK stall)
            if ((pkt.TcpFlags & TcpFlagPsh) != 0)
            {
                for (int i = actions.Count - 1; i >= firstRealActionIdx; i--)
                {
                    DesyncPacketAction lastReal = actions[i];
                    if (lastReal != null && !lastReal.IsFake && lastReal.PacketBytes != null &&
                        lastReal.L4Offset + 14 <= lastReal.PacketLength)
                    {
                        lastReal.PacketBytes[lastReal.L4Offset + 13] |= TcpFlagPsh;
                        UpdateChecksums(lastReal.PacketBytes, lastReal.PacketLength);
                        break;
                    }
                }
            }
        }

        private static void EmitPhantomShiftRealSegment(
            byte[] origBuf, in ParsedPacket pkt, int payloadOff, int payloadLen,
            int segStart, int take, ref int ipId, List<DesyncPacketAction> actions, ThreadBufferPool pool)
        {
            if (take <= 0) return;
            // Clear PSH & URG on all segments initially; BuildPhantomShiftTlsCore sets PSH strictly on the last-emitted real segment.
            byte segFlags = (byte)((pkt.TcpFlags & ~(TcpFlagPsh | TcpFlagUrg)) | TcpFlagAck);
            uint segSeq = unchecked(pkt.TcpSeq + (uint)segStart);
            int ipHdrLen = pkt.IpHdrLength;
            int tcpHdrLen = pkt.L4HeaderLength;
            int totalLen = ipHdrLen + tcpHdrLen + take;
            byte[] outPkt = pool != null ? pool.AcquirePacketBuffer(totalLen) : new byte[totalLen];
            WriteTcpSegmentInto(origBuf, pkt, origBuf, payloadOff + segStart, take,
                segSeq, pkt.TcpAck, segFlags, pkt.Ttl, false, ipId, outPkt);
            ipId += NextPhantomIpIdStep();
            WriteUInt16Be(outPkt, ipHdrLen + 18, 0);
            UpdateChecksums(outPkt, totalLen);
            if (pool != null)
            {
                actions.Add(pool.AcquireAction(outPkt, totalLen, ipHdrLen, false, false));
            }
            else
            {
                actions.Add(new DesyncPacketAction
                {
                    PacketBytes = outPkt,
                    PacketLength = totalLen,
                    L4Offset = ipHdrLen,
                    BadTcpChecksum = false,
                    IsFake = false
                });
            }
        }

        private static void EmitPhantomShiftRealRangeInOrder(
            byte[] origBuf, in ParsedPacket pkt, int payloadOff, int payloadLen,
            int rangeStart, int rangeEnd, int maxSegPayload,
            ref int ipId, List<DesyncPacketAction> actions, ThreadBufferPool pool)
        {
            int pos = rangeStart;
            while (pos < rangeEnd)
            {
                int take = Math.Min(maxSegPayload, rangeEnd - pos);
                EmitPhantomShiftRealSegment(origBuf, pkt, payloadOff, payloadLen, pos, take, ref ipId, actions, pool);
                pos += take;
            }
        }

        private static DesyncPacketAction BuildTcpSegmentAction(
            byte[] origBuf, in ParsedPacket pkt,
            byte[] payload, int payloadOffset, int payloadLen,
            uint seq, uint ack, byte flags, byte ttl, bool addMd5SigOption, int ipIdDelta,
            bool corruptTcpChecksum, bool isFake, ThreadBufferPool pool, int tcpTsDelta = 0)
        {
            int ipHdrLen = pkt.IpHdrLength;
            int tcpHdrLen = pkt.L4HeaderLength;
            bool canAddMd5 = addMd5SigOption && (tcpHdrLen <= 40);
            int newTcpHdrLen = canAddMd5 ? tcpHdrLen + 20 : tcpHdrLen;
            int totalLen = ipHdrLen + newTcpHdrLen + payloadLen;

            byte[] outPkt = pool != null ? pool.AcquirePacketBuffer(totalLen) : new byte[totalLen];
            WriteTcpSegmentInto(origBuf, pkt, payload, payloadOffset, payloadLen,
                seq, ack, flags, ttl, addMd5SigOption, ipIdDelta, outPkt);
            if (tcpTsDelta != 0 && tcpHdrLen > 20)
            {
                ApplyTcpTimestampDeltaIfPresent(outPkt, ipHdrLen, tcpHdrLen, tcpTsDelta);
            }
            UpdateChecksums(outPkt, totalLen);
            if (corruptTcpChecksum)
            {
                CorruptTcpChecksum(outPkt, ipHdrLen);
            }

            if (pool != null)
            {
                return pool.AcquireAction(outPkt, totalLen, ipHdrLen, corruptTcpChecksum, isFake);
            }
            return new DesyncPacketAction
            {
                PacketBytes = outPkt,
                PacketLength = totalLen,
                L4Offset = ipHdrLen,
                BadTcpChecksum = corruptTcpChecksum,
                IsFake = isFake
            };
        }

        private static DesyncPacketAction BuildTcpSegmentActionWithHostMangle(
            byte[] origBuf, in ParsedPacket pkt,
            byte[] payload, int payloadOffset, int payloadLen,
            int chunkRelOffset, int hostHeaderRelOff, byte[] hostCaseBytes,
            uint seq, uint ack, byte flags, byte ttl, int ipIdDelta, ThreadBufferPool pool)
        {
            int ipHdrLen = pkt.IpHdrLength;
            int tcpHdrLen = pkt.L4HeaderLength;
            int totalLen = ipHdrLen + tcpHdrLen + payloadLen;

            byte[] outPkt = pool != null ? pool.AcquirePacketBuffer(totalLen) : new byte[totalLen];
            WriteTcpSegmentInto(origBuf, pkt, payload, payloadOffset, payloadLen,
                seq, ack, flags, ttl, false, ipIdDelta, outPkt);

            if (hostHeaderRelOff >= 0 && hostCaseBytes != null && hostCaseBytes.Length >= 4)
            {
                int l4Payload = ipHdrLen + tcpHdrLen;
                for (int k = 0; k < 4; k++)
                {
                    int relIdx = hostHeaderRelOff + 1 + k;
                    if (relIdx >= chunkRelOffset && relIdx < chunkRelOffset + payloadLen)
                    {
                        outPkt[l4Payload + (relIdx - chunkRelOffset)] = hostCaseBytes[k];
                    }
                }
            }

            UpdateChecksums(outPkt, totalLen);
            if (pool != null)
            {
                return pool.AcquireAction(outPkt, totalLen, ipHdrLen, false, false);
            }
            return new DesyncPacketAction
            {
                PacketBytes = outPkt,
                PacketLength = totalLen,
                L4Offset = ipHdrLen,
                BadTcpChecksum = false,
                IsFake = false
            };
        }

        private static int WriteTcpSegmentInto(
            byte[] origBuf, in ParsedPacket pkt,
            byte[] payload, int payloadOffset, int payloadLen,
            uint seq, uint ack, byte flags, byte ttl, bool addMd5SigOption, int ipIdDelta, byte[] outPkt)
        {
            int ipHdrLen = pkt.IpHdrLength;
            int tcpHdrLen = pkt.L4HeaderLength;
            bool canAddMd5 = addMd5SigOption && (tcpHdrLen <= 40);
            int newTcpHdrLen = canAddMd5 ? tcpHdrLen + 20 : tcpHdrLen;
            int totalLen = ipHdrLen + newTcpHdrLen + payloadLen;

            Buffer.BlockCopy(origBuf, 0, outPkt, 0, ipHdrLen);
            Buffer.BlockCopy(origBuf, pkt.L4Offset, outPkt, ipHdrLen, tcpHdrLen);

            if (canAddMd5)
            {
                // Ensure any trailing EOL (0x00) padding in original TCP options is converted to NOP (0x01)
                // so RFC 793 / RFC 2385 parsers always reach the appended Option 19 MD5 signature.
                if (tcpHdrLen > 20)
                {
                    int cur = ipHdrLen + 20;
                    int optEnd = ipHdrLen + tcpHdrLen;
                    while (cur < optEnd)
                    {
                        byte kind = outPkt[cur];
                        if (kind == 0)
                        {
                            for (int p = cur; p < optEnd; p++) outPkt[p] = 1;
                            break;
                        }
                        if (kind == 1)
                        {
                            cur++;
                            continue;
                        }
                        if (cur + 1 >= optEnd) break;
                        int olen = outPkt[cur + 1];
                        if (olen < 2 || cur + olen > optEnd) break;
                        cur += olen;
                    }
                }
                int optOff = ipHdrLen + tcpHdrLen;
                outPkt[optOff] = 19;     // TCP MD5 Signature option
                outPkt[optOff + 1] = 18; // Length = 18
                PolymorphicStealthCodec.FillRandomBytes(outPkt, optOff + 2, 16);
                outPkt[optOff + 18] = 1; // NOP
                outPkt[optOff + 19] = 1; // NOP
            }

            if (payloadLen > 0 && payload != null)
            {
                Buffer.BlockCopy(payload, payloadOffset, outPkt, ipHdrLen + newTcpHdrLen, payloadLen);
            }

            if (!pkt.IsIPv6)
            {
                WriteUInt16Be(outPkt, 2, (ushort)totalLen);
                ushort origId = ParsedPacket.ReadUInt16Be(outPkt, 4);
                WriteUInt16Be(outPkt, 4, (ushort)(origId + ipIdDelta));
                outPkt[8] = ttl;
                outPkt[10] = 0; outPkt[11] = 0;
            }
            else
            {
                int ipv6PayloadLen = (ipHdrLen - 40) + newTcpHdrLen + payloadLen;
                WriteUInt16Be(outPkt, 4, (ushort)ipv6PayloadLen);
                outPkt[7] = ttl;
            }

            int l4 = ipHdrLen;
            WriteUInt32Be(outPkt, l4 + 4, seq);
            WriteUInt32Be(outPkt, l4 + 8, ack);
            outPkt[l4 + 12] = (byte)(((newTcpHdrLen / 4) << 4) | (outPkt[l4 + 12] & 0x0F));
            outPkt[l4 + 13] = flags;
            outPkt[l4 + 16] = 0; outPkt[l4 + 17] = 0;
            outPkt[l4 + 18] = 0; outPkt[l4 + 19] = 0;
            return totalLen;
        }

        private static void ApplyTcpTimestampDeltaIfPresent(byte[] pkt, int ipHdrLen, int origTcpHdrLen, int tsDelta)
        {
            int optStart = ipHdrLen + 20;
            int optEnd = ipHdrLen + origTcpHdrLen;
            if (pkt == null || optEnd > pkt.Length || optStart >= optEnd) return;

            int i = optStart;
            while (i < optEnd)
            {
                byte kind = pkt[i];
                if (kind == 0) break; // EOL
                if (kind == 1)        // NOP
                {
                    i++;
                    continue;
                }
                if (i + 1 >= optEnd) break;
                int optLen = pkt[i + 1];
                if (optLen < 2 || i + optLen > optEnd) break;
                if (kind == 8 && optLen == 10)
                {
                    uint tsVal = unchecked((uint)(((pkt[i + 2] & 0xFF) << 24) |
                                                  ((pkt[i + 3] & 0xFF) << 16) |
                                                  ((pkt[i + 4] & 0xFF) << 8) |
                                                   (pkt[i + 5] & 0xFF)));
                    uint shifted = unchecked((uint)((long)tsVal + tsDelta));
                    WriteUInt32Be(pkt, i + 2, shifted);
                    break;
                }
                i += optLen;
            }
        }

        public static byte[] BuildTcpSegmentFromOriginal(
            byte[] origBuf, in ParsedPacket pkt,
            byte[] payload, int payloadOffset, int payloadLen,
            uint seq, uint ack, byte flags, byte ttl, bool addMd5SigOption, int ipIdDelta)
        {
            int ipHdrLen = pkt.IpHdrLength;
            int tcpHdrLen = pkt.L4HeaderLength;
            bool canAddMd5 = addMd5SigOption && (tcpHdrLen <= 40);
            int newTcpHdrLen = canAddMd5 ? tcpHdrLen + 20 : tcpHdrLen;
            int totalLen = ipHdrLen + newTcpHdrLen + payloadLen;

            byte[] outPkt = new byte[totalLen];
            WriteTcpSegmentInto(origBuf, pkt, payload, payloadOffset, payloadLen,
                seq, ack, flags, ttl, addMd5SigOption, ipIdDelta, outPkt);
            UpdateChecksums(outPkt, totalLen);
            return outPkt;
        }

        public static byte[] BuildUdpPacketFromOriginal(
            byte[] origBuf, in ParsedPacket pkt, byte[] newPayload, byte ttl, int ipIdDelta)
        {
            return BuildUdpPacketFromOriginal(origBuf, pkt, newPayload, ttl, ipIdDelta, false);
        }

        public static byte[] BuildUdpPacketFromOriginal(
            byte[] origBuf, in ParsedPacket pkt, byte[] newPayload, byte ttl, int ipIdDelta, bool corruptUdpChecksum)
        {
            int totalLen = pkt.IpHdrLength + 8 + newPayload.Length;
            byte[] outPkt = new byte[totalLen];
            BuildUdpPacketFromOriginalInto(origBuf, pkt, newPayload, newPayload.Length, ttl, ipIdDelta, outPkt, corruptUdpChecksum);
            return outPkt;
        }

        internal static int BuildUdpPacketFromOriginalInto(
            byte[] origBuf, in ParsedPacket pkt, byte[] newPayload, int newPayloadLen, byte ttl, int ipIdDelta, byte[] outPkt)
        {
            return BuildUdpPacketFromOriginalInto(origBuf, pkt, newPayload, newPayloadLen, ttl, ipIdDelta, outPkt, false);
        }

        internal static int BuildUdpPacketFromOriginalInto(
            byte[] origBuf, in ParsedPacket pkt, byte[] newPayload, int newPayloadLen, byte ttl, int ipIdDelta, byte[] outPkt, bool corruptUdpChecksum)
        {
            int ipHdrLen = pkt.IpHdrLength;
            int udpLen = 8 + newPayloadLen;
            int totalLen = ipHdrLen + udpLen;
            if (outPkt == null || outPkt.Length < totalLen) return 0;

            Buffer.BlockCopy(origBuf, 0, outPkt, 0, ipHdrLen);
            Buffer.BlockCopy(origBuf, pkt.L4Offset, outPkt, ipHdrLen, 8);
            Buffer.BlockCopy(newPayload, 0, outPkt, ipHdrLen + 8, newPayloadLen);

            if (!pkt.IsIPv6)
            {
                WriteUInt16Be(outPkt, 2, (ushort)totalLen);
                ushort origId = ParsedPacket.ReadUInt16Be(outPkt, 4);
                WriteUInt16Be(outPkt, 4, (ushort)(origId + ipIdDelta));
                outPkt[8] = ttl;
                outPkt[10] = 0; outPkt[11] = 0;
            }
            else
            {
                int ipv6PayloadLen = (ipHdrLen - 40) + udpLen;
                WriteUInt16Be(outPkt, 4, (ushort)ipv6PayloadLen);
                outPkt[7] = ttl;
            }

            WriteUInt16Be(outPkt, ipHdrLen + 4, (ushort)udpLen);
            outPkt[ipHdrLen + 6] = 0; outPkt[ipHdrLen + 7] = 0;

            UpdateChecksums(outPkt, totalLen);
            if (corruptUdpChecksum)
            {
                ushort origHi = outPkt[ipHdrLen + 6];
                ushort origLo = outPkt[ipHdrLen + 7];
                ushort mask = PolymorphicStealthCodec.NextNonZeroChecksumMask();
                outPkt[ipHdrLen + 6] ^= (byte)(mask >> 8);
                outPkt[ipHdrLen + 7] ^= (byte)(mask & 0xFF);
                if (outPkt[ipHdrLen + 6] == 0 && outPkt[ipHdrLen + 7] == 0)
                {
                    outPkt[ipHdrLen + 6] ^= 0x55;
                    if (outPkt[ipHdrLen + 6] == origHi && outPkt[ipHdrLen + 7] == origLo)
                    {
                        outPkt[ipHdrLen + 7] ^= 0xAA;
                    }
                }
            }
            return totalLen;
        }

        /// <summary>
        /// Parses an RFC 1035 DNS UDP query payload, extracting Transaction ID, QNAME, QTYPE, and QCLASS.
        /// </summary>
        public static bool TryParseDnsQuery(byte[] buf, int offset, int len,
            out ushort txId, out string qname, out ushort qtype, out ushort qclass)
        {
            ushort flags;
            return TryParseDnsQuestionCore(buf, offset, len, true, out txId, out flags, out qname, out qtype, out qclass);
        }

        /// <summary>
        /// Parses an RFC 1035 DNS UDP response header and Question #1, extracting Transaction ID, RCODE, QNAME, and QTYPE.
        /// </summary>
        public static bool TryInspectDnsReplyHeader(byte[] buf, int offset, int len,
            out ushort txId, out int rcode, out string qname, out ushort qtype)
        {
            ushort flags, qclass;
            if (!TryParseDnsQuestionCore(buf, offset, len, false, out txId, out flags, out qname, out qtype, out qclass) ||
                qclass != 1)
            {
                rcode = -1;
                return false;
            }
            rcode = flags & 0x0F;
            return true;
        }

        /// <summary>
        /// Parses an RFC 1035 DNS response header and Question #1 with full section counts and TC flag.
        /// </summary>
        public static bool TryInspectDnsReplyHeaderEx(byte[] buf, int offset, int len,
            out ushort txId, out ushort flags, out int rcode, out bool truncated,
            out ushort anCount, out ushort nsCount, out ushort arCount,
            out string qname, out ushort qtype, out ushort qclass)
        {
            txId = 0;
            flags = 0;
            rcode = -1;
            truncated = false;
            anCount = 0;
            nsCount = 0;
            arCount = 0;
            qname = null;
            qtype = 0;
            qclass = 0;

            if (!TryParseDnsQuestionCore(buf, offset, len, false, out txId, out flags, out qname, out qtype, out qclass))
                return false;

            rcode = flags & 0x0F;
            truncated = (flags & 0x0200) != 0;
            anCount = ParsedPacket.ReadUInt16Be(buf, offset + 6);
            nsCount = ParsedPacket.ReadUInt16Be(buf, offset + 8);
            arCount = ParsedPacket.ReadUInt16Be(buf, offset + 10);
            return true;
        }

        /// <summary>
        /// Identifies bare NSDI/ISP forged NXDOMAIN replies (RCODE==3, NSCOUNT==0, QCLASS==IN) — covering both
        /// pure ANCOUNT==0 bare NXDOMAIN and CNAME-followed-by-bare-NXDOMAIN (e.g. connect.facebook.net returning
        /// RCODE==3, ANCOUNT>=1 CNAME, NSCOUNT==0, zero A/AAAA records).
        /// Intentionally ignores ARCOUNT so EDNS0 OPT-echoed forged NXDOMAIN (ARCOUNT==1) is caught identically
        /// while genuine authoritative NXDOMAIN replies carrying an RFC 2308 SOA (NSCOUNT&gt;=1) return false.
        /// </summary>
        public static bool IsBareFakeNxDomainReply(byte[] buf, int offset, int len,
            out ushort txId, out string qname, out ushort qtype)
        {
            ushort flags, anCount, nsCount, arCount, qclass;
            int rcode;
            bool truncated;
            if (!TryInspectDnsReplyHeaderEx(buf, offset, len,
                out txId, out flags, out rcode, out truncated,
                out anCount, out nsCount, out arCount,
                out qname, out qtype, out qclass))
            {
                return false;
            }
            if (rcode != 3 || nsCount != 0 || qclass != 1)
                return false;
            if (anCount == 0)
                return true;
            if (truncated || anCount > 64)
                return false;

            // Verify AN section contains zero A (type=1, rdlen=4) and zero AAAA (type=28, rdlen=16) IN records
            int pos = offset + 12;
            int end = offset + len;
            ushort qdCount = ParsedPacket.ReadUInt16Be(buf, offset + 4);
            if (qdCount == 0 || qdCount > 8) return false;
            for (int q = 0; q < qdCount; q++)
            {
                if (!SkipDnsWireNameBounded(buf, offset, end, ref pos) || pos + 4 > end)
                    return false;
                pos += 4;
            }
            for (int a = 0; a < anCount; a++)
            {
                if (!SkipDnsWireNameBounded(buf, offset, end, ref pos) || pos + 10 > end)
                    return false;
                ushort rtype = ParsedPacket.ReadUInt16Be(buf, pos);
                ushort rclass = ParsedPacket.ReadUInt16Be(buf, pos + 2);
                ushort rdlen = ParsedPacket.ReadUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > end) return false;
                if (rclass == 1 && ((rtype == 1 && rdlen == 4) || (rtype == 28 && rdlen == 16)))
                    return false;
                pos += rdlen;
            }
            return true;
        }

        /// <summary>
        /// Safe bounded RFC 1035 DNS reply inspector: returns true iff the reply is a valid non-truncated
        /// NOERROR (RCODE == 0) response containing ZERO matching IN-class address records (A: type==1, rdlen==4;
        /// AAAA: type==28, rdlen==16) in its Answer section — covering both ANCOUNT == 0 + SOA and dangling
        /// CNAME-only chains (e.g. tr.rbxcdn.com -> CNAME trns1.rbxcdn.com + SOA), while returning false for
        /// valid CNAME+A answers, errors, truncated replies, or malformed/cyclic 0xC0 compression pointers.
        /// </summary>
        public static bool HasNoMatchingAddressRecordsInDnsReply(byte[] buf, int offset, int len, ushort expectedQtype)
        {
            if (buf == null || offset < 0 || len < 12 || offset + len > buf.Length) return false;
            if (expectedQtype != 1 && expectedQtype != 28) return false;

            ushort flags = ParsedPacket.ReadUInt16Be(buf, offset + 2);
            if ((flags & 0x8000) == 0) return false; // Must be response (QR=1)
            if ((flags & 0x0200) != 0) return false; // Ignore truncated replies (TC=1)
            if ((flags & 0x0F) != 0) return false;   // Must be NOERROR (RCODE=0)

            ushort qdCount = ParsedPacket.ReadUInt16Be(buf, offset + 4);
            ushort anCount = ParsedPacket.ReadUInt16Be(buf, offset + 6);
            if (qdCount == 0 || qdCount > 8 || anCount > 64) return false;

            int pos = offset + 12;
            int end = offset + len;
            for (int q = 0; q < qdCount; q++)
            {
                if (!SkipDnsWireNameBounded(buf, offset, end, ref pos) || pos + 4 > end)
                    return false;
                pos += 4; // QTYPE + QCLASS
            }

            if (anCount == 0) return true;

            int expectedRdLen = (expectedQtype == 1) ? 4 : 16;
            for (int a = 0; a < anCount; a++)
            {
                if (!SkipDnsWireNameBounded(buf, offset, end, ref pos) || pos + 10 > end)
                    return false;
                ushort rtype = ParsedPacket.ReadUInt16Be(buf, pos);
                ushort rclass = ParsedPacket.ReadUInt16Be(buf, pos + 2);
                ushort rdlen = ParsedPacket.ReadUInt16Be(buf, pos + 8);
                pos += 10;
                if (pos + rdlen > end) return false;
                if (rclass == 1 && rtype == expectedQtype && rdlen == expectedRdLen)
                    return false; // Valid matching A/AAAA record present!
                pos += rdlen;
            }

            return true;
        }

        private static bool SkipDnsWireNameBounded(byte[] buf, int msgStart, int msgEnd, ref int pos)
        {
            if (pos < msgStart + 12 || pos >= msgEnd) return false;
            int cur = pos;
            int endAfterName = -1;
            int minPtrTarget = msgEnd;
            int jumps = 0;
            int labels = 0;

            while (cur < msgEnd)
            {
                byte b = buf[cur];
                if (b == 0)
                {
                    if (endAfterName < 0) endAfterName = cur + 1;
                    pos = endAfterName;
                    return true;
                }

                int top = b & 0xC0;
                if (top == 0xC0)
                {
                    if (cur + 1 >= msgEnd) return false;
                    int ptr = ((b & 0x3F) << 8) | (buf[cur + 1] & 0xFF);
                    int target = msgStart + ptr;
                    if (ptr < 12 || target >= cur || target >= minPtrTarget) return false;
                    if (++jumps > 32) return false;
                    if (endAfterName < 0) endAfterName = cur + 2;
                    minPtrTarget = target;
                    cur = target;
                    continue;
                }

                if (top != 0) return false; // Reject reserved 0x40 / 0x80 label bits
                int labelLen = b;
                if (labelLen > 63 || cur + 1 + labelLen > msgEnd) return false;
                if (++labels > 128) return false;
                cur += 1 + labelLen;
            }

            return false;
        }

        private static bool TryParseDnsQuestionCore(byte[] buf, int offset, int len, bool expectQuery,
            out ushort txId, out ushort flags, out string qname, out ushort qtype, out ushort qclass)
        {
            txId = 0;
            flags = 0;
            qname = null;
            qtype = 0;
            qclass = 0;
            if (buf == null || len < 17 || offset < 0 || offset + len > buf.Length) return false;

            txId = ParsedPacket.ReadUInt16Be(buf, offset);
            flags = ParsedPacket.ReadUInt16Be(buf, offset + 2);
            bool isResponse = (flags & 0x8000) != 0;
            if (expectQuery ? isResponse : !isResponse) return false;
            ushort qdCount = ParsedPacket.ReadUInt16Be(buf, offset + 4);
            if (qdCount != 1) return false;

            int pos = offset + 12;
            int end = offset + len;
            var sb = new StringBuilder(64);
            while (pos < end)
            {
                int labelLen = buf[pos++] & 0xFF;
                if (labelLen == 0) break;
                if (labelLen > 63 || pos + labelLen > end) return false;
                if (sb.Length > 0) sb.Append('.');
                for (int i = 0; i < labelLen; i++)
                {
                    char ch = (char)buf[pos++];
                    sb.Append(char.ToLowerInvariant(ch));
                }
                if (sb.Length > 253) return false;
            }

            if (pos + 4 > end || sb.Length == 0) return false;
            qtype = ParsedPacket.ReadUInt16Be(buf, pos);
            qclass = ParsedPacket.ReadUInt16Be(buf, pos + 2);
            qname = sb.ToString();
            return true;
        }

        // Minimal RFC 2308 Authority SOA record (TTL=60s, MINIMUM=60s) for negative caching of stripped AAAA/HTTPS(65):
        // NAME=0xC00C (QNAME at offset 12), TYPE=SOA(6), CLASS=IN(1), TTL=60s, RDLENGTH=47 (12 + 15 + 20)
        private static readonly byte[] EmptyNoErrorAuthoritySoaRr = new byte[]
        {
            0xC0, 0x0C,             // NAME: compression pointer to QNAME at offset 12
            0x00, 0x06,             // TYPE: SOA (6)
            0x00, 0x01,             // CLASS: IN (1)
            0x00, 0x00, 0x00, 0x3C, // TTL: 60s
            0x00, 0x2F,             // RDLENGTH: 47 bytes
            // MNAME: ns.invalid. (12 bytes)
            0x02, (byte)'n', (byte)'s',
            0x07, (byte)'i', (byte)'n', (byte)'v', (byte)'a', (byte)'l', (byte)'i', (byte)'d',
            0x00,
            // RNAME: admin.invalid. (15 bytes)
            0x05, (byte)'a', (byte)'d', (byte)'m', (byte)'i', (byte)'n',
            0x07, (byte)'i', (byte)'n', (byte)'v', (byte)'a', (byte)'l', (byte)'i', (byte)'d',
            0x00,
            // SERIAL = 1, REFRESH = 60, RETRY = 60, EXPIRE = 300, MINIMUM = 60
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x00, 0x01, 0x2C,
            0x00, 0x00, 0x00, 0x3C
        };

        private static int FindDnsQuestionEndOffset(byte[] queryBuf, int offset, int len)
        {
            if (queryBuf == null || offset < 0 || len < 17 || offset + len > queryBuf.Length) return -1;
            int pos = offset + 12;
            int end = offset + len;
            while (pos < end)
            {
                int l = queryBuf[pos++] & 0xFF;
                if (l == 0) break;
                if (l > 63 || pos + l > end) return -1;
                pos += l;
            }
            if (pos + 4 > end) return -1;
            return pos + 4;
        }

        /// <summary>
        /// Builds an empty NOERROR DNS response (ANCOUNT=0, NSCOUNT=1 minimal RFC 2308 Authority SOA TTL=60s)
        /// echoing the original Question section so Windows Dnscache negatively caches stripped AAAA/HTTPS(65)
        /// responses in &lt;1ms instead of retrying or failing over to plaintext UDP:53.
        /// </summary>
        public static byte[] BuildEmptyNoErrorDnsWire(byte[] queryBuf, int offset, int len)
        {
            int questionEnd = FindDnsQuestionEndOffset(queryBuf, offset, len);
            if (questionEnd < 0) return null;
            int qWireLen = questionEnd - offset;

            byte[] resp = new byte[qWireLen + EmptyNoErrorAuthoritySoaRr.Length];
            Buffer.BlockCopy(queryBuf, offset, resp, 0, qWireLen);
            resp[2] = 0x81; // QR=1, RD=1
            resp[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
            resp[4] = 0x00; resp[5] = 0x01; // QDCOUNT=1
            resp[6] = 0x00; resp[7] = 0x00; // ANCOUNT=0
            resp[8] = 0x00; resp[9] = 0x01; // NSCOUNT=1 (RFC 2308 Authority SOA)
            resp[10] = 0x00; resp[11] = 0x00; // ARCOUNT=0
            Buffer.BlockCopy(EmptyNoErrorAuthoritySoaRr, 0, resp, qWireLen, EmptyNoErrorAuthoritySoaRr.Length);
            return resp;
        }

        /// <summary>
        /// Builds a SERVFAIL (RCODE=2) DNS wire response so Windows dnscache never caches ISP-poisoned NXDOMAIN on DoH timeout.
        /// </summary>
        public static byte[] BuildDnsServFailWire(byte[] queryBuf, int offset, int len)
        {
            int questionEnd = FindDnsQuestionEndOffset(queryBuf, offset, len);
            if (questionEnd < 0) return null;
            int qWireLen = questionEnd - offset;

            byte[] resp = new byte[qWireLen];
            Buffer.BlockCopy(queryBuf, offset, resp, 0, qWireLen);
            resp[2] = 0x81; // QR=1, RD=1
            resp[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
            resp[4] = 0x00; resp[5] = 0x01; // QDCOUNT=1
            resp[6] = 0x00; resp[7] = 0x00; // ANCOUNT=0
            resp[8] = 0x00; resp[9] = 0x00; // NSCOUNT=0
            resp[10] = 0x00; resp[11] = 0x00; // ARCOUNT=0
            return resp;
        }

        /// <summary>
        /// Builds an NXDOMAIN (RCODE=3) DNS wire response (used for Firefox use-application-dns.net DoH canary).
        /// </summary>
        public static byte[] BuildDnsNxDomainWire(byte[] queryBuf, int offset, int len)
        {
            int questionEnd = FindDnsQuestionEndOffset(queryBuf, offset, len);
            if (questionEnd < 0) return null;
            int qWireLen = questionEnd - offset;

            byte[] resp = new byte[qWireLen];
            Buffer.BlockCopy(queryBuf, offset, resp, 0, qWireLen);
            resp[2] = 0x81; // QR=1, RD=1
            resp[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
            resp[4] = 0x00; resp[5] = 0x01; // QDCOUNT=1
            resp[6] = 0x00; resp[7] = 0x00; // ANCOUNT=0
            resp[8] = 0x00; resp[9] = 0x00; // NSCOUNT=0
            resp[10] = 0x00; resp[11] = 0x00; // ARCOUNT=0
            return resp;
        }

        /// <summary>
        /// Builds an outbound TCP RST+ACK packet matching an intercepted DNS-over-TCP query so the upstream
        /// server tears down the half-open connection cleanly without receiving the query payload.
        /// </summary>
        internal static int BuildOutboundTcpRstForQueryInto(byte[] origQueryPkt, in ParsedPacket pkt, byte ttl, byte[] rst)
        {
            if (origQueryPkt == null || pkt.Protocol != 6 || rst == null) return 0;
            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            int totalLen = ipHdrLen + 20;
            if (rst.Length < totalLen) return 0;
            Array.Clear(rst, 0, totalLen);

            if (!pkt.IsIPv6)
            {
                rst[0] = 0x45;
                WriteUInt16Be(rst, 2, (ushort)totalLen);
                WriteUInt16Be(rst, 4, (ushort)(pkt.SrcPort ^ 0x5A5C));
                rst[6] = 0x40;
                rst[8] = ttl;
                rst[9] = 6;
                Buffer.BlockCopy(origQueryPkt, 12, rst, 12, 4);
                Buffer.BlockCopy(origQueryPkt, 16, rst, 16, 4);
            }
            else
            {
                rst[0] = 0x60;
                WriteUInt16Be(rst, 4, 20);
                rst[6] = 6;
                rst[7] = ttl;
                Buffer.BlockCopy(origQueryPkt, 8, rst, 8, 16);
                Buffer.BlockCopy(origQueryPkt, 24, rst, 24, 16);
            }

            WriteUInt16Be(rst, ipHdrLen, pkt.SrcPort);
            WriteUInt16Be(rst, ipHdrLen + 2, pkt.DstPort);
            WriteUInt32Be(rst, ipHdrLen + 4, pkt.TcpSeq);
            WriteUInt32Be(rst, ipHdrLen + 8, pkt.TcpAck);
            rst[ipHdrLen + 12] = 0x50;
            rst[ipHdrLen + 13] = (byte)(TcpFlagRst | TcpFlagAck);
            UpdateChecksums(rst, totalLen);
            return totalLen;
        }

        /// <summary>
        /// Builds MTU-safe inbound TCP:53 reply packets carrying [2-byte len][wireResp] followed by FIN+ACK
        /// (with TTL/HopLimit = ttl, default 117 so capture filters ignore reinjections).
        /// </summary>
        internal static List<byte[]> BuildInboundTcpDnsReplyPackets(
            byte[] origQueryPkt, in ParsedPacket pkt, byte[] dnsWireReply, ushort txId, byte ttl = 117)
        {
            var packets = new List<byte[]>(2);
            if (origQueryPkt == null || pkt.Protocol != 6 || dnsWireReply == null || dnsWireReply.Length < 12 || dnsWireReply.Length > 65533)
                return packets;

            int framedLen = 2 + dnsWireReply.Length;
            byte[] framed = new byte[framedLen];
            WriteUInt16Be(framed, 0, (ushort)dnsWireReply.Length);
            Buffer.BlockCopy(dnsWireReply, 0, framed, 2, dnsWireReply.Length);
            WriteUInt16Be(framed, 2, txId);

            int maxSeg = Math.Min(MaxTcpSegmentPayload, EffectiveMaxTcpPayload);
            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            uint ackNum = unchecked(pkt.TcpSeq + (uint)Math.Max(0, pkt.PayloadLength));
            int sent = 0;
            int idDelta = 1;
            while (sent < framedLen)
            {
                int chunk = Math.Min(maxSeg, framedLen - sent);
                bool isLast = (sent + chunk >= framedLen);
                int totalLen = ipHdrLen + 20 + chunk;
                byte[] seg = new byte[totalLen];
                WriteSwappedTcpPacketInto(origQueryPkt, pkt, framed, sent, chunk,
                    unchecked(pkt.TcpAck + (uint)sent), ackNum,
                    isLast ? (byte)(TcpFlagAck | TcpFlagPsh) : TcpFlagAck,
                    ttl, idDelta++, seg);
                packets.Add(seg);
                sent += chunk;
            }

            byte[] finPkt = new byte[ipHdrLen + 20];
            WriteSwappedTcpPacketInto(origQueryPkt, pkt, null, 0, 0,
                unchecked(pkt.TcpAck + (uint)framedLen), ackNum,
                (byte)(TcpFlagFin | TcpFlagAck),
                ttl, idDelta, finPkt);
            packets.Add(finPkt);
            return packets;
        }

        private static void WriteSwappedTcpPacketInto(
            byte[] origPkt, in ParsedPacket pkt,
            byte[] payload, int payloadOffset, int payloadLen,
            uint seq, uint ack, byte flags, byte ttl, int ipIdDelta, byte[] outPkt)
        {
            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            int tcpLen = 20 + payloadLen;
            int totalLen = ipHdrLen + tcpLen;
            Array.Clear(outPkt, 0, ipHdrLen + 20);

            if (!pkt.IsIPv6)
            {
                outPkt[0] = 0x45;
                WriteUInt16Be(outPkt, 2, (ushort)totalLen);
                WriteUInt16Be(outPkt, 4, (ushort)(pkt.SrcPort ^ (0x4300 + ipIdDelta)));
                outPkt[6] = 0x40;
                outPkt[8] = ttl;
                outPkt[9] = 6;
                Buffer.BlockCopy(origPkt, 16, outPkt, 12, 4);
                Buffer.BlockCopy(origPkt, 12, outPkt, 16, 4);
            }
            else
            {
                outPkt[0] = 0x60;
                WriteUInt16Be(outPkt, 4, (ushort)tcpLen);
                outPkt[6] = 6;
                outPkt[7] = ttl;
                Buffer.BlockCopy(origPkt, 24, outPkt, 8, 16);
                Buffer.BlockCopy(origPkt, 8, outPkt, 24, 16);
            }

            WriteUInt16Be(outPkt, ipHdrLen, pkt.DstPort);
            WriteUInt16Be(outPkt, ipHdrLen + 2, pkt.SrcPort);
            WriteUInt32Be(outPkt, ipHdrLen + 4, seq);
            WriteUInt32Be(outPkt, ipHdrLen + 8, ack);
            outPkt[ipHdrLen + 12] = 0x50;
            outPkt[ipHdrLen + 13] = flags;
            WriteUInt16Be(outPkt, ipHdrLen + 14, 65535);
            if (payloadLen > 0 && payload != null)
            {
                Buffer.BlockCopy(payload, payloadOffset, outPkt, ipHdrLen + 20, payloadLen);
            }
            UpdateChecksums(outPkt, totalLen);
        }

        /// <summary>
        /// Builds a complete inbound IPv4/IPv6 + UDP:53 DNS response packet swapping src/dst from the captured query.
        /// </summary>
        public static byte[] BuildInboundDnsReplyPacket(byte[] origQueryPkt, in ParsedPacket pkt, byte[] dnsWireReply, ushort txId)
        {
            if (dnsWireReply == null || dnsWireReply.Length < 12) return null;
            int totalLen = (pkt.IsIPv6 ? 40 : 20) + 8 + dnsWireReply.Length;
            byte[] reply = new byte[totalLen];
            int written = BuildInboundDnsReplyPacketInto(origQueryPkt, pkt, dnsWireReply, txId, reply);
            return written > 0 ? reply : null;
        }

        internal static int BuildInboundDnsReplyPacketInto(byte[] origQueryPkt, in ParsedPacket pkt, byte[] dnsWireReply, ushort txId, byte[] reply)
        {
            if (origQueryPkt == null || dnsWireReply == null || dnsWireReply.Length < 12 || reply == null) return 0;

            int ipHdrLen = pkt.IsIPv6 ? 40 : 20;
            int udpLen = 8 + dnsWireReply.Length;
            int totalLen = ipHdrLen + udpLen;
            if (reply.Length < totalLen) return 0;

            if (!pkt.IsIPv6)
            {
                reply[0] = 0x45; // IPv4, IHL=5 (20 bytes)
                reply[1] = 0x00;
                WriteUInt16Be(reply, 2, (ushort)totalLen);
                WriteUInt16Be(reply, 4, (ushort)(txId ^ 0x4242));
                reply[6] = 0x40; // DF
                reply[7] = 0x00;
                reply[8] = 64;   // TTL = 64
                reply[9] = 17;   // UDP
                reply[10] = 0; reply[11] = 0;
                // Swap Src <-> Dst IP
                Buffer.BlockCopy(origQueryPkt, 16, reply, 12, 4);
                Buffer.BlockCopy(origQueryPkt, 12, reply, 16, 4);
            }
            else
            {
                reply[0] = 0x60;
                reply[1] = 0x00; reply[2] = 0x00; reply[3] = 0x00;
                WriteUInt16Be(reply, 4, (ushort)udpLen);
                reply[6] = 17; // NextHdr = UDP
                reply[7] = 64; // HopLimit = 64
                // Swap IPv6 Src (8..23) <-> Dst (24..39)
                Buffer.BlockCopy(origQueryPkt, 24, reply, 8, 16);
                Buffer.BlockCopy(origQueryPkt, 8, reply, 24, 16);
            }

            // Swap UDP SrcPort <-> DstPort
            WriteUInt16Be(reply, ipHdrLen, pkt.DstPort);
            WriteUInt16Be(reply, ipHdrLen + 2, pkt.SrcPort);
            WriteUInt16Be(reply, ipHdrLen + 4, (ushort)udpLen);
            reply[ipHdrLen + 6] = 0; reply[ipHdrLen + 7] = 0;
            Buffer.BlockCopy(dnsWireReply, 0, reply, ipHdrLen + 8, dnsWireReply.Length);
            WriteUInt16Be(reply, ipHdrLen + 8, txId);

            UpdateChecksums(reply, totalLen);
            return totalLen;
        }

        public static string ExtractHttpHostHeader(byte[] buf, int offset, int len)
        {
            if (buf == null || len < 16 || offset + len > buf.Length) return null;
            byte b0 = buf[offset];
            if (b0 != (byte)'G' && b0 != (byte)'P' && b0 != (byte)'H' &&
                b0 != (byte)'C' && b0 != (byte)'O' && b0 != (byte)'D')
                return null;

            int end = Math.Min(offset + len, offset + 2048);
            for (int i = offset; i < end - 6; i++)
            {
                if (buf[i] == (byte)'\n'
                    && (buf[i + 1] == (byte)'H' || buf[i + 1] == (byte)'h')
                    && (buf[i + 2] == (byte)'o' || buf[i + 2] == (byte)'O')
                    && (buf[i + 3] == (byte)'s' || buf[i + 3] == (byte)'S')
                    && (buf[i + 4] == (byte)'t' || buf[i + 4] == (byte)'T')
                    && buf[i + 5] == (byte)':')
                {
                    int s = i + 6;
                    while (s < end && buf[s] == (byte)' ') s++;
                    int e = s;
                    while (e < end && buf[e] != (byte)'\r' && buf[e] != (byte)'\n' && buf[e] != (byte)':') e++;
                    if (e > s)
                        return Encoding.ASCII.GetString(buf, s, e - s).Trim().ToLowerInvariant();
                }
            }
            return null;
        }

        public static void CorruptTcpChecksum(byte[] pkt, int l4Offset)
        {
            if (pkt != null && l4Offset + 18 <= pkt.Length)
            {
                ushort mask = PolymorphicStealthCodec.NextNonZeroChecksumMask();
                pkt[l4Offset + 16] ^= (byte)(mask >> 8);
                pkt[l4Offset + 17] ^= (byte)(mask & 0xFF);
            }
        }

        /// <summary>
        /// Verifies whether an IPv4/IPv6 TCP packet carries a valid RFC 1071 TCP checksum.
        /// Used by automated tests to confirm fake packets are genuinely checksum-corrupted when declared.
        /// </summary>
        public static bool HasValidTcpChecksum(byte[] pkt, int len)
        {
            int l4Offset;
            uint pseudoSum;
            if (!TryComputeL4PseudoHeader(pkt, len, 6, 20, out l4Offset, out pseudoSum)) return false;
            return ComputeOnesComplementSum(pkt, l4Offset, len - l4Offset, pseudoSum) == 0;
        }

        /// <summary>
        /// Verifies whether an IPv4/IPv6 UDP packet carries a non-zero valid RFC 768 / RFC 8200 UDP checksum.
        /// </summary>
        public static bool HasValidUdpChecksum(byte[] pkt, int len)
        {
            int l4Offset;
            uint pseudoSum;
            if (!TryComputeL4PseudoHeader(pkt, len, 17, 8, out l4Offset, out pseudoSum)) return false;
            if (pkt[l4Offset + 6] == 0 && pkt[l4Offset + 7] == 0) return false;
            return ComputeOnesComplementSum(pkt, l4Offset, len - l4Offset, pseudoSum) == 0;
        }

        private static bool TryComputeL4PseudoHeader(byte[] pkt, int len, byte expectedProto, int minL4Len, out int l4Offset, out uint pseudoSum)
        {
            l4Offset = 0;
            pseudoSum = 0;
            if (pkt == null || len < 20 + minL4Len || len > pkt.Length) return false;
            int version = (pkt[0] >> 4) & 0x0F;
            byte proto;

            if (version == 4)
            {
                int ihl = (pkt[0] & 0x0F) * 4;
                if (ihl < 20 || len < ihl + minL4Len) return false;
                proto = pkt[9];
                l4Offset = ihl;
                int l4Len = len - l4Offset;
                for (int i = 12; i < 20; i += 2)
                    pseudoSum += (uint)(((pkt[i] & 0xFF) << 8) | (pkt[i + 1] & 0xFF));
                pseudoSum += proto;
                pseudoSum += (uint)l4Len;
            }
            else if (version == 6)
            {
                if (len < 40 + minL4Len) return false;
                byte nextHdr = pkt[6];
                int offset = 40;
                for (int hop = 0; hop < 8; hop++)
                {
                    if (nextHdr == expectedProto) break;
                    if (nextHdr == 0 || nextHdr == 43 || nextHdr == 60)
                    {
                        if (offset + 2 > len) return false;
                        nextHdr = pkt[offset];
                        offset += (pkt[offset + 1] + 1) * 8;
                    }
                    else return false;
                }
                proto = nextHdr;
                l4Offset = offset;
                if (l4Offset + minL4Len > len) return false;
                int l4Len = len - l4Offset;
                for (int i = 8; i < 40; i += 2)
                    pseudoSum += (uint)(((pkt[i] & 0xFF) << 8) | (pkt[i + 1] & 0xFF));
                pseudoSum += (uint)((l4Len >> 16) & 0xFFFF);
                pseudoSum += (uint)(l4Len & 0xFFFF);
                pseudoSum += proto;
            }
            else
            {
                return false;
            }

            return proto == expectedProto;
        }

        /// <summary>
        /// Pure managed RFC 1071 IPv4 header + TCP/UDP pseudo-header checksum calculation.
        /// </summary>
        public static void UpdateChecksums(byte[] pkt, int len)
        {
            if (pkt == null || len < 20) return;
            int version = (pkt[0] >> 4) & 0x0F;

            int l4Offset;
            byte proto;
            uint pseudoSum = 0;

            if (version == 4)
            {
                int ihl = (pkt[0] & 0x0F) * 4;
                if (ihl < 20 || len < ihl) return;
                proto = pkt[9];
                l4Offset = ihl;

                pkt[10] = 0; pkt[11] = 0;
                ushort ipCsum = ComputeOnesComplementSum(pkt, 0, ihl, 0);
                WriteUInt16Be(pkt, 10, ipCsum);

                int l4Len = len - l4Offset;
                for (int i = 12; i < 20; i += 2)
                {
                    pseudoSum += (uint)(((pkt[i] & 0xFF) << 8) | (pkt[i + 1] & 0xFF));
                }
                pseudoSum += proto;
                pseudoSum += (uint)l4Len;
            }
            else if (version == 6)
            {
                if (len < 40) return;
                byte nextHdr = pkt[6];
                int offset = 40;
                for (int hop = 0; hop < 8; hop++)
                {
                    if (nextHdr == 6 || nextHdr == 17 || nextHdr == 58) break;
                    if (nextHdr == 0 || nextHdr == 43 || nextHdr == 60)
                    {
                        if (offset + 2 > len) return;
                        nextHdr = pkt[offset];
                        offset += (pkt[offset + 1] + 1) * 8;
                    }
                    else return;
                }
                proto = nextHdr;
                l4Offset = offset;
                int l4Len = len - l4Offset;
                for (int i = 8; i < 40; i += 2)
                {
                    pseudoSum += (uint)(((pkt[i] & 0xFF) << 8) | (pkt[i + 1] & 0xFF));
                }
                pseudoSum += (uint)((l4Len >> 16) & 0xFFFF);
                pseudoSum += (uint)(l4Len & 0xFFFF);
                pseudoSum += proto;
            }
            else
            {
                return;
            }

            if (proto == 6 && l4Offset + 20 <= len)
            {
                pkt[l4Offset + 16] = 0; pkt[l4Offset + 17] = 0;
                ushort tcpCsum = ComputeOnesComplementSum(pkt, l4Offset, len - l4Offset, pseudoSum);
                WriteUInt16Be(pkt, l4Offset + 16, tcpCsum);
            }
            else if (proto == 17 && l4Offset + 8 <= len)
            {
                pkt[l4Offset + 6] = 0; pkt[l4Offset + 7] = 0;
                ushort udpCsum = ComputeOnesComplementSum(pkt, l4Offset, len - l4Offset, pseudoSum);
                if (udpCsum == 0) udpCsum = 0xFFFF;
                WriteUInt16Be(pkt, l4Offset + 6, udpCsum);
            }
            else if (proto == 1 && version == 4 && l4Offset + 8 <= len)
            {
                pkt[l4Offset + 2] = 0; pkt[l4Offset + 3] = 0;
                ushort icmpCsum = ComputeOnesComplementSum(pkt, l4Offset, len - l4Offset, 0);
                WriteUInt16Be(pkt, l4Offset + 2, icmpCsum);
            }
            else if (proto == 58 && version == 6 && l4Offset + 8 <= len)
            {
                pkt[l4Offset + 2] = 0; pkt[l4Offset + 3] = 0;
                ushort icmp6Csum = ComputeOnesComplementSum(pkt, l4Offset, len - l4Offset, pseudoSum);
                WriteUInt16Be(pkt, l4Offset + 2, icmp6Csum);
            }
        }

        private static ushort ComputeOnesComplementSum(byte[] buf, int offset, int count, uint initialSum)
        {
            uint sum = initialSum;
            int end = offset + count;
            int i = offset;
            while (i + 1 < end)
            {
                sum += (uint)(((buf[i] & 0xFF) << 8) | (buf[i + 1] & 0xFF));
                i += 2;
            }
            if (i < end)
            {
                sum += (uint)((buf[i] & 0xFF) << 8);
            }
            while ((sum >> 16) != 0)
            {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            return (ushort)(~sum & 0xFFFFu);
        }

        public static void WriteUInt16Be(byte[] b, int off, ushort val)
        {
            b[off] = (byte)((val >> 8) & 0xFF);
            b[off + 1] = (byte)(val & 0xFF);
        }

        public static void WriteUInt32Be(byte[] b, int off, uint val)
        {
            b[off] = (byte)((val >> 24) & 0xFF);
            b[off + 1] = (byte)((val >> 16) & 0xFF);
            b[off + 2] = (byte)((val >> 8) & 0xFF);
            b[off + 3] = (byte)(val & 0xFF);
        }
    }
}
