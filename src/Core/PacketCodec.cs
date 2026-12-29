using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using NetPulse.Bypass;

namespace NetPulse.V6
{
    public struct ParsedPacket
    {
        public bool IsIPv6;
        public bool IsTcp;
        public bool IsUdp;
        public bool IsIcmp;
        public int IpHeaderLen;
        public int L4Offset;
        public int L4HeaderLen;
        public int PayloadOffset;
        public int PayloadLen;
        public int TotalLen;
        public byte Ttl;
        public ushort IpId;
        public byte Protocol;
        public uint IPv4Src;
        public uint IPv4Dst;
        public ulong SrcHi;
        public ulong SrcLo;
        public ulong DstHi;
        public ulong DstLo;
        public ushort SrcPort;
        public ushort DstPort;
        public uint TcpSeq;
        public uint TcpAck;
        public byte TcpFlags;
        public ushort TcpWindow;
        public bool Syn;
        public bool Ack;
        public bool Fin;
        public bool Rst;
        public bool Psh;

        public const byte FlagFin = 0x01;
        public const byte FlagSyn = 0x02;
        public const byte FlagRst = 0x04;
        public const byte FlagPsh = 0x08;
        public const byte FlagAck = 0x10;
        public const byte FlagUrg = 0x20;

        private const int MaxOffloadLen = 131072;

        public static bool TryParse(byte[] buf, int len, out ParsedPacket pkt)
        {
            pkt = default(ParsedPacket);
            if (buf == null || len < 20 || len > buf.Length) return false;
            int ver = (buf[0] >> 4) & 0x0F;
            ParsedPacket p = default(ParsedPacket);
            if (ver == 4)
            {
                int ihl = (buf[0] & 0x0F) * 4;
                if (ihl < 20 || ihl > len) return false;
                int totalLen = IpUtil.ToUInt16Be(buf, 2);
                // Windows LSOv2/TSO may leave IPv4 TotalLength == 0 on offloaded TCP jumbo frames (up to 128 KB).
                if (totalLen == 0 && len >= ihl && len <= MaxOffloadLen)
                    totalLen = len;
                else if (totalLen < ihl || totalLen > len)
                    totalLen = len;

                ushort frag = IpUtil.ToUInt16Be(buf, 6);
                if ((frag & 0x1FFFu) != 0) return false; // non-first IPv4 fragment

                p.IsIPv6 = false;
                p.IpHeaderLen = ihl;
                p.TotalLen = totalLen;
                p.IpId = IpUtil.ToUInt16Be(buf, 4);
                p.Ttl = buf[8];
                p.Protocol = buf[9];
                p.IPv4Src = IpUtil.ToUInt32Be(buf, 12);
                p.IPv4Dst = IpUtil.ToUInt32Be(buf, 16);
                p.SrcLo = p.IPv4Src;
                p.DstLo = p.IPv4Dst;
                p.L4Offset = ihl;
            }
            else if (ver == 6)
            {
                if (len < 40) return false;
                int payloadLen6 = IpUtil.ToUInt16Be(buf, 4);
                int totalLen;
                // Windows LSOv2/TSO may leave IPv6 PayloadLength == 0 on offloaded TCP jumbo frames (up to 128 KB).
                if (payloadLen6 == 0 && len >= 40 && len <= MaxOffloadLen)
                    totalLen = len;
                else
                {
                    totalLen = 40 + payloadLen6;
                    if (totalLen > len) totalLen = len;
                }

                byte next = buf[6];
                int off = 40;
                for (int hops = 0; hops < 8 && off < totalLen; hops++)
                {
                    if (next == 0 || next == 43 || next == 60)
                    {
                        if (off + 2 > totalLen) return false;
                        next = buf[off];
                        int extLen = (buf[off + 1] + 1) * 8;
                        off += extLen;
                    }
                    else if (next == 44)
                    {
                        if (off + 8 > totalLen) return false;
                        ushort fragOff = (ushort)(IpUtil.ToUInt16Be(buf, off + 2) & 0xFFF8u);
                        if (fragOff != 0) return false;
                        next = buf[off];
                        off += 8;
                    }
                    else break;
                }
                if (off > totalLen) return false;

                p.IsIPv6 = true;
                p.IpHeaderLen = off;
                p.TotalLen = totalLen;
                p.Ttl = buf[7];
                p.Protocol = next;
                p.SrcHi = IpUtil.ToUInt64Be(buf, 8);
                p.SrcLo = IpUtil.ToUInt64Be(buf, 16);
                p.DstHi = IpUtil.ToUInt64Be(buf, 24);
                p.DstLo = IpUtil.ToUInt64Be(buf, 32);
                p.L4Offset = off;
            }
            else
            {
                return false;
            }

            int l4Rem = p.TotalLen - p.L4Offset;
            if (p.Protocol == 6)
            {
                if (l4Rem < 20) return false;
                int thl = ((buf[p.L4Offset + 12] >> 4) & 0x0F) * 4;
                if (thl < 20 || thl > l4Rem) return false;
                p.IsTcp = true;
                p.L4HeaderLen = thl;
                p.SrcPort = IpUtil.ToUInt16Be(buf, p.L4Offset);
                p.DstPort = IpUtil.ToUInt16Be(buf, p.L4Offset + 2);
                p.TcpSeq = IpUtil.ToUInt32Be(buf, p.L4Offset + 4);
                p.TcpAck = IpUtil.ToUInt32Be(buf, p.L4Offset + 8);
                byte fl = buf[p.L4Offset + 13];
                p.TcpFlags = fl;
                p.Fin = (fl & FlagFin) != 0;
                p.Syn = (fl & FlagSyn) != 0;
                p.Rst = (fl & FlagRst) != 0;
                p.Psh = (fl & FlagPsh) != 0;
                p.Ack = (fl & FlagAck) != 0;
                p.TcpWindow = IpUtil.ToUInt16Be(buf, p.L4Offset + 14);
                p.PayloadOffset = p.L4Offset + thl;
                p.PayloadLen = p.TotalLen - p.PayloadOffset;
            }
            else if (p.Protocol == 17)
            {
                if (l4Rem < 8) return false;
                int ulen = IpUtil.ToUInt16Be(buf, p.L4Offset + 4);
                if (ulen < 8 || ulen > l4Rem) ulen = l4Rem;
                p.IsUdp = true;
                p.L4HeaderLen = 8;
                p.SrcPort = IpUtil.ToUInt16Be(buf, p.L4Offset);
                p.DstPort = IpUtil.ToUInt16Be(buf, p.L4Offset + 2);
                p.PayloadOffset = p.L4Offset + 8;
                p.PayloadLen = ulen - 8;
            }
            else if (p.Protocol == 1 || p.Protocol == 58)
            {
                if (l4Rem < 4) return false;
                p.IsIcmp = true;
                p.L4HeaderLen = 4;
                p.PayloadOffset = p.L4Offset + 4;
                p.PayloadLen = l4Rem - 4;
            }
            else
            {
                p.L4HeaderLen = 0;
                p.PayloadOffset = p.L4Offset;
                p.PayloadLen = l4Rem;
            }

            pkt = p;
            return true;
        }
    }

    public static class ThreadBufferPool
    {
        [ThreadStatic] private static List<PacketEmission> _emissions;
        [ThreadStatic] private static List<int> _cuts;
        [ThreadStatic] private static SortedSet<int> _cutSet;
        [ThreadStatic] private static byte[] _scratch;

        public static List<PacketEmission> AcquireEmissionList(int capacity = 16)
        {
            List<PacketEmission> list = _emissions;
            if (list == null)
            {
                list = new List<PacketEmission>(capacity);
                _emissions = list;
            }
            else
            {
                list.Clear();
            }
            return list;
        }

        public static List<int> AcquireCutList()
        {
            List<int> list = _cuts;
            if (list == null)
            {
                list = new List<int>(16);
                _cuts = list;
            }
            else
            {
                list.Clear();
            }
            return list;
        }

        public static SortedSet<int> AcquireCutSet()
        {
            SortedSet<int> set = _cutSet;
            if (set == null)
            {
                set = new SortedSet<int>();
                _cutSet = set;
            }
            else
            {
                set.Clear();
            }
            return set;
        }

        public static byte[] AcquireScratchBuffer(int minSize)
        {
            byte[] buf = _scratch;
            if (buf == null || buf.Length < minSize)
            {
                int sz = minSize < 2048 ? 2048 : minSize;
                buf = new byte[sz];
                _scratch = buf;
            }
            return buf;
        }
    }

    public static class Checksums
    {
        public static ushort OnesComplement16(uint sum)
        {
            while ((sum >> 16) != 0)
                sum = (sum & 0xFFFFu) + (sum >> 16);
            return (ushort)(~sum & 0xFFFFu);
        }

        private static ushort ComputeIpv4Header20Checksum(byte[] buf, int pktOff)
        {
            if (buf == null || pktOff < 0 || pktOff + 20 > buf.Length) return 0;
            uint sum = (uint)(
                ((buf[pktOff] << 8) | buf[pktOff + 1]) +
                ((buf[pktOff + 2] << 8) | buf[pktOff + 3]) +
                ((buf[pktOff + 4] << 8) | buf[pktOff + 5]) +
                ((buf[pktOff + 6] << 8) | buf[pktOff + 7]) +
                ((buf[pktOff + 8] << 8) | buf[pktOff + 9]) +
                ((buf[pktOff + 12] << 8) | buf[pktOff + 13]) +
                ((buf[pktOff + 14] << 8) | buf[pktOff + 15]) +
                ((buf[pktOff + 16] << 8) | buf[pktOff + 17]) +
                ((buf[pktOff + 18] << 8) | buf[pktOff + 19]));
            return OnesComplement16(sum);
        }

        [ThreadStatic]
        private static uint[] t_sumU32;

        internal static uint SumBytesForTest(uint sum, byte[] buf, int off, int len)
        {
            return SumBytes(sum, buf, off, len);
        }

        private static uint SumBytes(uint sum, byte[] buf, int off, int len)
        {
            if (buf == null || len <= 0 || (uint)off + (uint)len > (uint)buf.Length) return sum;
            if (BitConverter.IsLittleEndian && len >= 32)
            {
                int nU32 = len >> 2;
                int copyBytes = nU32 << 2;
                uint[] u = t_sumU32;
                if (u == null || u.Length < nU32)
                {
                    u = new uint[nU32 < 512 ? 512 : nU32];
                    t_sumU32 = u;
                }
                Buffer.BlockCopy(buf, off, u, 0, copyBytes);
                ulong uAcc = 0;
                int k = 0;
                int n8 = nU32 - 7;
                while (k < n8)
                {
                    uAcc += (ulong)u[k] + u[k + 1] + u[k + 2] + u[k + 3] +
                            u[k + 4] + u[k + 5] + u[k + 6] + u[k + 7];
                    k += 8;
                }
                while (k < nU32)
                    uAcc += u[k++];
                uAcc = (uAcc & 0xFFFFFFFFUL) + (uAcc >> 32);
                uAcc = (uAcc & 0xFFFFFFFFUL) + (uAcc >> 32);
                uint foldedLe = (uint)((uAcc & 0xFFFFUL) + (uAcc >> 16));
                foldedLe = (foldedLe & 0xFFFFu) + (foldedLe >> 16);
                uint swapped = ((foldedLe & 0xFFu) << 8) | ((foldedLe >> 8) & 0xFFu);

                ulong accFast = (ulong)sum + swapped;
                int iFast = off + copyBytes;
                int endFast = off + len;
                if (iFast + 1 < endFast)
                {
                    accFast += (uint)((buf[iFast] << 8) | buf[iFast + 1]);
                    iFast += 2;
                }
                if (iFast < endFast)
                    accFast += (uint)(buf[iFast] << 8);
                accFast = (accFast & 0xFFFFFFFFUL) + (accFast >> 32);
                accFast = (accFast & 0xFFFFFFFFUL) + (accFast >> 32);
                return (uint)((accFast & 0xFFFFUL) + (accFast >> 16));
            }
            int end = off + len;
            int i = off;
            ulong acc = sum;
            int end16 = end - 15;
            while (i < end16)
            {
                acc += (uint)(
                    ((buf[i] << 8) | buf[i + 1]) + ((buf[i + 2] << 8) | buf[i + 3]) +
                    ((buf[i + 4] << 8) | buf[i + 5]) + ((buf[i + 6] << 8) | buf[i + 7]) +
                    ((buf[i + 8] << 8) | buf[i + 9]) + ((buf[i + 10] << 8) | buf[i + 11]) +
                    ((buf[i + 12] << 8) | buf[i + 13]) + ((buf[i + 14] << 8) | buf[i + 15]));
                i += 16;
            }
            int end8 = end - 7;
            while (i < end8)
            {
                acc += (uint)(
                    ((buf[i] << 8) | buf[i + 1]) + ((buf[i + 2] << 8) | buf[i + 3]) +
                    ((buf[i + 4] << 8) | buf[i + 5]) + ((buf[i + 6] << 8) | buf[i + 7]));
                i += 8;
            }
            int end4 = end - 3;
            while (i < end4)
            {
                acc += (uint)(((buf[i] << 8) | buf[i + 1]) + ((buf[i + 2] << 8) | buf[i + 3]));
                i += 4;
            }
            if (i + 1 < end)
            {
                acc += (uint)((buf[i] << 8) | buf[i + 1]);
                i += 2;
            }
            if (i < end)
                acc += (uint)(buf[i] << 8);
            acc = (acc & 0xFFFFFFFFUL) + (acc >> 32);
            acc = (acc & 0xFFFFFFFFUL) + (acc >> 32);
            return (uint)((acc & 0xFFFFUL) + (acc >> 16));
        }

        public static void UpdateIpAndTransportChecksums(byte[] buf, int len, bool isIPv6, int ipHdrLen, byte proto, int l4Offset, int l4Len)
        {
            if (buf == null || len <= 0 || len > buf.Length) return;
            if (!isIPv6 && ipHdrLen >= 20 && ipHdrLen <= len)
            {
                ushort ipCsum;
                if (ipHdrLen == 20)
                {
                    ipCsum = ComputeIpv4Header20Checksum(buf, 0);
                }
                else
                {
                    buf[10] = 0;
                    buf[11] = 0;
                    ipCsum = OnesComplement16(SumBytes(0, buf, 0, ipHdrLen));
                }
                IpUtil.WriteUInt16Be(buf, 10, ipCsum);
            }

            if (l4Offset < 0 || l4Len <= 0 || l4Offset + l4Len > len) return;
            if (proto == 6 && l4Len >= 20)
            {
                buf[l4Offset + 16] = 0;
                buf[l4Offset + 17] = 0;
                uint sum = PseudoHeaderSum(buf, 0, isIPv6, 6, l4Len);
                ushort csum = OnesComplement16(SumBytes(sum, buf, l4Offset, l4Len));
                IpUtil.WriteUInt16Be(buf, l4Offset + 16, csum);
            }
            else if (proto == 17 && l4Len >= 8)
            {
                buf[l4Offset + 6] = 0;
                buf[l4Offset + 7] = 0;
                uint sum = PseudoHeaderSum(buf, 0, isIPv6, 17, l4Len);
                ushort csum = OnesComplement16(SumBytes(sum, buf, l4Offset, l4Len));
                if (csum == 0) csum = 0xFFFF;
                IpUtil.WriteUInt16Be(buf, l4Offset + 6, csum);
            }
            else if (proto == 1 && l4Len >= 4)
            {
                buf[l4Offset + 2] = 0;
                buf[l4Offset + 3] = 0;
                ushort csum = OnesComplement16(SumBytes(0, buf, l4Offset, l4Len));
                IpUtil.WriteUInt16Be(buf, l4Offset + 2, csum);
            }
            else if (proto == 58 && l4Len >= 4)
            {
                buf[l4Offset + 2] = 0;
                buf[l4Offset + 3] = 0;
                uint sum = PseudoHeaderSum(buf, 0, true, 58, l4Len);
                ushort csum = OnesComplement16(SumBytes(sum, buf, l4Offset, l4Len));
                IpUtil.WriteUInt16Be(buf, l4Offset + 2, csum);
            }
        }

        public static void UpdateIpv4HeaderChecksumAt(byte[] buf, int pktOff, int ipHdrLen)
        {
            if (buf == null || pktOff < 0 || ipHdrLen < 20 || pktOff + ipHdrLen > buf.Length) return;
            ushort ipCsum;
            if (ipHdrLen == 20)
            {
                ipCsum = ComputeIpv4Header20Checksum(buf, pktOff);
            }
            else
            {
                buf[pktOff + 10] = 0;
                buf[pktOff + 11] = 0;
                ipCsum = OnesComplement16(SumBytes(0, buf, pktOff, ipHdrLen));
            }
            IpUtil.WriteUInt16Be(buf, pktOff + 10, ipCsum);
        }

        public static void UpdateIpAndTransportChecksumsAt(byte[] buf, int pktOff, int pktLen, int ipHdrLen, byte proto, int l4Len)
        {
            UpdateIpAndTransportChecksumsAt(buf, pktOff, pktLen, false, ipHdrLen, proto, l4Len);
        }

        public static uint SumBytesPublic(uint sum, byte[] buf, int off, int len)
        {
            return SumBytes(sum, buf, off, len);
        }

        public static void UpdateIpAndTcpChecksumsPrecomputedAt(
            byte[] buf, int pktOff, int pktLen, bool isIPv6, int ipHdrLen, int tcpHdrLen, int payloadLen, uint precomputedPayloadSum)
        {
            if (buf == null || pktOff < 0 || pktLen <= 0 || pktOff + pktLen > buf.Length) return;
            if (!isIPv6 && ipHdrLen >= 20 && ipHdrLen <= pktLen)
            {
                ushort ipCsum;
                if (ipHdrLen == 20)
                {
                    ipCsum = ComputeIpv4Header20Checksum(buf, pktOff);
                }
                else
                {
                    buf[pktOff + 10] = 0;
                    buf[pktOff + 11] = 0;
                    ipCsum = OnesComplement16(SumBytes(0, buf, pktOff, ipHdrLen));
                }
                IpUtil.WriteUInt16Be(buf, pktOff + 10, ipCsum);
            }

            int l4Offset = pktOff + ipHdrLen;
            int l4Len = tcpHdrLen + payloadLen;
            if (tcpHdrLen < 20 || payloadLen < 0 || ipHdrLen + l4Len > pktLen) return;
            buf[l4Offset + 16] = 0;
            buf[l4Offset + 17] = 0;
            uint sum = PseudoHeaderSum(buf, pktOff, isIPv6, 6, l4Len);
            sum = SumBytes(sum, buf, l4Offset, tcpHdrLen) + precomputedPayloadSum;
            ushort csum = OnesComplement16(sum);
            IpUtil.WriteUInt16Be(buf, l4Offset + 16, csum);
        }

        public static void UpdateIpAndUdpChecksumsPrecomputedAt(
            byte[] buf, int pktOff, int pktLen, bool isIPv6, int ipHdrLen, int udpLen, uint precomputedPayloadSum)
        {
            if (buf == null || pktOff < 0 || pktLen <= 0 || pktOff + pktLen > buf.Length) return;
            if (!isIPv6 && ipHdrLen >= 20 && ipHdrLen <= pktLen)
            {
                ushort ipCsum;
                if (ipHdrLen == 20)
                {
                    ipCsum = ComputeIpv4Header20Checksum(buf, pktOff);
                }
                else
                {
                    buf[pktOff + 10] = 0;
                    buf[pktOff + 11] = 0;
                    ipCsum = OnesComplement16(SumBytes(0, buf, pktOff, ipHdrLen));
                }
                IpUtil.WriteUInt16Be(buf, pktOff + 10, ipCsum);
            }

            int l4Offset = pktOff + ipHdrLen;
            if (udpLen < 8 || ipHdrLen + udpLen > pktLen) return;
            buf[l4Offset + 6] = 0;
            buf[l4Offset + 7] = 0;
            uint sum = PseudoHeaderSum(buf, pktOff, isIPv6, 17, udpLen);
            sum = SumBytes(sum, buf, l4Offset, 8) + precomputedPayloadSum;
            ushort csum = OnesComplement16(sum);
            if (csum == 0) csum = 0xFFFF;
            IpUtil.WriteUInt16Be(buf, l4Offset + 6, csum);
        }

        public static void UpdateIpAndTransportChecksumsAt(byte[] buf, int pktOff, int pktLen, bool isIPv6, int ipHdrLen, byte proto, int l4Len)
        {
            if (buf == null || pktOff < 0 || pktLen <= 0 || pktOff + pktLen > buf.Length) return;
            if (!isIPv6 && ipHdrLen >= 20 && ipHdrLen <= pktLen)
            {
                ushort ipCsum;
                if (ipHdrLen == 20)
                {
                    ipCsum = ComputeIpv4Header20Checksum(buf, pktOff);
                }
                else
                {
                    buf[pktOff + 10] = 0;
                    buf[pktOff + 11] = 0;
                    ipCsum = OnesComplement16(SumBytes(0, buf, pktOff, ipHdrLen));
                }
                IpUtil.WriteUInt16Be(buf, pktOff + 10, ipCsum);
            }

            int l4Offset = pktOff + ipHdrLen;
            if (l4Len <= 0 || ipHdrLen + l4Len > pktLen) return;
            if (proto == 6 && l4Len >= 20)
            {
                buf[l4Offset + 16] = 0;
                buf[l4Offset + 17] = 0;
                uint sum = PseudoHeaderSum(buf, pktOff, isIPv6, 6, l4Len);
                ushort csum = OnesComplement16(SumBytes(sum, buf, l4Offset, l4Len));
                IpUtil.WriteUInt16Be(buf, l4Offset + 16, csum);
            }
            else if (proto == 17 && l4Len >= 8)
            {
                buf[l4Offset + 6] = 0;
                buf[l4Offset + 7] = 0;
                uint sum = PseudoHeaderSum(buf, pktOff, isIPv6, 17, l4Len);
                ushort csum = OnesComplement16(SumBytes(sum, buf, l4Offset, l4Len));
                if (csum == 0) csum = 0xFFFF;
                IpUtil.WriteUInt16Be(buf, l4Offset + 6, csum);
            }
        }

        private static uint PseudoHeaderSum(byte[] buf, int pktOff, bool isIPv6, byte proto, int l4Len)
        {
            uint sum = 0;
            if (!isIPv6)
            {
                sum = SumBytes(sum, buf, pktOff + 12, 8);
                sum += proto;
                sum += (uint)l4Len;
            }
            else
            {
                sum = SumBytes(sum, buf, pktOff + 8, 32);
                sum += (uint)l4Len;
                sum += proto;
            }
            return sum;
        }
    }

    public static class TlsAndQuicParser
    {
        public const uint QuicVersion1 = 0x00000001u;
        public const uint QuicVersion2 = 0x6B3343CFu;

        private static readonly string[] SplitBoundaryTargetSuffixes = new string[]
        {
            "googlevideo.com",
            "youtube.com",
            "ytimg.com",
            "ggpht.com",
            "youtu.be",
            "googleapis.com",
            "googleusercontent.com",
            "roblox.com",
            "rbxcdn.com",
            "discord.com",
            "discordapp.com",
            "discordapp.net",
            "discord.gg",
            "discord.media",
            "discordcdn.com",
            "soundcloud.com",
            "sndcdn.com",
            "instagram.com",
            "cdninstagram.com",
            "facebook.com",
            "fbcdn.net",
            "twitter.com",
            "twimg.com",
            "telegram.org",
            "openai.com",
            "chatgpt.com",
            "claude.ai",
            "anthropic.com",
            "twitch.tv",
            "ttvnw.net",
            "spotify.com",
            "netflix.com",
            "cloudflare.com",
            "x.com",
            "t.me",
            "glevideo.com",
            "evideo.com",
            "video.com",
            "tube.com"
        };

        public static bool TryParseTlsClientHello(
            byte[] buf, int off, int len,
            out string sni, out int sniOffset, out int sniLen,
            out int sessionIdOff, out int sessionIdLen,
            out int totalRecordLen, out bool isMultiSegPq)
        {
            sni = null;
            if (!TryParseTlsClientHelloSpan(buf, off, len, out sniOffset, out sniLen,
                    out sessionIdOff, out sessionIdLen, out totalRecordLen, out isMultiSegPq))
                return false;
            if (sniOffset >= 0 && sniLen > 0)
                sni = DecodeAsciiLower(buf, sniOffset, sniLen);
            return true;
        }

        public static bool TryParseTlsClientHelloSpan(
            byte[] buf, int off, int len,
            out int sniOffset, out int sniLen,
            out int sessionIdOff, out int sessionIdLen,
            out int totalRecordLen, out bool isMultiSegPq)
        {
            sniOffset = -1;
            sniLen = 0;
            sessionIdOff = -1;
            sessionIdLen = 0;
            totalRecordLen = 0;
            isMultiSegPq = false;

            if (buf == null || len < 11 || off < 0 || off + len > buf.Length) return false;
            if (buf[off] != 0x16 || buf[off + 1] != 0x03 || buf[off + 5] != 0x01) return false;

            int recLen = IpUtil.ToUInt16Be(buf, off + 3);
            if (recLen < 4 || recLen > 16384) return false;
            totalRecordLen = 5 + recLen;
            int hsLen = (buf[off + 6] << 16) | (buf[off + 7] << 8) | buf[off + 8];
            if (hsLen >= 4 && hsLen <= 16380 && hsLen + 4 > recLen)
                totalRecordLen = Math.Max(totalRecordLen, Math.Min(16384, 5 + 4 + hsLen + 5));
            if (totalRecordLen > len) isMultiSegPq = true;

            int end = off + Math.Min(len, totalRecordLen);
            int p = off + 5 + 4; // skip record hdr + handshake hdr
            if (p + 34 > end) return true;
            p += 2 + 32; // version + random

            int sidLen = buf[p++];
            if (sidLen > 32 || p + sidLen > end) return true;
            sessionIdOff = p;
            sessionIdLen = sidLen;
            p += sidLen;

            if (p + 2 > end) return true;
            int csLen = IpUtil.ToUInt16Be(buf, p);
            p += 2;
            if (p + csLen > end) return true;
            p += csLen;

            if (p + 1 > end) return true;
            int compLen = buf[p++];
            if (p + compLen > end) return true;
            p += compLen;

            if (p + 2 > end) return true;
            int extTotal = IpUtil.ToUInt16Be(buf, p);
            p += 2;
            int extEnd = Math.Min(end, p + extTotal);
            while (p + 4 <= extEnd)
            {
                ushort extType = IpUtil.ToUInt16Be(buf, p);
                int extLen = IpUtil.ToUInt16Be(buf, p + 2);
                p += 4;
                if (p + extLen > extEnd)
                {
                    if (extType == 0xFE0D || extType == 0x0033) isMultiSegPq = true;
                    break;
                }
                if (extType == 0xFE0D) // ECH
                {
                    isMultiSegPq = true;
                }
                else if (extType == 0x0033 && extLen >= 4) // key_share (X25519MLKEM768 = 0x11EC)
                {
                    int ksEnd = p + extLen;
                    int kp = p + 2;
                    while (kp + 4 <= ksEnd)
                    {
                        ushort grp = IpUtil.ToUInt16Be(buf, kp);
                        int klen = IpUtil.ToUInt16Be(buf, kp + 2);
                        if (grp == 0x11EC || klen >= 1000) isMultiSegPq = true;
                        kp += 4 + klen;
                    }
                }
                else if (extType == 0x0000 && extLen >= 5) // server_name
                {
                    int listLen = IpUtil.ToUInt16Be(buf, p);
                    int lp = p + 2;
                    int listEnd = Math.Min(p + extLen, lp + listLen);
                    while (lp + 3 <= listEnd)
                    {
                        byte nameType = buf[lp];
                        int nameLen = IpUtil.ToUInt16Be(buf, lp + 1);
                        lp += 3;
                        if (lp + nameLen > listEnd) break;
                        if (nameType == 0 && nameLen > 0 && nameLen <= 253)
                        {
                            sniOffset = lp;
                            sniLen = nameLen;
                            break;
                        }
                        lp += nameLen;
                    }
                }
                p += extLen;
            }
            return true;
        }

        internal static string DecodeAsciiLowerPublic(byte[] buf, int off, int len)
        {
            return DecodeAsciiLower(buf, off, len);
        }

        /// <summary>
        /// Scans a PQ ClientHello continuation TCP segment (Seg 2/3) for the TLS server_name extension
        /// (0x0000 + extLen + listLen + 0x00 + nameLen + ASCII hostname). Falls back to
        /// FindSplitBoundarySniTailInContinuation when the SNI header straddled the Seg 1/Seg 2 boundary.
        /// </summary>
        public static int[] FindSniSpanInContinuation(byte[] buf, int off, int len, out string hostname)
        {
            hostname = null;
            if (buf == null || off < 0 || len < 4 || off + len > buf.Length) return null;
            int limit = off + len;
            if (len >= 12)
            {
                for (int i = off; i <= limit - 11; i++)
                {
                    if (buf[i] != 0x00 || buf[i + 1] != 0x00) continue;
                    int extLen = ((buf[i + 2] & 0xFF) << 8) | (buf[i + 3] & 0xFF);
                    int listLen = ((buf[i + 4] & 0xFF) << 8) | (buf[i + 5] & 0xFF);
                    if (extLen < 7 || extLen > 260 || listLen != extLen - 2) continue;
                    if (buf[i + 6] != 0x00) continue;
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
                        hostname = DecodeAsciiLower(buf, start, nameLen);
                        return new int[] { start, end };
                    }
                }
            }
            return FindSplitBoundarySniTailInContinuation(buf, off, len, out hostname);
        }

        /// <summary>
        /// Locates exact TLS server_name extension body, hostname, SLD start, and end offsets inside
        /// a full (or reassembled PQ) TLS ClientHello record for Colexit ChronoWave 7-cut reverse shredding.
        /// </summary>
        public static bool TryFindTlsSniCutPoints(
            byte[] buf, int off, int len,
            out int sniExtRel, out int hostRel, out int sldRel, out int endHostRel, out string sni)
        {
            sniExtRel = -1;
            hostRel = -1;
            sldRel = -1;
            endHostRel = -1;
            sni = null;

            if (buf == null || off < 0 || len < 44 || off + len > buf.Length) return false;
            if (buf[off] != 0x16 || buf[off + 1] != 0x03 || buf[off + 5] != 0x01) return false;

            int end = off + len;
            int p = off + 5 + 4 + 2 + 32; // record(5) + hs(4) + version(2) + random(32)
            if (p >= end) return false;
            int sidLen = buf[p++];
            if (sidLen > 32 || p + sidLen + 2 > end) return false;
            p += sidLen;
            int csLen = IpUtil.ToUInt16Be(buf, p);
            p += 2 + csLen;
            if (p + 1 > end) return false;
            int compLen = buf[p++];
            p += compLen;
            if (p + 2 > end) return false;
            int extTotal = IpUtil.ToUInt16Be(buf, p);
            p += 2;
            int extEnd = Math.Min(end, p + extTotal);
            while (p + 4 <= extEnd)
            {
                ushort extType = IpUtil.ToUInt16Be(buf, p);
                int extLen = IpUtil.ToUInt16Be(buf, p + 2);
                int body = p + 4;
                if (extType == 0x0000 && extLen >= 5 && body + extLen <= extEnd)
                {
                    int hostLen = IpUtil.ToUInt16Be(buf, body + 3);
                    int hRel = (body - off) + 5;
                    int eRel = hRel + hostLen;
                    if (hostLen >= 3 && eRel <= len)
                    {
                        sniExtRel = p - off;
                        hostRel = hRel;
                        endHostRel = eRel;
                        sni = DecodeAsciiLower(buf, off + hRel, hostLen);
                        int lastDot = sni.LastIndexOf('.');
                        if (lastDot > 0)
                        {
                            int prevDot = sni.LastIndexOf('.', lastDot - 1);
                            sldRel = prevDot >= 0 ? (hRel + prevDot + 1) : hRel;
                        }
                        else
                        {
                            sldRel = hRel;
                        }
                        return true;
                    }
                }
                if (extLen < 0 || body + extLen > extEnd) break;
                p = body + extLen;
            }
            return false;
        }

        /// <summary>
        /// Zero-allocation SLD bounds locator inside a full (or reassembled PQ) TLS ClientHello.
        /// Reuses pre-parsed (preSniRel, preSniLen) directly when supplied to avoid re-parsing.
        /// </summary>
        public static bool TryFindSldBoundsNoAlloc(
            byte[] buf, int chOff, int chLen, int preSniRel, int preSniLen,
            out int hostRel, out int sldRel, out int endHostRel)
        {
            hostRel = -1;
            sldRel = -1;
            endHostRel = -1;
            if (buf == null || chOff < 0 || chLen <= 0 || chOff + chLen > buf.Length) return false;

            int hRel = -1;
            int hLen = 0;
            if (preSniRel >= 0 && preSniLen >= 3 && preSniRel + preSniLen <= chLen)
            {
                hRel = preSniRel;
                hLen = preSniLen;
            }
            else
            {
                if (chLen < 44 || buf[chOff] != 0x16 || buf[chOff + 1] != 0x03 || buf[chOff + 5] != 0x01)
                    return false;
                int end = chOff + chLen;
                int p = chOff + 5 + 4 + 2 + 32;
                if (p >= end) return false;
                int sidLen = buf[p++];
                if (sidLen > 32 || p + sidLen + 2 > end) return false;
                p += sidLen;
                int csLen = IpUtil.ToUInt16Be(buf, p);
                p += 2 + csLen;
                if (p + 1 > end) return false;
                int compLen = buf[p++];
                p += compLen;
                if (p + 2 > end) return false;
                int extTotal = IpUtil.ToUInt16Be(buf, p);
                p += 2;
                int extEnd = Math.Min(end, p + extTotal);
                while (p + 4 <= extEnd)
                {
                    ushort extType = IpUtil.ToUInt16Be(buf, p);
                    int extLen = IpUtil.ToUInt16Be(buf, p + 2);
                    int body = p + 4;
                    if (extType == 0x0000 && extLen >= 5 && body + extLen <= extEnd)
                    {
                        int hostLen = IpUtil.ToUInt16Be(buf, body + 3);
                        int candRel = (body - chOff) + 5;
                        if (hostLen >= 3 && candRel + hostLen <= chLen)
                        {
                            hRel = candRel;
                            hLen = hostLen;
                            break;
                        }
                    }
                    if (extLen < 0 || body + extLen > extEnd) break;
                    p = body + extLen;
                }
            }

            if (hRel < 0 || hLen < 3) return false;
            hostRel = hRel;
            endHostRel = hRel + hLen;
            int absStart = chOff + hRel;
            int absEnd = absStart + hLen;
            int lastDot = -1;
            for (int i = absEnd - 1; i > absStart; i--)
            {
                if (buf[i] == (byte)'.') { lastDot = i; break; }
            }
            if (lastDot > absStart)
            {
                int prevDot = -1;
                for (int i = lastDot - 1; i >= absStart; i--)
                {
                    if (buf[i] == (byte)'.') { prevDot = i; break; }
                }
                sldRel = prevDot >= absStart ? (prevDot + 1 - chOff) : hRel;
            }
            else
            {
                sldRel = hRel;
            }
            return true;
        }

        /// <summary>
        /// Secondary boundary-split SNI detector for PQ ClientHello Packet 2+:
        /// when the TLS SNI header landed near the tail of Seg 1 and only the domain suffix
        /// starts at the head of Seg 2, locates that ASCII domain span so Seg 2 still cuts the SLD.
        /// </summary>
        public static int[] FindSplitBoundarySniTailInContinuation(byte[] buf, int off, int len, out string hostname)
        {
            hostname = null;
            if (buf == null || off < 0 || len < 4 || off + len > buf.Length) return null;
            int scanLimit = off + Math.Min(len, 96);
            int bufEnd = off + len;
            for (int s = 0; s < SplitBoundaryTargetSuffixes.Length; s++)
            {
                string suffix = SplitBoundaryTargetSuffixes[s];
                int slen = suffix.Length;
                if (scanLimit - off < slen) continue;
                for (int i = off; i <= scanLimit - slen; i++)
                {
                    bool match = true;
                    for (int k = 0; k < slen; k++)
                    {
                        byte b = buf[i + k];
                        if (b >= 'A' && b <= 'Z') b = (byte)(b + 32);
                        if (b != (byte)suffix[k]) { match = false; break; }
                    }
                    if (!match) continue;

                    int start = i;
                    while (start > off)
                    {
                        int c = buf[start - 1] & 0xFF;
                        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                  (c >= '0' && c <= '9') || c == '.' || c == '-';
                        if (!ok) break;
                        start--;
                    }
                    int end = i + slen;
                    if (end < bufEnd)
                    {
                        int nextC = buf[end] & 0xFF;
                        if ((nextC >= 'a' && nextC <= 'z') || (nextC >= 'A' && nextC <= 'Z') || (nextC >= '0' && nextC <= '9'))
                            continue;
                    }
                    while (start < end && buf[start] == '.') start++;
                    if (end - start >= slen)
                    {
                        hostname = DecodeAsciiLower(buf, start, end - start);
                        return new int[] { start, end };
                    }
                }
            }
            return null;
        }

        [ThreadStatic]
        private static char[] t_sniChars;

        private static string DecodeAsciiLower(byte[] buf, int off, int len)
        {
            char[] c;
            if (len <= 256)
            {
                c = t_sniChars;
                if (c == null) { c = new char[256]; t_sniChars = c; }
            }
            else
            {
                c = new char[len];
            }
            for (int i = 0; i < len; i++)
            {
                int b = buf[off + i] & 0x7F;
                if (b >= 'A' && b <= 'Z') b += 32;
                c[i] = (char)b;
            }
            return new string(c, 0, len);
        }

        /// <summary>
        /// Detects TLS ServerHello / HelloRetryRequest (handshake type 0x02) across TLS records,
        /// skipping ChangeCipherSpec (0x14) compatibility records and tolerating split ServerHello.
        /// </summary>
        public static bool IsTlsServerHello(byte[] buf, int off, int len)
        {
            if (buf == null || len < 6 || off < 0 || off + len > buf.Length) return false;
            int p = off;
            int end = off + len;
            int records = 0;
            while (p + 6 <= end && records < 8)
            {
                records++;
                byte ct = buf[p];
                if (ct == 0x14 && p + 6 <= end && buf[p + 1] == 0x03)
                {
                    p += 6;
                    continue;
                }
                if (ct != 0x16 || buf[p + 1] != 0x03) break;
                int recLen = (buf[p + 3] << 8) | buf[p + 4];
                if (recLen < 4) break;
                if (buf[p + 5] == 0x02) return true;
                if (p + 5 + recLen > end) break;
                p += 5 + recLen;
            }

            int limit = Math.Min(end, off + 64);
            for (int i = off; i + 9 <= limit; i++)
            {
                if (buf[i] == 0x16 && buf[i + 1] == 0x03 &&
                    buf[i + 5] == 0x02 && buf[i + 6] == 0x03)
                {
                    return true;
                }
            }
            return false;
        }

        public static bool IsTlsAlert(byte[] buf, int off, int len)
        {
            return buf != null && len >= 7 && off >= 0 && off + 7 <= buf.Length &&
                   buf[off] == 0x15 && buf[off + 1] == 0x03;
        }

        public static bool IsFatalHandshakeTlsAlert(byte[] buf, int off, int len)
        {
            if (buf == null || len < 7 || off < 0 || off + 7 > buf.Length) return false;
            if (buf[off] != 0x15 || buf[off + 1] != 0x03 || buf[off + 5] != 2) return false;
            byte desc = buf[off + 6];
            return desc == 20 || desc == 40 || desc == 47 || desc == 50 || desc == 51 || desc == 70 || desc == 80;
        }

        private static readonly string[] HttpMethods = new string[]
        {
            "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "PATCH ", "OPTIONS "
        };

        public static bool IsHttpRequest(byte[] buf, int off, int len, out int hostValOff, out int hostValLen)
        {
            hostValOff = -1;
            hostValLen = 0;
            if (buf == null || len < 14 || off < 0 || off + len > buf.Length) return false;
            bool match = false;
            for (int m = 0; m < HttpMethods.Length; m++)
            {
                string meth = HttpMethods[m];
                if (len <= meth.Length) continue;
                bool ok = true;
                for (int i = 0; i < meth.Length; i++)
                {
                    if (buf[off + i] != (byte)meth[i]) { ok = false; break; }
                }
                if (ok) { match = true; break; }
            }
            if (!match) return false;

            int end = off + Math.Min(len, 1400);
            for (int i = off; i + 6 < end; i++)
            {
                if (buf[i] == (byte)'\n' &&
                    (buf[i + 1] == (byte)'H' || buf[i + 1] == (byte)'h') &&
                    (buf[i + 2] == (byte)'O' || buf[i + 2] == (byte)'o') &&
                    (buf[i + 3] == (byte)'S' || buf[i + 3] == (byte)'s') &&
                    (buf[i + 4] == (byte)'T' || buf[i + 4] == (byte)'t') &&
                    buf[i + 5] == (byte)':')
                {
                    int vs = i + 6;
                    while (vs < end && (buf[vs] == (byte)' ' || buf[vs] == (byte)'\t')) vs++;
                    int ve = vs;
                    while (ve < end && buf[ve] != (byte)'\r' && buf[ve] != (byte)'\n') ve++;
                    if (ve > vs)
                    {
                        hostValOff = vs;
                        hostValLen = ve - vs;
                    }
                    break;
                }
            }
            return true;
        }

        /// <summary>
        /// Recognizes both QUIC v1 Initial (version 0x00000001, type 00 -> 0xC0..0xCF)
        /// and QUIC v2 Initial (version 0x6B3343CF, type 01 -> 0xD0..0xDF, RFC 9369).
        /// </summary>
        public static bool IsQuicInitial(byte[] buf, int off, int len)
        {
            if (buf == null || len < 1200 || off < 0 || off + len > buf.Length) return false;
            byte b0 = buf[off];
            if ((b0 & 0xC0) != 0xC0) return false;
            uint ver = IpUtil.ToUInt32Be(buf, off + 1);
            int pktType = (b0 >> 4) & 0x03;
            if (ver == QuicVersion1) return pktType == 0;
            if (ver == QuicVersion2) return pktType == 1;
            return false;
        }

        public static bool IsQuicLongHeaderReply(byte[] buf, int off, int len)
        {
            if (buf == null || len < 18 || off < 0 || off + len > buf.Length) return false;
            if ((buf[off] & 0x80) == 0) return false;
            uint ver = IpUtil.ToUInt32Be(buf, off + 1);
            return ver != 0;
        }

        public static bool IsQuicDecoyEcho(byte[] buf, int off, int len)
        {
            if (buf == null || off < 0 || len < 10 || off + len > buf.Length) return false;
            if ((buf[off] & 0x80) == 0) return false;
            return buf[off + 5] == 4 &&
                   buf[off + 6] == 0xC0 &&
                   buf[off + 7] == 0x1E &&
                   buf[off + 8] == 0x51 &&
                   buf[off + 9] == 0x7A;
        }

        public static bool TryExtractQuicDcid(byte[] buf, int off, int len, out byte[] dcid, out byte[] scid, out uint version)
        {
            dcid = null;
            scid = null;
            version = 0;
            if (buf == null || len < 7 || off < 0 || off + len > buf.Length) return false;
            if ((buf[off] & 0x80) == 0) return false;
            version = IpUtil.ToUInt32Be(buf, off + 1);
            int dlen = buf[off + 5];
            if (dlen > 20 || off + 7 + dlen > off + len) return false;
            int slen = buf[off + 6 + dlen];
            if (slen > 20 || off + 7 + dlen + slen > off + len) return false;
            dcid = new byte[dlen];
            if (dlen > 0) Buffer.BlockCopy(buf, off + 6, dcid, 0, dlen);
            scid = new byte[slen];
            if (slen > 0) Buffer.BlockCopy(buf, off + 7 + dlen, scid, 0, slen);
            return true;
        }

        public static bool IsDiscordVoiceOrStunInit(byte[] buf, int off, int len)
        {
            if (buf == null || len < 17 || off < 0 || off + len > buf.Length) return false;
            if (len == 74 && buf[off] == 0x00 && buf[off + 1] == 0x01 && buf[off + 2] == 0x00 && buf[off + 3] == 0x46)
                return true; // Discord UDP IP Discovery
            if (len == 148 && buf[off] == 0x01 && buf[off + 1] == 0x00 && buf[off + 2] == 0x00 && buf[off + 3] == 0x00)
                return true; // WireGuard handshake initiation
            if (buf[off] == 0x16 && buf[off + 1] == 0xFE && (buf[off + 2] == 0xFD || buf[off + 2] == 0xFF))
                return true; // DTLS 1.2 / 1.0 handshake record (0x16FE)
            if (len >= 20)
            {
                uint cookie = IpUtil.ToUInt32Be(buf, off + 4);
                if (cookie == 0x2112A442u) return true; // STUN magic cookie
            }
            return false;
        }

        public static bool IsMtProtoInit(byte[] buf, int off, int len)
        {
            if (buf == null || len < 1 || off < 0 || off + len > buf.Length) return false;
            if (buf[off] == 0xEF) return true;
            if (len == 64 && buf[off] != 0x16 && buf[off] != 0x17 && buf[off] != (byte)'G' && buf[off] != (byte)'P')
                return true;
            return false;
        }
    }

    public sealed class PacketEmission
    {
        public byte[] Data;
        public int Length;
        public bool IsImpostor;
        public bool PreserveChecksum;
    }

    public static class DecoyRings
    {
        private const int TlsGoogleCap = 32;
        private const int TlsWhitelistCap = 32;
        private const int QuicMaxRuCap = 64;
        private const int QuicGoogleCap = 32;

        private static readonly byte[][] _tlsGoogle = new byte[TlsGoogleCap][];
        private static readonly byte[][] _tlsWhitelist = new byte[TlsWhitelistCap][];
        private static readonly byte[][] _quicMaxRu = new byte[QuicMaxRuCap][];
        private static readonly byte[][] _quicGoogle = new byte[QuicGoogleCap][];
        private static int _tlsGoogCur, _tlsGoogCount, _tlsGoogRefill;
        private static int _tlsWlCur, _tlsWlCount, _tlsWlRefill;
        private static int _qMaxCur, _qMaxCount, _qMaxRefill;
        private static int _qGoogCur, _qGoogCount, _qGoogRefill;

        // RFC 9001 Section 5.2 (QUIC v1)
        private static readonly byte[] QuicV1Salt = new byte[]
        {
            0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3,
            0x4D, 0x17, 0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD,
            0xCC, 0xBB, 0x7F, 0x0A
        };
        // RFC 9369 Section 3.3.1 (QUIC v2)
        private static readonly byte[] QuicV2Salt = new byte[]
        {
            0x0D, 0xED, 0xE3, 0xDE, 0xF7, 0x00, 0xA6, 0xDB,
            0x81, 0x93, 0x81, 0xBE, 0x6E, 0x26, 0x9D, 0xCB,
            0xF9, 0xBD, 0x2E, 0xD9
        };
        private static readonly byte[] LabelClientIn = Encoding.ASCII.GetBytes("client in");
        private static readonly byte[] LabelV1Key = Encoding.ASCII.GetBytes("quic key");
        private static readonly byte[] LabelV1Iv = Encoding.ASCII.GetBytes("quic iv");
        private static readonly byte[] LabelV1Hp = Encoding.ASCII.GetBytes("quic hp");
        private static readonly byte[] LabelV2Key = Encoding.ASCII.GetBytes("quicv2 key");
        private static readonly byte[] LabelV2Iv = Encoding.ASCII.GetBytes("quicv2 iv");
        private static readonly byte[] LabelV2Hp = Encoding.ASCII.GetBytes("quicv2 hp");

        // 4-bit Shoup reduction table for GCM right-shift-by-4 modulo x^128 + x^7 + x^2 + x + 1 (0xE1).
        private static readonly ushort[] ShoupR = BuildShoupR();

        public static readonly byte[] QuicDecoyMagicScid = { 0xC0, 0x1E, 0x51, 0x7A };

        private static readonly string[] DefaultWhitelist = { "max.ru", "vk.com", "gosuslugi.ru" };
        private static readonly byte[] FallbackTlsGoog = BuildFakeTlsClientHello("www.google.com", null);
        private static readonly byte[][] FallbackTlsWhitelist =
        {
            BuildFakeTlsClientHello("max.ru", null),
            BuildFakeTlsClientHello("vk.com", null),
            BuildFakeTlsClientHello("gosuslugi.ru", null)
        };
        private static readonly byte[] StaticQuicGoogleMagicScid = BuildQuicV1InitialMagicScid("www.google.com");
        private static readonly byte[] StaticTlsGoogle681 = BuildSyntheticTlsCh("www.google.com", 681);
        private static readonly byte[] StaticTlsMax664 = BuildSyntheticTlsCh("max.ru", 664);
        private static readonly uint StaticQuicGoogleMagicScidSum = Checksums.SumBytesPublic(0, StaticQuicGoogleMagicScid, 0, StaticQuicGoogleMagicScid.Length);
        private static readonly uint StaticTlsGoogle681Sum = Checksums.SumBytesPublic(0, StaticTlsGoogle681, 0, StaticTlsGoogle681.Length);
        private static readonly uint StaticTlsMax664Sum = Checksums.SumBytesPublic(0, StaticTlsMax664, 0, StaticTlsMax664.Length);

        public static byte[] GetStaticQuicGoogleDecoy() => StaticQuicGoogleMagicScid;
        public static byte[] GetStaticTlsGoogle681() => StaticTlsGoogle681;
        public static byte[] GetStaticTlsMax664() => StaticTlsMax664;
        public static uint GetStaticQuicGoogleDecoySum() => StaticQuicGoogleMagicScidSum;
        public static uint GetStaticTlsGoogle681Sum() => StaticTlsGoogle681Sum;
        public static uint GetStaticTlsMax664Sum() => StaticTlsMax664Sum;

        [ThreadStatic] private static Random _rng;
        internal static Random Rng()
        {
            Random r = _rng;
            if (r == null)
            {
                byte[] seed = new byte[4];
                using (var cr = RandomNumberGenerator.Create()) cr.GetBytes(seed);
                r = new Random(BitConverter.ToInt32(seed, 0));
                _rng = r;
            }
            return r;
        }

        private static ushort[] BuildShoupR()
        {
            ushort[] tbl = new ushort[16];
            for (int rem = 0; rem < 16; rem++)
            {
                ushort r = 0;
                for (int k = 0; k < 4; k++)
                {
                    if ((rem & (1 << k)) != 0)
                        r ^= (ushort)(0xE100 >> (3 - k));
                }
                tbl[rem] = r;
            }
            return tbl;
        }

        internal static void FillRandom(byte[] buf, int off, int len)
        {
            Random r = Rng();
            int end = off + len;
            for (int i = off; i < end; i++) buf[i] = (byte)r.Next(256);
        }

        public static void WarmSync(int tlsSlots = 8, int quicSlots = 16)
        {
            for (int i = 0; i < tlsSlots && i < TlsGoogleCap; i++)
            {
                if (Volatile.Read(ref _tlsGoogle[i]) == null)
                {
                    byte[] pkt = BuildFakeTlsClientHello("www.google.com", null);
                    if (Interlocked.CompareExchange(ref _tlsGoogle[i], pkt, null) == null)
                        Interlocked.Increment(ref _tlsGoogCount);
                }
            }
            for (int i = 0; i < tlsSlots && i < TlsWhitelistCap; i++)
            {
                if (Volatile.Read(ref _tlsWhitelist[i]) == null)
                {
                    string host = DefaultWhitelist[i % DefaultWhitelist.Length];
                    byte[] pkt = BuildFakeTlsClientHello(host, null);
                    if (Interlocked.CompareExchange(ref _tlsWhitelist[i], pkt, null) == null)
                        Interlocked.Increment(ref _tlsWlCount);
                }
            }
            for (int i = 0; i < quicSlots && i < QuicGoogleCap; i++)
            {
                if (Volatile.Read(ref _quicGoogle[i]) == null)
                {
                    byte[] pkt = BuildQuicV1InitialMagicScid("www.google.com");
                    if (Interlocked.CompareExchange(ref _quicGoogle[i], pkt, null) == null)
                        Interlocked.Increment(ref _qGoogCount);
                }
            }
            WarmAsync();
        }

        public static void WarmAsync()
        {
            ScheduleTlsGoogleRefill();
            ScheduleTlsWhitelistRefill();
            ScheduleQuicGoogleRefill();
        }

        private static void ScheduleTlsGoogleRefill()
        {
            if (Interlocked.CompareExchange(ref _tlsGoogRefill, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    for (int i = 0; i < TlsGoogleCap; i++)
                    {
                        if (Volatile.Read(ref _tlsGoogle[i]) == null)
                        {
                            byte[] pkt = BuildFakeTlsClientHello("www.google.com", null);
                            if (Interlocked.CompareExchange(ref _tlsGoogle[i], pkt, null) == null)
                                Interlocked.Increment(ref _tlsGoogCount);
                        }
                    }
                }
                catch { }
                finally { Interlocked.Exchange(ref _tlsGoogRefill, 0); }
            });
        }

        private static void ScheduleTlsWhitelistRefill()
        {
            if (Interlocked.CompareExchange(ref _tlsWlRefill, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    for (int i = 0; i < TlsWhitelistCap; i++)
                    {
                        if (Volatile.Read(ref _tlsWhitelist[i]) == null)
                        {
                            string host = DefaultWhitelist[i % DefaultWhitelist.Length];
                            byte[] pkt = BuildFakeTlsClientHello(host, null);
                            if (Interlocked.CompareExchange(ref _tlsWhitelist[i], pkt, null) == null)
                                Interlocked.Increment(ref _tlsWlCount);
                        }
                    }
                }
                catch { }
                finally { Interlocked.Exchange(ref _tlsWlRefill, 0); }
            });
        }

        private static void ScheduleQuicMaxRuRefill()
        {
            if (Interlocked.CompareExchange(ref _qMaxRefill, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    for (int i = 0; i < QuicMaxRuCap; i++)
                    {
                        if (Volatile.Read(ref _quicMaxRu[i]) == null)
                        {
                            byte[] pkt = BuildQuicV1Initial("max.ru");
                            if (Interlocked.CompareExchange(ref _quicMaxRu[i], pkt, null) == null)
                                Interlocked.Increment(ref _qMaxCount);
                        }
                    }
                }
                catch { }
                finally { Interlocked.Exchange(ref _qMaxRefill, 0); }
            });
        }

        private static void ScheduleQuicGoogleRefill()
        {
            if (Interlocked.CompareExchange(ref _qGoogRefill, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    for (int i = 0; i < QuicGoogleCap; i++)
                    {
                        if (Volatile.Read(ref _quicGoogle[i]) == null)
                        {
                            byte[] pkt = BuildQuicV1InitialMagicScid("www.google.com");
                            if (Interlocked.CompareExchange(ref _quicGoogle[i], pkt, null) == null)
                                Interlocked.Increment(ref _qGoogCount);
                        }
                    }
                }
                catch { }
                finally { Interlocked.Exchange(ref _qGoogRefill, 0); }
            });
        }

        public static byte[] TryDequeueTlsGoogle(byte[] dupSid = null)
        {
            int start = Interlocked.Increment(ref _tlsGoogCur);
            byte[] res = null;
            for (int k = 0; k < TlsGoogleCap; k++)
            {
                int idx = (start + k) & (TlsGoogleCap - 1);
                byte[] got = Interlocked.Exchange(ref _tlsGoogle[idx], null);
                if (got != null)
                {
                    int rem = Interlocked.Decrement(ref _tlsGoogCount);
                    if (rem < TlsGoogleCap / 2) ScheduleTlsGoogleRefill();
                    res = got;
                    break;
                }
            }
            if (res == null)
            {
                ScheduleTlsGoogleRefill();
                res = (byte[])FallbackTlsGoog.Clone();
                if (res.Length >= 43) FillRandom(res, 11, 32);
                if (res.Length >= 76 && res[43] == 32) FillRandom(res, 44, 32);
            }
            ApplyDupSid(res, dupSid);
            return res;
        }

        public static byte[] TryDequeueTlsWhitelist(string sni, byte[] dupSid = null)
        {
            int targetIdx = -1;
            if (!string.IsNullOrEmpty(sni))
            {
                for (int i = 0; i < DefaultWhitelist.Length; i++)
                {
                    if (string.Equals(sni, DefaultWhitelist[i], StringComparison.OrdinalIgnoreCase))
                    {
                        targetIdx = i;
                        break;
                    }
                }
                if (targetIdx < 0)
                    return BuildFakeTlsClientHello(sni, dupSid);
            }

            int start = Interlocked.Increment(ref _tlsWlCur);
            byte[] res = null;
            for (int k = 0; k < TlsWhitelistCap; k++)
            {
                int idx = (start + k) & (TlsWhitelistCap - 1);
                if (targetIdx >= 0 && (idx % DefaultWhitelist.Length) != targetIdx)
                    continue;
                byte[] got = Interlocked.Exchange(ref _tlsWhitelist[idx], null);
                if (got != null)
                {
                    int rem = Interlocked.Decrement(ref _tlsWlCount);
                    if (rem < TlsWhitelistCap / 2) ScheduleTlsWhitelistRefill();
                    res = got;
                    break;
                }
            }
            if (res == null)
            {
                ScheduleTlsWhitelistRefill();
                int fbIdx = targetIdx >= 0 ? targetIdx : ((start & 0x7FFFFFFF) % DefaultWhitelist.Length);
                res = (byte[])FallbackTlsWhitelist[fbIdx].Clone();
                if (res.Length >= 43) FillRandom(res, 11, 32);
                if (res.Length >= 76 && res[43] == 32) FillRandom(res, 44, 32);
            }
            ApplyDupSid(res, dupSid);
            return res;
        }

        public static byte[] TryDequeueQuicMaxRu()
        {
            int start = Interlocked.Increment(ref _qMaxCur);
            for (int k = 0; k < QuicMaxRuCap; k++)
            {
                int idx = (start + k) & (QuicMaxRuCap - 1);
                byte[] got = Interlocked.Exchange(ref _quicMaxRu[idx], null);
                if (got != null)
                {
                    if (Interlocked.Decrement(ref _qMaxCount) < QuicMaxRuCap / 2) ScheduleQuicMaxRuRefill();
                    return got;
                }
            }
            ScheduleQuicMaxRuRefill();
            return BuildQuicV1Initial("max.ru");
        }

        public static byte[] TryDequeueQuicGoogle()
        {
            int start = Interlocked.Increment(ref _qGoogCur);
            for (int k = 0; k < QuicGoogleCap; k++)
            {
                int idx = (start + k) & (QuicGoogleCap - 1);
                byte[] got = Interlocked.Exchange(ref _quicGoogle[idx], null);
                if (got != null)
                {
                    if (Interlocked.Decrement(ref _qGoogCount) < QuicGoogleCap / 2) ScheduleQuicGoogleRefill();
                    return got;
                }
            }
            ScheduleQuicGoogleRefill();
            return BuildQuicV1InitialMagicScid("www.google.com");
        }

        private static void ApplyDupSid(byte[] ch, byte[] dupSid)
        {
            if (dupSid != null && dupSid.Length == 32 && ch != null && ch.Length >= 76 && ch[43] == 32)
                Buffer.BlockCopy(dupSid, 0, ch, 44, 32);
        }

        public static byte[] BuildSyntheticTlsCh(string sni, int targetLen)
        {
            string host = string.IsNullOrWhiteSpace(sni) ? "www.google.com" : sni.Trim();
            byte[] hostBytes = Encoding.ASCII.GetBytes(host);
            uint seed = unchecked((uint)(targetLen * 2654435761u));
            for (int i = 0; i < hostBytes.Length; i++)
                seed = unchecked(seed * 131u + hostBytes[i]);
            if (seed == 0) seed = 0x6D2B79F5u;

            byte[] rnd = new byte[32];
            byte[] sid = new byte[32];
            byte[] pub = new byte[32];
            for (int i = 0; i < 32; i++)
            {
                seed = unchecked(seed * 1664525u + 1013904223u);
                rnd[i] = (byte)(seed >> 24);
                seed = unchecked(seed * 1664525u + 1013904223u);
                sid[i] = (byte)(seed >> 24);
                seed = unchecked(seed * 1664525u + 1013904223u);
                pub[i] = (byte)(seed >> 24);
            }

            using (var exts = new MemoryStream(Math.Max(256, targetLen)))
            {
                // server_name (0x0000)
                WriteExt(exts, 0x0000, ms =>
                {
                    WriteU16(ms, 3 + hostBytes.Length);
                    ms.WriteByte(0);
                    WriteU16(ms, hostBytes.Length);
                    ms.Write(hostBytes, 0, hostBytes.Length);
                });
                // ec_point_formats (0x000b)
                WriteExt(exts, 0x000b, ms => { ms.WriteByte(1); ms.WriteByte(0); });
                // supported_groups (0x000a): x25519, secp256r1, secp384r1
                WriteExt(exts, 0x000a, ms =>
                {
                    WriteU16(ms, 6);
                    WriteU16(ms, 0x001D); WriteU16(ms, 0x0017); WriteU16(ms, 0x0018);
                });
                // session_ticket (0x0023)
                WriteExt(exts, 0x0023, ms => { });
                // ALPN (0x0010): h2, http/1.1
                WriteExt(exts, 0x0010, ms =>
                {
                    WriteU16(ms, 12);
                    ms.WriteByte(2); ms.WriteByte((byte)'h'); ms.WriteByte((byte)'2');
                    ms.WriteByte(8);
                    byte[] h1 = Encoding.ASCII.GetBytes("http/1.1");
                    ms.Write(h1, 0, h1.Length);
                });
                // signature_algorithms (0x000d)
                WriteExt(exts, 0x000d, ms =>
                {
                    WriteU16(ms, 16);
                    WriteU16(ms, 0x0403); WriteU16(ms, 0x0804); WriteU16(ms, 0x0401); WriteU16(ms, 0x0503);
                    WriteU16(ms, 0x0805); WriteU16(ms, 0x0501); WriteU16(ms, 0x0806); WriteU16(ms, 0x0601);
                });
                // supported_versions (0x002b): TLS 1.3 + TLS 1.2
                WriteExt(exts, 0x002b, ms =>
                {
                    ms.WriteByte(4);
                    WriteU16(ms, 0x0304); WriteU16(ms, 0x0303);
                });
                // psk_key_exchange_modes (0x002d): psk_dhe_ke
                WriteExt(exts, 0x002d, ms => { ms.WriteByte(1); ms.WriteByte(1); });
                // key_share (0x0033): x25519 (32B deterministic)
                WriteExt(exts, 0x0033, ms =>
                {
                    WriteU16(ms, 36);
                    WriteU16(ms, 0x001D); WriteU16(ms, 32);
                    ms.Write(pub, 0, 32);
                });

                // record(5) + hs(4) + legacy_ver(2) + rnd(32) + sidLen(1) + sid(32) + csLen(2) + cs(30) + comp(2) + extTotal(2)
                const int csBytesLen = 30;
                int fixedLen = 5 + 4 + 2 + 32 + 1 + sid.Length + 2 + csBytesLen + 2 + 2;
                int padPayload = targetLen - fixedLen - (int)exts.Length - 4;
                if (padPayload >= 0)
                {
                    byte[] pad = new byte[padPayload];
                    WriteExt(exts, 0x0015, ms =>
                    {
                        if (pad.Length > 0) ms.Write(pad, 0, pad.Length);
                    });
                }

                byte[] extBytes = exts.ToArray();
                using (var body = new MemoryStream(128 + extBytes.Length))
                {
                    body.WriteByte(0x03); body.WriteByte(0x03);
                    body.Write(rnd, 0, 32);
                    body.WriteByte((byte)sid.Length);
                    body.Write(sid, 0, sid.Length);
                    WriteU16(body, csBytesLen);
                    WriteU16(body, 0x1301); WriteU16(body, 0x1302); WriteU16(body, 0x1303);
                    WriteU16(body, 0xC02B); WriteU16(body, 0xC02F); WriteU16(body, 0xC02C); WriteU16(body, 0xC030);
                    WriteU16(body, 0xCCA9); WriteU16(body, 0xCCA8); WriteU16(body, 0xC013); WriteU16(body, 0xC014);
                    WriteU16(body, 0x009C); WriteU16(body, 0x009D); WriteU16(body, 0x002F); WriteU16(body, 0x0035);
                    body.WriteByte(1); body.WriteByte(0);
                    WriteU16(body, extBytes.Length);
                    body.Write(extBytes, 0, extBytes.Length);
                    byte[] bBytes = body.ToArray();
                    byte[] rec = new byte[5 + 4 + bBytes.Length];
                    rec[0] = 0x16;
                    rec[1] = 0x03;
                    rec[2] = 0x01;
                    IpUtil.WriteUInt16Be(rec, 3, (ushort)(4 + bBytes.Length));
                    rec[5] = 0x01;
                    rec[6] = (byte)((bBytes.Length >> 16) & 0xFF);
                    rec[7] = (byte)((bBytes.Length >> 8) & 0xFF);
                    rec[8] = (byte)(bBytes.Length & 0xFF);
                    Buffer.BlockCopy(bBytes, 0, rec, 9, bBytes.Length);
                    return rec;
                }
            }
        }

        public static byte[] BuildFakeTlsClientHello(string sni, byte[] dupSessionId = null)
        {
            string host = string.IsNullOrWhiteSpace(sni) ? "www.google.com" : sni.Trim();
            byte[] hs = BuildTlsHandshakeClientHello(host, dupSessionId, false);
            byte[] rec = new byte[5 + hs.Length];
            rec[0] = 0x16;
            rec[1] = 0x03;
            rec[2] = 0x01;
            IpUtil.WriteUInt16Be(rec, 3, (ushort)hs.Length);
            Buffer.BlockCopy(hs, 0, rec, 5, hs.Length);
            return rec;
        }

        private static byte[] BuildTlsHandshakeClientHello(string host, byte[] dupSid, bool isQuic, byte[] quicScid = null)
        {
            byte[] hostBytes = Encoding.ASCII.GetBytes(host);
            byte[] rnd = new byte[32];
            FillRandom(rnd, 0, 32);
            byte[] sid = new byte[isQuic ? 0 : 32];
            if (!isQuic)
            {
                if (dupSid != null && dupSid.Length == 32) Buffer.BlockCopy(dupSid, 0, sid, 0, 32);
                else FillRandom(sid, 0, 32);
            }

            using (var exts = new MemoryStream(512))
            {
                if (!isQuic) WriteExt(exts, 0x0A0A, ms => { });
                WriteExt(exts, 0x0000, ms =>
                {
                    WriteU16(ms, 3 + hostBytes.Length);
                    ms.WriteByte(0);
                    WriteU16(ms, hostBytes.Length);
                    ms.Write(hostBytes, 0, hostBytes.Length);
                });
                if (!isQuic)
                {
                    WriteExt(exts, 0x0017, ms => { });
                    WriteExt(exts, 0xFF01, ms => { ms.WriteByte(0); });
                }
                WriteExt(exts, 0x000a, ms =>
                {
                    if (isQuic)
                    {
                        WriteU16(ms, 4); WriteU16(ms, 0x001D); WriteU16(ms, 0x0017);
                    }
                    else
                    {
                        WriteU16(ms, 8);
                        WriteU16(ms, 0x1A1A); WriteU16(ms, 0x001D); WriteU16(ms, 0x0017); WriteU16(ms, 0x0018);
                    }
                });
                if (!isQuic)
                {
                    WriteExt(exts, 0x000b, ms => { ms.WriteByte(1); ms.WriteByte(0); });
                    WriteExt(exts, 0x0023, ms => { });
                }
                WriteExt(exts, 0x000d, ms =>
                {
                    if (isQuic)
                    {
                        WriteU16(ms, 8);
                        WriteU16(ms, 0x0403); WriteU16(ms, 0x0804); WriteU16(ms, 0x0401); WriteU16(ms, 0x0503);
                    }
                    else
                    {
                        WriteU16(ms, 16);
                        WriteU16(ms, 0x0403); WriteU16(ms, 0x0804); WriteU16(ms, 0x0401); WriteU16(ms, 0x0503);
                        WriteU16(ms, 0x0805); WriteU16(ms, 0x0501); WriteU16(ms, 0x0806); WriteU16(ms, 0x0601);
                    }
                });
                if (isQuic)
                {
                    byte[] alpn = Encoding.ASCII.GetBytes("h3");
                    WriteExt(exts, 0x0010, ms =>
                    {
                        WriteU16(ms, 1 + alpn.Length);
                        ms.WriteByte((byte)alpn.Length);
                        ms.Write(alpn, 0, alpn.Length);
                    });
                    WriteExt(exts, 0x002b, ms => { ms.WriteByte(2); WriteU16(ms, 0x0304); });
                    byte[] pub = new byte[32];
                    FillRandom(pub, 0, 32);
                    WriteExt(exts, 0x0033, ms =>
                    {
                        WriteU16(ms, 36); WriteU16(ms, 0x001D); WriteU16(ms, 32);
                        ms.Write(pub, 0, 32);
                    });
                    WriteExt(exts, 0x0039, ms =>
                    {
                        // Full RFC 9000 Section 18.2 QUIC Transport Parameters
                        WriteQuicTpVarInt(ms, 0x01, 30000);   // max_idle_timeout = 30000 ms
                        WriteQuicTpVarInt(ms, 0x03, 1472);    // max_udp_payload_size = 1472
                        WriteQuicTpVarInt(ms, 0x04, 1048576); // initial_max_data = 1 MB
                        WriteQuicTpVarInt(ms, 0x05, 524288);  // initial_max_stream_data_bidi_local
                        WriteQuicTpVarInt(ms, 0x06, 524288);  // initial_max_stream_data_bidi_remote
                        WriteQuicTpVarInt(ms, 0x07, 524288);  // initial_max_stream_data_uni
                        WriteQuicTpVarInt(ms, 0x08, 100);     // initial_max_streams_bidi
                        WriteQuicTpVarInt(ms, 0x09, 100);     // initial_max_streams_uni
                        int scidLen = quicScid != null ? quicScid.Length : 0;
                        WriteQuicVarInt(ms, 0x0f);            // initial_source_connection_id (mandatory RFC 9000 §7.3)
                        WriteQuicVarInt(ms, scidLen);
                        if (scidLen > 0)
                            ms.Write(quicScid, 0, scidLen);
                    });
                }
                else
                {
                    WriteExt(exts, 0x0010, ms =>
                    {
                        WriteU16(ms, 12);
                        ms.WriteByte(2); ms.WriteByte((byte)'h'); ms.WriteByte((byte)'2');
                        ms.WriteByte(8);
                        byte[] h1 = Encoding.ASCII.GetBytes("http/1.1");
                        ms.Write(h1, 0, h1.Length);
                    });
                    WriteExt(exts, 0x0005, ms => { ms.WriteByte(1); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); });
                    WriteExt(exts, 0x002D, ms => { ms.WriteByte(1); ms.WriteByte(1); });
                    WriteExt(exts, 0x002B, ms => { ms.WriteByte(6); WriteU16(ms, 0x1A1A); WriteU16(ms, 0x0304); WriteU16(ms, 0x0303); });
                    WriteExt(exts, 0x001B, ms => { ms.WriteByte(2); WriteU16(ms, 0x0002); });
                    byte[] pub = new byte[32];
                    FillRandom(pub, 0, 32);
                    WriteExt(exts, 0x0033, ms =>
                    {
                        WriteU16(ms, 41);
                        WriteU16(ms, 0x1A1A); WriteU16(ms, 1); ms.WriteByte(0);
                        WriteU16(ms, 0x001D); WriteU16(ms, 32);
                        ms.Write(pub, 0, 32);
                    });
                    WriteExt(exts, 0xFAFA, ms => { ms.WriteByte(0); });
                    // Pad TLS ClientHello record to 517 bytes (realistic Chrome TLS 1.3 decoy footprint).
                    const int targetRecLen = 517;
                    int csBytesLen = 32;
                    int fixedLen = 5 + 4 + 2 + 32 + 1 + sid.Length + 2 + csBytesLen + 2 + 2;
                    int padPayload = targetRecLen - fixedLen - (int)exts.Length - 4;
                    if (padPayload > 0)
                    {
                        byte[] pad = new byte[padPayload];
                        WriteExt(exts, 0x0015, ms => { ms.Write(pad, 0, pad.Length); });
                    }
                }

                byte[] extBytes = exts.ToArray();
                using (var body = new MemoryStream(128 + extBytes.Length))
                {
                    body.WriteByte(0x03); body.WriteByte(0x03);
                    body.Write(rnd, 0, 32);
                    body.WriteByte((byte)sid.Length);
                    if (sid.Length > 0) body.Write(sid, 0, sid.Length);
                    if (isQuic)
                    {
                        WriteU16(body, 6);
                        WriteU16(body, 0x1301); WriteU16(body, 0x1302); WriteU16(body, 0x1303);
                    }
                    else
                    {
                        WriteU16(body, 32);
                        WriteU16(body, 0x1A1A); WriteU16(body, 0x1301); WriteU16(body, 0x1302); WriteU16(body, 0x1303);
                        WriteU16(body, 0xC02B); WriteU16(body, 0xC02F); WriteU16(body, 0xC02C); WriteU16(body, 0xC030);
                        WriteU16(body, 0xCCA9); WriteU16(body, 0xCCA8); WriteU16(body, 0xC013); WriteU16(body, 0xC014);
                        WriteU16(body, 0x009C); WriteU16(body, 0x009D); WriteU16(body, 0x002F); WriteU16(body, 0x0035);
                    }
                    body.WriteByte(1); body.WriteByte(0);
                    WriteU16(body, extBytes.Length);
                    body.Write(extBytes, 0, extBytes.Length);
                    byte[] bBytes = body.ToArray();
                    byte[] hs = new byte[4 + bBytes.Length];
                    hs[0] = 0x01;
                    hs[1] = (byte)((bBytes.Length >> 16) & 0xFF);
                    hs[2] = (byte)((bBytes.Length >> 8) & 0xFF);
                    hs[3] = (byte)(bBytes.Length & 0xFF);
                    Buffer.BlockCopy(bBytes, 0, hs, 4, bBytes.Length);
                    return hs;
                }
            }
        }

        private static void WriteU16(Stream s, int v)
        {
            s.WriteByte((byte)((v >> 8) & 0xFF));
            s.WriteByte((byte)(v & 0xFF));
        }

        private static void WriteQuicVarInt(Stream s, int v)
        {
            if (v <= 0x3F)
            {
                s.WriteByte((byte)v);
            }
            else if (v <= 0x3FFF)
            {
                s.WriteByte((byte)(0x40 | ((v >> 8) & 0x3F)));
                s.WriteByte((byte)(v & 0xFF));
            }
            else
            {
                s.WriteByte((byte)(0x80 | ((v >> 24) & 0x3F)));
                s.WriteByte((byte)((v >> 16) & 0xFF));
                s.WriteByte((byte)((v >> 8) & 0xFF));
                s.WriteByte((byte)(v & 0xFF));
            }
        }

        private static void WriteQuicTpVarInt(Stream s, int id, int val)
        {
            int vLen = val <= 0x3F ? 1 : (val <= 0x3FFF ? 2 : 4);
            WriteQuicVarInt(s, id);
            WriteQuicVarInt(s, vLen);
            WriteQuicVarInt(s, val);
        }

        private static void WriteExt(Stream s, ushort type, Action<MemoryStream> writeBody)
        {
            using (var inner = new MemoryStream(64))
            {
                writeBody(inner);
                byte[] d = inner.ToArray();
                WriteU16(s, type);
                WriteU16(s, d.Length);
                s.Write(d, 0, d.Length);
            }
        }

        public static byte[] BuildQuicV1InitialZeroScid(string sni)
        {
            byte[] dcid = new byte[8];
            FillRandom(dcid, 0, dcid.Length);
            return BuildQuicInitialForDcid(sni, dcid, new byte[0], TlsAndQuicParser.QuicVersion1);
        }

        public static byte[] BuildQuicV1InitialMagicScid(string sni)
        {
            byte[] dcid = new byte[8];
            FillRandom(dcid, 0, dcid.Length);
            return BuildQuicInitialForDcid(sni, dcid, QuicDecoyMagicScid, TlsAndQuicParser.QuicVersion1);
        }

        public static byte[] BuildQuicV1Initial(string sni)
        {
            byte[] dcid = new byte[8 + Rng().Next(0, 9)];
            byte[] scid = new byte[Rng().Next(0, 4) == 0 ? 0 : 4 + Rng().Next(0, 5)];
            FillRandom(dcid, 0, dcid.Length);
            if (scid.Length > 0) FillRandom(scid, 0, scid.Length);
            return BuildQuicInitialForDcid(sni, dcid, scid, TlsAndQuicParser.QuicVersion1);
        }

        public static byte[] BuildQuicV1InitialForDcid(string sni, byte[] dcid, byte[] scid)
        {
            return BuildQuicInitialForDcid(sni, dcid, scid, TlsAndQuicParser.QuicVersion1);
        }

        /// <summary>
        /// Builds a cryptographically valid QUIC v1 (0x00000001) or QUIC v2 (0x6B3343CF, RFC 9369)
        /// Initial packet encrypted with initial secrets derived from the supplied real DCID.
        /// Used solely as a short-lived decoy protected by deliberately invalid UDP checksum (and optional low TTL).
        /// </summary>
        public static byte[] BuildQuicInitialForDcid(string sni, byte[] dcid, byte[] scid, uint version)
        {
            bool isV2 = (version == TlsAndQuicParser.QuicVersion2);
            uint wireVersion = isV2 ? TlsAndQuicParser.QuicVersion2 : TlsAndQuicParser.QuicVersion1;
            if (dcid == null || dcid.Length == 0)
            {
                dcid = new byte[8 + Rng().Next(0, 9)];
                FillRandom(dcid, 0, dcid.Length);
                if (scid == null)
                {
                    scid = new byte[4 + Rng().Next(0, 5)];
                    FillRandom(scid, 0, scid.Length);
                }
            }
            else
            {
                dcid = (byte[])dcid.Clone();
                scid = scid == null ? new byte[0] : (byte[])scid.Clone();
            }

            byte[] ch = BuildTlsHandshakeClientHello(string.IsNullOrWhiteSpace(sni) ? "www.google.com" : sni, null, true, scid);
            const int totalPacketLen = 1200;
            const int pnLen = 4;

            int hdrPrefixLen = 1 + 4 + 1 + dcid.Length + 1 + scid.Length + 1 + 2;
            int cipherAndTagLen = totalPacketLen - hdrPrefixLen - pnLen;
            int plaintextLen = cipherAndTagLen - 16;

            byte[] pkt = new byte[totalPacketLen];
            // v1: Long header, fixed=1, Initial type=00, pnLen=4 (PN=0x00000000) -> 0xC3
            // v2: Long header, fixed=1, Initial type=01, pnLen=4 (PN=0x00000000) -> 0xD3 (RFC 9369)
            pkt[0] = isV2 ? (byte)0xD3 : (byte)0xC3;
            IpUtil.WriteUInt32Be(pkt, 1, wireVersion);
            pkt[5] = (byte)dcid.Length;
            Buffer.BlockCopy(dcid, 0, pkt, 6, dcid.Length);
            pkt[6 + dcid.Length] = (byte)scid.Length;
            if (scid.Length > 0) Buffer.BlockCopy(scid, 0, pkt, 7 + dcid.Length, scid.Length);
            pkt[7 + dcid.Length + scid.Length] = 0; // token length = 0
            int remLenField = pnLen + cipherAndTagLen;
            pkt[8 + dcid.Length + scid.Length] = (byte)(0x40 | ((remLenField >> 8) & 0x3F));
            pkt[9 + dcid.Length + scid.Length] = (byte)(remLenField & 0xFF);
            int pnOff = hdrPrefixLen;
            // PN = 0 (4 bytes 0x00000000 at pkt[pnOff .. pnOff + 3])

            byte[] plain = new byte[plaintextLen];
            plain[0] = 0x06; // CRYPTO frame
            plain[1] = 0x00; // offset 0
            plain[2] = (byte)(0x40 | ((ch.Length >> 8) & 0x3F));
            plain[3] = (byte)(ch.Length & 0xFF);
            Buffer.BlockCopy(ch, 0, plain, 4, ch.Length);

            byte[] salt = isV2 ? QuicV2Salt : QuicV1Salt;
            byte[] keyLabel = isV2 ? LabelV2Key : LabelV1Key;
            byte[] ivLabel = isV2 ? LabelV2Iv : LabelV1Iv;
            byte[] hpLabel = isV2 ? LabelV2Hp : LabelV1Hp;

            byte[] initSecret = HkdfExtract(salt, dcid);
            byte[] clientSecret = HkdfExpandLabel(initSecret, LabelClientIn, 32);
            byte[] key = HkdfExpandLabel(clientSecret, keyLabel, 16);
            byte[] iv = HkdfExpandLabel(clientSecret, ivLabel, 12);
            byte[] hp = HkdfExpandLabel(clientSecret, hpLabel, 16);

            // Nonce = IV XOR left-padded PN (PN == 0 -> nonce == iv)
            byte[] nonce = (byte[])iv.Clone();
            byte[] aad = new byte[hdrPrefixLen + pnLen];
            Buffer.BlockCopy(pkt, 0, aad, 0, aad.Length);

            byte[] ct = Aes128GcmEncrypt(key, nonce, plain, aad);
            Buffer.BlockCopy(ct, 0, pkt, hdrPrefixLen + pnLen, ct.Length);

            byte[] sample = new byte[16];
            Buffer.BlockCopy(pkt, pnOff + 4, sample, 0, 16);
            byte[] mask = Aes128EcbEncryptBlock(hp, sample);
            pkt[0] ^= (byte)(mask[0] & 0x0F);
            pkt[pnOff] ^= mask[1];
            pkt[pnOff + 1] ^= mask[2];
            pkt[pnOff + 2] ^= mask[3];
            pkt[pnOff + 3] ^= mask[4];
            return pkt;
        }

        private static byte[] HkdfExtract(byte[] salt, byte[] ikm)
        {
            using (var hmac = new HMACSHA256(salt))
                return hmac.ComputeHash(ikm);
        }

        private static byte[] HkdfExpandLabel(byte[] secret, byte[] label, int outLen)
        {
            byte[] prefix = Encoding.ASCII.GetBytes("tls13 ");
            byte[] info = new byte[2 + 1 + prefix.Length + label.Length + 1 + 1];
            info[0] = (byte)(outLen >> 8);
            info[1] = (byte)(outLen & 0xFF);
            info[2] = (byte)(prefix.Length + label.Length);
            Buffer.BlockCopy(prefix, 0, info, 3, prefix.Length);
            Buffer.BlockCopy(label, 0, info, 3 + prefix.Length, label.Length);
            info[3 + prefix.Length + label.Length] = 0;
            info[info.Length - 1] = 1;
            using (var hmac = new HMACSHA256(secret))
            {
                byte[] full = hmac.ComputeHash(info);
                byte[] outb = new byte[outLen];
                Buffer.BlockCopy(full, 0, outb, 0, outLen);
                return outb;
            }
        }

        private static byte[] Aes128EcbEncryptBlock(byte[] key, byte[] block16)
        {
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (var enc = aes.CreateEncryptor())
                    return enc.TransformFinalBlock(block16, 0, 16);
            }
        }

        private static byte[] Aes128GcmEncrypt(byte[] key, byte[] nonce12, byte[] plain, byte[] aad)
        {
            byte[] hBytes = Aes128EcbEncryptBlock(key, new byte[16]);
            ulong[] mHi = new ulong[16];
            ulong[] mLo = new ulong[16];
            BuildShoupTable4(hBytes, mHi, mLo);

            byte[] j0 = new byte[16];
            Buffer.BlockCopy(nonce12, 0, j0, 0, 12);
            j0[15] = 1;

            byte[] ct = new byte[plain.Length + 16];
            byte[] ctr = (byte[])j0.Clone();
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (var enc = aes.CreateEncryptor())
                {
                    byte[] ks = new byte[16];
                    for (int off = 0; off < plain.Length; off += 16)
                    {
                        Inc32(ctr);
                        enc.TransformBlock(ctr, 0, 16, ks, 0);
                        int take = Math.Min(16, plain.Length - off);
                        for (int i = 0; i < take; i++) ct[off + i] = (byte)(plain[off + i] ^ ks[i]);
                    }
                    byte[] s = GHashShoup4(mHi, mLo, aad, ct, plain.Length);
                    byte[] ej0 = new byte[16];
                    enc.TransformBlock(j0, 0, 16, ej0, 0);
                    for (int i = 0; i < 16; i++) ct[plain.Length + i] = (byte)(s[i] ^ ej0[i]);
                }
            }
            return ct;
        }

        private static void Inc32(byte[] b)
        {
            for (int i = 15; i >= 12; i--)
            {
                if (++b[i] != 0) break;
            }
        }

        /// <summary>
        /// Precomputes a 4-bit (16-entry) Shoup GF(2^128) multiplication table for hash subkey H.
        /// Mathematically identical to bit-by-bit GCM Gf128Mul while cutting inner-loop work by ~8x.
        /// </summary>
        private static void BuildShoupTable4(byte[] h, ulong[] mHi, ulong[] mLo)
        {
            ulong hi = IpUtil.ToUInt64Be(h, 0);
            ulong lo = IpUtil.ToUInt64Be(h, 8);
            mHi[0] = 0UL;
            mLo[0] = 0UL;
            mHi[8] = hi;
            mLo[8] = lo;

            for (int bit = 4; bit >= 1; bit >>= 1)
            {
                ulong lsb = lo & 1UL;
                lo = (lo >> 1) | (hi << 63);
                hi >>= 1;
                if (lsb != 0UL) hi ^= 0xE100000000000000UL;
                mHi[bit] = hi;
                mLo[bit] = lo;
            }

            for (int i = 1; i < 16; i++)
            {
                int lsbBit = i & -i;
                if (lsbBit == i) continue;
                int rest = i ^ lsbBit;
                mHi[i] = mHi[rest] ^ mHi[lsbBit];
                mLo[i] = mLo[rest] ^ mLo[lsbBit];
            }
        }

        private static void Gf128MulShoup4(ref ulong xHi, ref ulong xLo, ulong[] mHi, ulong[] mLo)
        {
            ulong zHi = 0UL;
            ulong zLo = 0UL;
            for (int i = 0; i < 8; i++)
            {
                int loNib = (int)((xLo >> (i * 8)) & 0xFUL);
                int hiNib = (int)((xLo >> (i * 8 + 4)) & 0xFUL);

                int rem = (int)(zLo & 0xFUL);
                zLo = (zLo >> 4) | (zHi << 60);
                zHi = (zHi >> 4) ^ ((ulong)ShoupR[rem] << 48);
                zHi ^= mHi[loNib];
                zLo ^= mLo[loNib];

                rem = (int)(zLo & 0xFUL);
                zLo = (zLo >> 4) | (zHi << 60);
                zHi = (zHi >> 4) ^ ((ulong)ShoupR[rem] << 48);
                zHi ^= mHi[hiNib];
                zLo ^= mLo[hiNib];
            }
            for (int i = 0; i < 8; i++)
            {
                int loNib = (int)((xHi >> (i * 8)) & 0xFUL);
                int hiNib = (int)((xHi >> (i * 8 + 4)) & 0xFUL);

                int rem = (int)(zLo & 0xFUL);
                zLo = (zLo >> 4) | (zHi << 60);
                zHi = (zHi >> 4) ^ ((ulong)ShoupR[rem] << 48);
                zHi ^= mHi[loNib];
                zLo ^= mLo[loNib];

                rem = (int)(zLo & 0xFUL);
                zLo = (zLo >> 4) | (zHi << 60);
                zHi = (zHi >> 4) ^ ((ulong)ShoupR[rem] << 48);
                zHi ^= mHi[hiNib];
                zLo ^= mLo[hiNib];
            }
            xHi = zHi;
            xLo = zLo;
        }

        private static byte[] GHashShoup4(ulong[] mHi, ulong[] mLo, byte[] aad, byte[] ct, int ctLen)
        {
            ulong xHi = 0UL;
            ulong xLo = 0UL;
            byte[] blk = new byte[16];

            for (int i = 0; i < aad.Length; i += 16)
            {
                Array.Clear(blk, 0, 16);
                Buffer.BlockCopy(aad, i, blk, 0, Math.Min(16, aad.Length - i));
                xHi ^= IpUtil.ToUInt64Be(blk, 0);
                xLo ^= IpUtil.ToUInt64Be(blk, 8);
                Gf128MulShoup4(ref xHi, ref xLo, mHi, mLo);
            }
            for (int i = 0; i < ctLen; i += 16)
            {
                Array.Clear(blk, 0, 16);
                Buffer.BlockCopy(ct, i, blk, 0, Math.Min(16, ctLen - i));
                xHi ^= IpUtil.ToUInt64Be(blk, 0);
                xLo ^= IpUtil.ToUInt64Be(blk, 8);
                Gf128MulShoup4(ref xHi, ref xLo, mHi, mLo);
            }

            xHi ^= (ulong)aad.Length * 8UL;
            xLo ^= (ulong)ctLen * 8UL;
            Gf128MulShoup4(ref xHi, ref xLo, mHi, mLo);

            byte[] outTag = new byte[16];
            IpUtil.WriteUInt64Be(outTag, 0, xHi);
            IpUtil.WriteUInt64Be(outTag, 8, xLo);
            return outTag;
        }
    }

    public static class DesyncBuilder
    {
        public const int MaxSegPayload = 1200;
        public const int MaxNullGateChunk = 1360;
        private const int MaxSeqOvlPrefixLen = 681;
        public const uint BadAckDelta = 0x40000000u;
        internal const uint BadAckDeltaForTest = BadAckDelta;
        private const int BadTsDelta = -600000;
        private static readonly byte[] NullPrelude4 = { 0, 0, 0, 0 };
        private static readonly byte[] ZeroFakeBuf = new byte[MaxNullGateChunk];

        /// <summary>
        /// Stream-exact, MTU-safe (&lt;=1200B payload), MD5-free TCP TLS desync for ClientHello Segment 1.
        /// Every real byte at sequence >= pkt.TcpSeq reconstructs byte-for-byte regardless of arrival order.
        /// </summary>
        private static readonly byte[] HostFakePadBytes = BuildHostFakePadBytes();
        private static readonly byte[] MaxRuDecoyTemplate = DecoyRings.BuildFakeTlsClientHello("max.ru", null);
        private static readonly byte[] SeqOvlGoogleTemplate = DecoyRings.BuildFakeTlsClientHello("www.google.com", null);
        private static readonly uint SeqOvlGoogleFixedTailSum =
            SeqOvlGoogleTemplate != null && SeqOvlGoogleTemplate.Length >= 76
                ? Checksums.SumBytesPublic(0, SeqOvlGoogleTemplate, 0, 10) +
                  Checksums.SumBytesPublic(0, SeqOvlGoogleTemplate, 76, SeqOvlGoogleTemplate.Length - 76)
                : 0u;
        [ThreadStatic] private static uint t_seqOvlPrng;
        [ThreadStatic] private static int[] t_ngCuts;

        internal static uint NextFastPrng()
        {
            return NextBatchPrng();
        }

        private static uint NextBatchPrng()
        {
            uint x = t_seqOvlPrng;
            if (x == 0) x = (uint)(Environment.TickCount ^ (Thread.CurrentThread.ManagedThreadId * 0x9E3779B9));
            if (x == 0) x = 0x6D2B79F5u;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            t_seqOvlPrng = x;
            return x;
        }

        private static void PatchTemplateRandomInPlace(byte[] buf, int payloadBase, int pcopy)
        {
            if (pcopy >= 43)
            {
                for (int i = 11; i < 43; i += 4)
                {
                    uint r = NextBatchPrng();
                    buf[payloadBase + i] = (byte)r;
                    buf[payloadBase + i + 1] = (byte)(r >> 8);
                    buf[payloadBase + i + 2] = (byte)(r >> 16);
                    buf[payloadBase + i + 3] = (byte)(r >> 24);
                }
            }
            if (pcopy >= 76 && buf[payloadBase + 43] == 32)
            {
                for (int i = 44; i < 76; i += 4)
                {
                    uint r = NextBatchPrng();
                    buf[payloadBase + i] = (byte)r;
                    buf[payloadBase + i + 1] = (byte)(r >> 8);
                    buf[payloadBase + i + 2] = (byte)(r >> 16);
                    buf[payloadBase + i + 3] = (byte)(r >> 24);
                }
            }
        }

        private static byte[] BuildHostFakePadBytes()
        {
            byte[] b = new byte[260];
            const string decoy = "www.google.com";
            for (int i = 0; i < b.Length; i++)
                b[i] = (byte)decoy[i % decoy.Length];
            return b;
        }

        [ThreadStatic] private static int[] t_cutStarts;
        [ThreadStatic] private static int[] t_cutEnds;
        [ThreadStatic] private static int[] t_sortedCuts;

        private static void EnsureCutArrays()
        {
            if (t_cutStarts == null) t_cutStarts = new int[32];
            if (t_cutEnds == null) t_cutEnds = new int[32];
            if (t_sortedCuts == null) t_sortedCuts = new int[16];
        }

        internal static void WarmStaticTemplates()
        {
            byte[] dummyBatch = new byte[8192];
            var dummyAddrs = new WinDivertAddress[16];
            byte[] ch = MaxRuDecoyTemplate;
            byte[] g = SeqOvlGoogleTemplate;
            byte[] g681 = DecoyRings.GetStaticTlsGoogle681();
            byte[] m664 = DecoyRings.GetStaticTlsMax664();
            int padLen = HostFakePadBytes.Length;
            if (ch == null || g == null || g681 == null || m664 == null || padLen == 0) return;

            string sni; int sniOff, sniLen, sidOff, sidLen, totalRec; bool isPq;
            TlsAndQuicParser.TryParseTlsClientHello(ch, 0, ch.Length, out sni, out sniOff, out sniLen, out sidOff, out sidLen, out totalRec, out isPq);

            int total = 40 + ch.Length;
            byte[] raw = new byte[total];
            raw[0] = 0x45; IpUtil.WriteUInt16Be(raw, 2, (ushort)total); raw[8] = 128; raw[9] = 6;
            raw[12] = 192; raw[13] = 168; raw[14] = 0; raw[15] = 3;
            raw[16] = 142; raw[17] = 251; raw[18] = 150; raw[19] = 4;
            IpUtil.WriteUInt16Be(raw, 20, 50000); IpUtil.WriteUInt16Be(raw, 22, 443);
            raw[32] = 0x50; raw[33] = 0x18;
            Buffer.BlockCopy(ch, 0, raw, 40, ch.Length);
            ParsedPacket pkt;
            if (ParsedPacket.TryParse(raw, total, out pkt))
            {
                var baseAddr = new WinDivertAddress { Outbound = true };
                int tb;
                BuildTcpTlsDesyncBatch(raw, total, pkt, TcpStrategyId.HostFakeSplitBadAck, 9, sni, pkt.PayloadOffset + sniOff, sniLen, null, dummyBatch, dummyAddrs, ref baseAddr, out tb);
                BuildTcpTlsDesyncBatch(raw, total, pkt, TcpStrategyId.SeqOvlMicroDisorder, 9, sni, pkt.PayloadOffset + sniOff, sniLen, null, dummyBatch, dummyAddrs, ref baseAddr, out tb);
                BuildTcpTlsDesyncBatch(raw, total, pkt, TcpStrategyId.ColexitBadSumDisorder, 9, sni, pkt.PayloadOffset + sniOff, sniLen, null, dummyBatch, dummyAddrs, ref baseAddr, out tb);
                BuildTcpTlsDesyncBatch(raw, total, pkt, TcpStrategyId.ColexitCleanDisorder, 9, sni, pkt.PayloadOffset + sniOff, sniLen, null, dummyBatch, dummyAddrs, ref baseAddr, out tb);
                BuildTcpTlsDesyncBatch(raw, total, pkt, TcpStrategyId.ColexitFakeBadSeqDisorder, 9, sni, pkt.PayloadOffset + sniOff, sniLen, null, dummyBatch, dummyAddrs, ref baseAddr, out tb);
                BuildTcpContinuationDesyncBatch(raw, total, pkt, TcpStrategyId.HostFakeSplitBadAck, 9, sni, -1, 0, dummyBatch, dummyAddrs, ref baseAddr, out tb);
                BuildTcpContinuationDesyncBatch(raw, total, pkt, TcpStrategyId.ColexitBadSumDisorder, 9, sni, -1, 0, dummyBatch, dummyAddrs, ref baseAddr, out tb);
                BuildTcpContinuationDesyncBatch(raw, total, pkt, TcpStrategyId.ColexitCleanDisorder, 9, sni, -1, 0, dummyBatch, dummyAddrs, ref baseAddr, out tb);
                BuildTcpContinuationDesyncBatch(raw, total, pkt, TcpStrategyId.ColexitFakeBadSeqDisorder, 9, sni, -1, 0, dummyBatch, dummyAddrs, ref baseAddr, out tb);
            }
            byte[] quicDummy = new byte[48];
            quicDummy[0] = 0x45; IpUtil.WriteUInt16Be(quicDummy, 2, 48); quicDummy[8] = 128; quicDummy[9] = 17;
            IpUtil.WriteUInt16Be(quicDummy, 20, 50001); IpUtil.WriteUInt16Be(quicDummy, 22, 443);
            IpUtil.WriteUInt16Be(quicDummy, 24, 28);
            quicDummy[28] = 0xC0; quicDummy[29] = 0; quicDummy[30] = 0; quicDummy[31] = 0; quicDummy[32] = 1; quicDummy[33] = 8;
            ParsedPacket qpkt;
            if (ParsedPacket.TryParse(quicDummy, quicDummy.Length, out qpkt))
            {
                BuildQuicVersionNegotiationReply(quicDummy, quicDummy.Length, qpkt);
                byte[] warmBatch = new byte[32768];
                var warmAddrs = new WinDivertAddress[32];
                var warmAddr = new WinDivertAddress { Outbound = true };
                int warmTb;
                byte[] warmLadder = { 10, 11, 12, 13, 14, 15 };
                BuildQuicMirageWaveV2Batch(quicDummy, quicDummy.Length, qpkt, warmLadder, warmLadder.Length, warmBatch, warmAddrs, ref warmAddr, out warmTb);
                byte[] warmIcmp = new byte[256];
                int warmIcmpLen;
                TryWriteIcmpPortUnreachableReply(quicDummy, quicDummy.Length, qpkt, warmIcmp, out warmIcmpLen);
            }
            if (ParsedPacket.TryParse(raw, total, out pkt))
            {
                var warmAddr2 = new WinDivertAddress { Outbound = true };
                byte[] warmBatch2 = new byte[32768];
                var warmAddrs2 = new WinDivertAddress[32];
                int warmTb2;
                BuildNullGateBatch(raw, total, pkt, ch, 0, ch.Length, false, true, 6, "www.google.com", warmBatch2, warmAddrs2, ref warmAddr2, out warmTb2);
                BuildNullGateBatch(raw, total, pkt, ch, 0, ch.Length, true, true, 8, "www.google.com", warmBatch2, warmAddrs2, ref warmAddr2, out warmTb2, 1, true);
                BuildQuadGateBadSeqBatch(raw, total, pkt, ch, 0, ch.Length, 10, ch, 44, 32, warmBatch2, warmAddrs2, ref warmAddr2, out warmTb2);
                BuildQuadGateRandAckBatch(raw, total, pkt, ch, 0, ch.Length, 10, ch, 44, 32, warmBatch2, warmAddrs2, ref warmAddr2, out warmTb2);
                BuildFakedDisorderDataNoAckBatch(raw, total, pkt, ch, 0, ch.Length, warmBatch2, warmAddrs2, ref warmAddr2, out warmTb2);
            }
        }

        /// <summary>
        /// Zero-allocation direct-to-batch TLS ClientHello desync for WinDivertSendEx.
        /// Hot strategies (HostFakeSplitBadAck, ColexitBadSumDisorder, ColexitCleanDisorder,
        /// SeqOvlMicroDisorder, SeqOvlSplit, MultiDisorder6) write directly into outBatchBuf/outAddrs with 0 heap allocations.
        /// </summary>
        public static int BuildTcpTlsDesyncBatch(
            byte[] raw, int rawLen, ParsedPacket pkt, TcpStrategyId strat, int fakeTtl,
            string sni, int sniOff, int sniLen, byte[] dupSid,
            byte[] outBatchBuf, WinDivertAddress[] outAddrs, ref WinDivertAddress baseAddr,
            out int totalBytes, ushort overrideTcpWindow = 0)
        {
            totalBytes = 0;
            if (strat == TcpStrategyId.PlainPassthrough ||
                strat == TcpStrategyId.ColexitNullGate ||
                strat == TcpStrategyId.ColexitNullGateInOrder ||
                strat == TcpStrategyId.ColexitNullGateBadAck ||
                raw == null || outBatchBuf == null ||
                outAddrs == null || pkt.TotalLen <= 0 || pkt.PayloadLen <= 0)
                return 0;

            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLen;
            if (off < 0 || off + plen > rawLen || off + plen > raw.Length)
                return 0;

            byte fullTtl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            ushort step = 1;
            int writeOff = 0;
            int segIdx = 0;
            int sniRel = (sniOff >= off && sniLen > 0 && sniOff + sniLen <= off + plen) ? (sniOff - off) : -1;
            int subMid, midSld, lastDotRel;
            ComputeLabelCuts(raw, off, plen, sniRel, sniLen, out subMid, out midSld, out lastDotRel);

            WinDivertAddress tmpl = baseAddr;
            tmpl.Impostor = true;
            tmpl.IPChecksum = true;
            tmpl.TCPChecksum = true;
            tmpl.UDPChecksum = true;

            bool ok = false;
            switch (strat)
            {
                case TcpStrategyId.HostFakeSplitBadAck:
                {
                    uint seq = pkt.TcpSeq;
                    uint badAck = unchecked(pkt.TcpAck + BadAckDelta);
                    if (sniRel >= 0 && sniLen >= 4 && sniRel + sniLen <= plen && sniLen <= HostFakePadBytes.Length)
                    {
                        ok = true;
                        if (sniRel > 0)
                            ok = WriteRangeChunkedBatch(raw, pkt, 0, sniRel, plen, false, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        if (ok)
                            ok = WriteTcpPktBatch(raw, pkt, HostFakePadBytes, 0, sniLen, unchecked(seq + (uint)sniRel), badAck,
                                ParsedPacket.FlagAck, fullTtl, step++, 0, false, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        int sniCut = (midSld > sniRel && midSld < sniRel + sniLen) ? midSld : (sniRel + Math.Max(1, sniLen / 2));
                        if (sniCut <= sniRel) sniCut = sniRel + 1;
                        if (sniCut >= plen) sniCut = plen - 1;
                        if (ok && sniCut > sniRel)
                            ok = WriteRangeChunkedBatch(raw, pkt, sniRel, sniCut, plen, false, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        if (ok && sniCut < plen)
                            ok = WriteRangeChunkedBatch(raw, pkt, sniCut, plen, plen, true, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        break;
                    }
                    // PQ Seg 1 (sniRel < 0): zero-alloc www.google.com bad-ack decoy (max.ru is dropped by TSPU) + in-order 2-way split matching EmitHostFakeSplitBadAck.
                    int fl = Math.Min(SeqOvlGoogleTemplate.Length, MaxSegPayload);
                    ok = WriteTcpPktBatch(raw, pkt, SeqOvlGoogleTemplate, 0, fl, seq, badAck,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, step++, 0, false, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, true);
                    if (ok)
                    {
                        if (plen <= 1)
                        {
                            ok = WriteRangeChunkedBatch(raw, pkt, 0, plen, plen, true, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                        else
                        {
                            int cut = Math.Max(1, Math.Min(plen - 1, midSld));
                            ok = WriteRangeChunkedBatch(raw, pkt, 0, cut, plen, false, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                            if (ok)
                                ok = WriteRangeChunkedBatch(raw, pkt, cut, plen, plen, true, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                    }
                    break;
                }
                case TcpStrategyId.SeqOvlMicroDisorder:
                {
                    int cut0 = Math.Min(2, plen);
                    ok = WriteSeqOvlPrefixBatch(raw, pkt, cut0, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    if (ok && cut0 < plen)
                        ok = WriteDualLabelDisorderBatch(raw, pkt, cut0, plen, subMid, midSld, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    break;
                }
                case TcpStrategyId.SeqOvlSplit:
                {
                    int maxHead = MaxSegPayload - MaxSeqOvlPrefixLen;
                    int cut = Math.Max(1, Math.Min(plen, Math.Min(midSld > 1 ? midSld : Math.Max(1, plen / 2), maxHead)));
                    ok = WriteSeqOvlPrefixBatch(raw, pkt, cut, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    if (ok && cut < plen)
                    {
                        if (midSld > cut && midSld < plen)
                        {
                            ok = WriteRangeChunkedBatch(raw, pkt, cut, midSld, plen, false, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                            if (ok)
                                ok = WriteRangeChunkedBatch(raw, pkt, midSld, plen, plen, true, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                        else
                        {
                            ok = WriteRangeChunkedBatch(raw, pkt, cut, plen, plen, true, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                    }
                    break;
                }
                case TcpStrategyId.ColexitBadSumDisorder:
                {
                    int fl = Math.Min(SeqOvlGoogleTemplate.Length, MaxSegPayload);
                    ok = WriteTcpPktBatch(raw, pkt, SeqOvlGoogleTemplate, 0, fl, pkt.TcpSeq, pkt.TcpAck,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, 0, 0, true, overrideTcpWindow,
                        outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, true, true);
                    if (ok)
                    {
                        if (plen <= 1)
                        {
                            ok = WriteRangeChunkedBatch(raw, pkt, 0, plen, plen, true, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                        else
                        {
                            int cut = Math.Max(1, Math.Min(plen - 1, midSld));
                            ok = WriteRangeChunkedBatch(raw, pkt, cut, plen, plen, true, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                            if (ok)
                                ok = WriteRangeChunkedBatch(raw, pkt, 0, cut, plen, false, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                    }
                    break;
                }
                case TcpStrategyId.ColexitCleanDisorder:
                {
                    ok = WriteReverse1MidSldSplitBatch(raw, pkt, plen, midSld, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    break;
                }
                case TcpStrategyId.ColexitFakeBadSeqDisorder:
                {
                    int fl = Math.Min(SeqOvlGoogleTemplate.Length, MaxSegPayload);
                    ok = WriteTcpPktBatch(raw, pkt, SeqOvlGoogleTemplate, 0, fl, unchecked(pkt.TcpSeq - 10000u), pkt.TcpAck,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, step++, 0, false, overrideTcpWindow,
                        outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, true);
                    if (ok)
                        ok = WriteReverse1MidSldSplitBatch(raw, pkt, plen, midSld, fullTtl, ref step, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    break;
                }
                case TcpStrategyId.MultiDisorder6:
                {
                    EnsureCutArrays();
                    int[] sc = t_sortedCuts;
                    int scCount = 0;
                    InsertSortedCut(sc, ref scCount, 1, plen);
                    InsertSortedCut(sc, ref scCount, 2, plen);
                    InsertSortedCut(sc, ref scCount, 5, plen);
                    InsertSortedCut(sc, ref scCount, sniRel, plen);
                    InsertSortedCut(sc, ref scCount, subMid, plen);
                    InsertSortedCut(sc, ref scCount, midSld, plen);
                    InsertSortedCut(sc, ref scCount, lastDotRel > 0 ? lastDotRel + 1 : -1, plen);
                    int[] rs = t_cutStarts;
                    int[] re = t_cutEnds;
                    int rCount = 0;
                    int prev = 0;
                    for (int i = 0; i < scCount; i++)
                    {
                        int c = sc[i];
                        if (c > prev && c < plen)
                        {
                            AddChunkedRangesArr(prev, c, rs, re, ref rCount);
                            prev = c;
                        }
                    }
                    AddChunkedRangesArr(prev, plen, rs, re, ref rCount);
                    ok = true;
                    for (int i = 0; i < rCount && ok; i += 2)
                    {
                        if (i + 1 < rCount)
                        {
                            int s1 = rs[i + 1], e1 = re[i + 1];
                            bool psh1 = e1 == plen;
                            ok = WriteTcpPktBatch(raw, pkt, raw, pkt.PayloadOffset + s1, e1 - s1,
                                unchecked(pkt.TcpSeq + (uint)s1), pkt.TcpAck,
                                psh1 ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagAck,
                                fullTtl, step++, 0, false, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                            if (!ok) break;
                            int s0 = rs[i], e0 = re[i];
                            bool psh0 = (e0 == plen) || (i + 2 >= rCount);
                            ok = WriteTcpPktBatch(raw, pkt, raw, pkt.PayloadOffset + s0, e0 - s0,
                                unchecked(pkt.TcpSeq + (uint)s0), pkt.TcpAck,
                                psh0 ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagAck,
                                fullTtl, step++, 0, false, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                        else
                        {
                            int s0 = rs[i], e0 = re[i];
                            ok = WriteTcpPktBatch(raw, pkt, raw, pkt.PayloadOffset + s0, e0 - s0,
                                unchecked(pkt.TcpSeq + (uint)s0), pkt.TcpAck,
                                (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh),
                                fullTtl, step++, 0, false, overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                    }
                    break;
                }
            }

            if (ok && segIdx > 0)
            {
                totalBytes = writeOff;
                return segIdx;
            }

            var fallback = BuildTcpTlsDesync(raw, rawLen, pkt, strat, fakeTtl, sni, sniOff, sniLen, dupSid, overrideTcpWindow);
            writeOff = 0;
            segIdx = 0;
            for (int i = 0; i < fallback.Count; i++)
            {
                PacketEmission e = fallback[i];
                if (e == null || e.Data == null || e.Length <= 0) continue;
                if (segIdx >= outAddrs.Length || writeOff + e.Length > outBatchBuf.Length)
                {
                    totalBytes = 0;
                    return 0;
                }
                Buffer.BlockCopy(e.Data, 0, outBatchBuf, writeOff, e.Length);
                writeOff += e.Length;
                outAddrs[segIdx++] = tmpl;
            }
            totalBytes = writeOff;
            return segIdx;
        }

        private static void InsertSortedCut(int[] arr, ref int count, int val, int plen)
        {
            if (val <= 0 || val >= plen || count >= arr.Length) return;
            int idx = count;
            for (int i = 0; i < count; i++)
            {
                if (arr[i] == val) return;
                if (arr[i] > val) { idx = i; break; }
            }
            for (int i = count; i > idx; i--) arr[i] = arr[i - 1];
            arr[idx] = val;
            count++;
        }

        private static void AddChunkedRangesArr(int start, int end, int[] rs, int[] re, ref int count)
        {
            int pos = start;
            while (pos < end && count < rs.Length)
            {
                int take = Math.Min(MaxSegPayload, end - pos);
                rs[count] = pos;
                re[count] = pos + take;
                count++;
                pos += take;
            }
        }

        private static bool WriteTcpPktBatch(
            byte[] raw, ParsedPacket pkt, byte[] payload, int pOff, int pLen,
            uint seq, uint ack, byte flags, byte ttl, ushort ipIdDelta, int tsDelta, bool forceZeroIpId,
            ushort overrideTcpWindow, byte[] outBuf, ref int writeOff, WinDivertAddress[] outAddrs,
            ref int segIdx, ref WinDivertAddress tmpl, bool patchRandomTemplate = false, bool corruptTcpChecksum = false,
            bool tsUp = false, byte[] dupSid = null, int dupSidOff = 0, int dupSidLen = 0,
            bool hasPrecomputedSum = false, uint precomputedPayloadSum = 0u)
        {
            int ipLen = pkt.IpHeaderLen;
            int thl = pkt.L4HeaderLen;
            int total = ipLen + thl + pLen;
            if (segIdx >= outAddrs.Length || writeOff + total > outBuf.Length) return false;
            int baseOff = writeOff;
            Buffer.BlockCopy(raw, 0, outBuf, baseOff, ipLen);
            Buffer.BlockCopy(raw, pkt.L4Offset, outBuf, baseOff + ipLen, thl);
            if (pLen > 0 && payload != null)
            {
                Buffer.BlockCopy(payload, pOff, outBuf, baseOff + ipLen + thl, pLen);
                if (patchRandomTemplate)
                    PatchTemplateRandomInPlace(outBuf, baseOff + ipLen + thl, pLen);
                if (dupSid != null && dupSidLen == 32 && dupSidOff >= 0 && dupSidOff + 32 <= dupSid.Length &&
                    pLen >= 76 && outBuf[baseOff + ipLen + thl + 43] == 32)
                    Buffer.BlockCopy(dupSid, dupSidOff, outBuf, baseOff + ipLen + thl + 44, 32);
            }

            if (!pkt.IsIPv6)
            {
                IpUtil.WriteUInt16Be(outBuf, baseOff + 2, (ushort)total);
                ushort ipId = unchecked((ushort)(pkt.IpId + ipIdDelta));
                if (ipId == 0) ipId = 1;
                IpUtil.WriteUInt16Be(outBuf, baseOff + 4, forceZeroIpId ? (ushort)0 : ipId);
                outBuf[baseOff + 8] = ttl;
            }
            else
            {
                IpUtil.WriteUInt16Be(outBuf, baseOff + 4, (ushort)((ipLen - 40) + thl + pLen));
                outBuf[baseOff + 7] = ttl;
            }
            IpUtil.WriteUInt32Be(outBuf, baseOff + ipLen + 4, seq);
            IpUtil.WriteUInt32Be(outBuf, baseOff + ipLen + 8, ack);
            outBuf[baseOff + ipLen + 13] = flags;
            if (overrideTcpWindow > 0)
                IpUtil.WriteUInt16Be(outBuf, baseOff + ipLen + 14, overrideTcpWindow);
            IpUtil.WriteUInt16Be(outBuf, baseOff + ipLen + 18, 0);
            if (thl > 20)
            {
                if (tsDelta != 0)
                    ApplyTsDelta(outBuf, baseOff + ipLen, thl, tsDelta);
                if (tsUp)
                    MoveTcpTimestampOptionToFront(outBuf, baseOff + ipLen, thl);
            }
            if (patchRandomTemplate && ReferenceEquals(payload, SeqOvlGoogleTemplate) &&
                pOff == 0 && pLen == SeqOvlGoogleTemplate.Length && pLen >= 76)
            {
                uint dynSum = Checksums.SumBytesPublic(SeqOvlGoogleFixedTailSum, outBuf, baseOff + ipLen + thl + 10, 66);
                Checksums.UpdateIpAndTcpChecksumsPrecomputedAt(outBuf, baseOff, total, pkt.IsIPv6, ipLen, thl, pLen, dynSum);
            }
            else if (hasPrecomputedSum)
            {
                Checksums.UpdateIpAndTcpChecksumsPrecomputedAt(outBuf, baseOff, total, pkt.IsIPv6, ipLen, thl, pLen, precomputedPayloadSum);
            }
            else
            {
                Checksums.UpdateIpAndTransportChecksumsAt(outBuf, baseOff, total, pkt.IsIPv6, ipLen, 6, thl + pLen);
            }
            if (corruptTcpChecksum)
            {
                outBuf[baseOff + ipLen + 16] ^= 0xFF;
                outBuf[baseOff + ipLen + 17] ^= 0x55;
            }
            outAddrs[segIdx++] = tmpl;
            writeOff = baseOff + total;
            return true;
        }

        private static bool WriteIdenticalIpCloneBatch(
            byte[] outBuf, int srcOff, int pktLen, ParsedPacket pkt,
            byte ttl, ushort ipIdDelta, bool forceZeroIpId,
            ref int writeOff, WinDivertAddress[] outAddrs, ref int segIdx, ref WinDivertAddress tmpl)
        {
            if (segIdx >= outAddrs.Length || writeOff + pktLen > outBuf.Length) return false;
            int baseOff = writeOff;
            Buffer.BlockCopy(outBuf, srcOff, outBuf, baseOff, pktLen);
            if (!pkt.IsIPv6)
            {
                byte oldTtl = outBuf[baseOff + 8];
                bool ttlChanged = (ttl != 0 && oldTtl != ttl);
                bool idChanged = !forceZeroIpId;
                if (idChanged && !ttlChanged)
                {
                    ushort oldId = (ushort)((outBuf[baseOff + 4] << 8) | outBuf[baseOff + 5]);
                    ushort newId = unchecked((ushort)(pkt.IpId + ipIdDelta));
                    if (newId == 0) newId = 1;
                    ushort oldCsum = (ushort)((outBuf[baseOff + 10] << 8) | outBuf[baseOff + 11]);
                    uint sum = (uint)(~oldCsum & 0xFFFFu) + (uint)(~oldId & 0xFFFFu) + newId;
                    sum = (sum & 0xFFFFu) + (sum >> 16);
                    ushort newCsum = (ushort)(~(sum + (sum >> 16)) & 0xFFFFu);
                    outBuf[baseOff + 4] = (byte)(newId >> 8);
                    outBuf[baseOff + 5] = (byte)newId;
                    outBuf[baseOff + 10] = (byte)(newCsum >> 8);
                    outBuf[baseOff + 11] = (byte)newCsum;
                }
                else if (idChanged || ttlChanged)
                {
                    ushort newId = unchecked((ushort)(pkt.IpId + ipIdDelta));
                    if (newId == 0) newId = 1;
                    ushort oldId = (ushort)((outBuf[baseOff + 4] << 8) | outBuf[baseOff + 5]);
                    ushort oldCsum = (ushort)((outBuf[baseOff + 10] << 8) | outBuf[baseOff + 11]);
                    uint sum = (uint)(~oldCsum & 0xFFFFu);
                    if (idChanged)
                    {
                        sum += (uint)(~oldId & 0xFFFFu) + newId;
                        outBuf[baseOff + 4] = (byte)(newId >> 8);
                        outBuf[baseOff + 5] = (byte)newId;
                    }
                    if (ttlChanged)
                    {
                        byte proto = outBuf[baseOff + 9];
                        ushort oldTp = (ushort)((oldTtl << 8) | proto);
                        ushort newTp = (ushort)((ttl << 8) | proto);
                        sum += (uint)(~oldTp & 0xFFFFu) + newTp;
                        outBuf[baseOff + 8] = ttl;
                    }
                    sum = (sum & 0xFFFFu) + (sum >> 16);
                    ushort newCsum = (ushort)(~(sum + (sum >> 16)) & 0xFFFFu);
                    outBuf[baseOff + 10] = (byte)(newCsum >> 8);
                    outBuf[baseOff + 11] = (byte)newCsum;
                }
            }
            else if (ttl != 0)
            {
                outBuf[baseOff + 7] = ttl;
            }
            outAddrs[segIdx++] = tmpl;
            writeOff = baseOff + pktLen;
            return true;
        }

        private static bool WriteRandomizedGoogleCloneBatch(
            byte[] outBuf, int srcOff, int pktLen, ParsedPacket pkt,
            ushort ipIdDelta, bool forceZeroIpId, bool hasRealSid,
            uint baseFixedTcpSum,
            ref int writeOff, WinDivertAddress[] outAddrs, ref int segIdx, ref WinDivertAddress tmpl)
        {
            if (segIdx >= outAddrs.Length || writeOff + pktLen > outBuf.Length) return false;
            int baseOff = writeOff;
            Buffer.BlockCopy(outBuf, srcOff, outBuf, baseOff, pktLen);

            int pBase = baseOff + pkt.IpHeaderLen + pkt.L4HeaderLen;
            PatchTemplateRandomInPlace(outBuf, pBase, hasRealSid ? 43 : 76);

            // Recompute TCP checksum in O(1) using precomputed fixed sum + only the 66 dynamic bytes [10..75].
            int tcpOff = baseOff + pkt.IpHeaderLen;
            uint tSum = Checksums.SumBytesPublic(baseFixedTcpSum, outBuf, pBase + 10, 66);
            ushort newTcpCsum = Checksums.OnesComplement16(tSum);
            outBuf[tcpOff + 16] = (byte)(newTcpCsum >> 8);
            outBuf[tcpOff + 17] = (byte)newTcpCsum;

            if (!pkt.IsIPv6 && !forceZeroIpId)
            {
                ushort oldId = (ushort)((outBuf[baseOff + 4] << 8) | outBuf[baseOff + 5]);
                ushort newId = unchecked((ushort)(pkt.IpId + ipIdDelta));
                if (newId == 0) newId = 1;
                ushort oldCsum = (ushort)((outBuf[baseOff + 10] << 8) | outBuf[baseOff + 11]);
                uint sum = (uint)(~oldCsum & 0xFFFFu) + (uint)(~oldId & 0xFFFFu) + newId;
                sum = (sum & 0xFFFFu) + (sum >> 16);
                ushort newCsum = (ushort)(~(sum + (sum >> 16)) & 0xFFFFu);
                outBuf[baseOff + 4] = (byte)(newId >> 8);
                outBuf[baseOff + 5] = (byte)newId;
                outBuf[baseOff + 10] = (byte)(newCsum >> 8);
                outBuf[baseOff + 11] = (byte)newCsum;
            }
            outAddrs[segIdx++] = tmpl;
            writeOff = baseOff + pktLen;
            return true;
        }

        private static uint ComputeBaseFixedTcpSumForGoogleClone(byte[] outBuf, int srcOff, ParsedPacket pkt)
        {
            int tcpOff = srcOff + pkt.IpHeaderLen;
            ushort csum0 = (ushort)((outBuf[tcpOff + 16] << 8) | outBuf[tcpOff + 17]);
            uint fullSum = (uint)(~csum0 & 0xFFFFu);
            uint oldDyn66 = Checksums.SumBytesPublic(0, outBuf, tcpOff + pkt.L4HeaderLen + 10, 66);
            oldDyn66 = (oldDyn66 & 0xFFFFu) + (oldDyn66 >> 16);
            oldDyn66 = (oldDyn66 & 0xFFFFu) + (oldDyn66 >> 16);
            uint fixedSum = fullSum + (uint)(~oldDyn66 & 0xFFFFu);
            return fixedSum;
        }

        /// <summary>
        /// Zero-allocation direct-to-batch PQ ClientHello continuation desync (Seg 2/3) for WinDivertSendEx.
        /// </summary>
        public static int BuildTcpContinuationDesyncBatch(
            byte[] raw, int rawLen, ParsedPacket pkt, TcpStrategyId strat, int fakeTtl,
            string sni, int sniOff, int sniLen,
            byte[] outBatchBuf, WinDivertAddress[] outAddrs, ref WinDivertAddress baseAddr,
            out int totalBytes)
        {
            totalBytes = 0;
            if (strat == TcpStrategyId.PlainPassthrough || raw == null || outBatchBuf == null ||
                outAddrs == null || pkt.TotalLen <= 0 || pkt.PayloadLen <= 0)
                return 0;

            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLen;
            if (off < 0 || off + plen > rawLen || off + plen > raw.Length)
                return 0;

            byte fullTtl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            ushort step = 1;
            int writeOff = 0;
            int segIdx = 0;
            int sniRel = (sniOff >= off && sniLen > 0 && sniOff + sniLen <= off + plen) ? (sniOff - off) : -1;
            int subMid, midSld, lastDotRel;
            ComputeLabelCuts(raw, off, plen, sniRel, sniLen, out subMid, out midSld, out lastDotRel);

            WinDivertAddress tmpl = baseAddr;
            tmpl.Impostor = true;
            tmpl.IPChecksum = true;
            tmpl.TCPChecksum = true;
            tmpl.UDPChecksum = true;

            bool ok = false;
            switch (strat)
            {
                case TcpStrategyId.HostFakeSplitBadAck:
                {
                    uint seq = pkt.TcpSeq;
                    uint badAck = unchecked(pkt.TcpAck + BadAckDelta);
                    if (sniRel >= 0 && sniLen >= 4 && sniRel + sniLen <= plen && sniLen <= HostFakePadBytes.Length)
                    {
                        ok = true;
                        if (sniRel > 0)
                            ok = WriteRangeChunkedBatch(raw, pkt, 0, sniRel, plen, false, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        if (ok)
                            ok = WriteTcpPktBatch(raw, pkt, HostFakePadBytes, 0, sniLen, unchecked(seq + (uint)sniRel), badAck,
                                ParsedPacket.FlagAck, fullTtl, step++, 0, false, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        int sniCut = (midSld > sniRel && midSld < sniRel + sniLen) ? midSld : (sniRel + Math.Max(1, sniLen / 2));
                        if (sniCut <= sniRel) sniCut = sniRel + 1;
                        if (sniCut >= plen) sniCut = plen - 1;
                        if (ok && sniCut > sniRel)
                            ok = WriteRangeChunkedBatch(raw, pkt, sniRel, sniCut, plen, false, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        if (ok && sniCut < plen)
                            ok = WriteRangeChunkedBatch(raw, pkt, sniCut, plen, plen, true, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    }
                    else
                    {
                        int fl = Math.Min(SeqOvlGoogleTemplate.Length, MaxSegPayload);
                        ok = WriteTcpPktBatch(raw, pkt, SeqOvlGoogleTemplate, 0, fl, seq, badAck,
                            (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, step++, 0, false, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, true);
                        if (ok)
                        {
                            if (plen <= 1)
                                ok = WriteRangeChunkedBatch(raw, pkt, 0, plen, plen, true, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                            else
                            {
                                int cut = Math.Max(1, Math.Min(plen - 1, midSld));
                                ok = WriteRangeChunkedBatch(raw, pkt, 0, cut, plen, false, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                                if (ok)
                                    ok = WriteRangeChunkedBatch(raw, pkt, cut, plen, plen, true, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                            }
                        }
                    }
                    break;
                }
                case TcpStrategyId.SeqOvlMicroDisorder:
                    ok = WriteDualLabelDisorderBatch(raw, pkt, 0, plen, subMid, midSld, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    break;
                case TcpStrategyId.SeqOvlSplit:
                    if (plen <= 1)
                        ok = WriteRangeChunkedBatch(raw, pkt, 0, plen, plen, true, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    else
                    {
                        int cut = Math.Max(1, Math.Min(plen - 1, midSld));
                        ok = WriteRangeChunkedBatch(raw, pkt, 0, cut, plen, false, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        if (ok)
                            ok = WriteRangeChunkedBatch(raw, pkt, cut, plen, plen, true, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    }
                    break;
                case TcpStrategyId.ColexitBadSumDisorder:
                {
                    int fl = Math.Min(SeqOvlGoogleTemplate.Length, MaxSegPayload);
                    ok = WriteTcpPktBatch(raw, pkt, SeqOvlGoogleTemplate, 0, fl, pkt.TcpSeq, pkt.TcpAck,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, 0, 0, true, 0,
                        outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, true, true);
                    if (ok)
                    {
                        if (plen <= 1)
                            ok = WriteRangeChunkedBatch(raw, pkt, 0, plen, plen, true, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        else
                        {
                            int cut = Math.Max(1, Math.Min(plen - 1, midSld));
                            ok = WriteRangeChunkedBatch(raw, pkt, cut, plen, plen, true, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                            if (ok)
                                ok = WriteRangeChunkedBatch(raw, pkt, 0, cut, plen, false, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                    }
                    break;
                }
                case TcpStrategyId.ColexitCleanDisorder:
                case TcpStrategyId.ColexitChronoWave:
                case TcpStrategyId.ColexitDualWave:
                case TcpStrategyId.ColexitNullGate:
                case TcpStrategyId.ColexitNullGateInOrder:
                case TcpStrategyId.ColexitNullGateBadAck:
                    ok = WriteReverse1MidSldSplitBatch(raw, pkt, plen, midSld, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    break;
                case TcpStrategyId.ColexitFakeBadSeqDisorder:
                {
                    int fl = Math.Min(SeqOvlGoogleTemplate.Length, MaxSegPayload);
                    ok = WriteTcpPktBatch(raw, pkt, SeqOvlGoogleTemplate, 0, fl, unchecked(pkt.TcpSeq - 66000u), pkt.TcpAck,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, step++, 0, false, 0,
                        outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, true);
                    if (ok)
                        ok = WriteReverse1MidSldSplitBatch(raw, pkt, plen, midSld, fullTtl, ref step, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                    break;
                }
                case TcpStrategyId.MultiDisorder6:
                {
                    EnsureCutArrays();
                    int[] sc = t_sortedCuts;
                    int scCount = 0;
                    InsertSortedCut(sc, ref scCount, 1, plen);
                    InsertSortedCut(sc, ref scCount, 2, plen);
                    InsertSortedCut(sc, ref scCount, 5, plen);
                    InsertSortedCut(sc, ref scCount, sniRel, plen);
                    InsertSortedCut(sc, ref scCount, subMid, plen);
                    InsertSortedCut(sc, ref scCount, midSld, plen);
                    InsertSortedCut(sc, ref scCount, lastDotRel > 0 ? lastDotRel + 1 : -1, plen);
                    int[] rs = t_cutStarts;
                    int[] re = t_cutEnds;
                    int rCount = 0;
                    int prev = 0;
                    for (int i = 0; i < scCount; i++)
                    {
                        int c = sc[i];
                        if (c > prev && c < plen)
                        {
                            AddChunkedRangesArr(prev, c, rs, re, ref rCount);
                            prev = c;
                        }
                    }
                    AddChunkedRangesArr(prev, plen, rs, re, ref rCount);
                    ok = true;
                    for (int i = 0; i < rCount && ok; i += 2)
                    {
                        if (i + 1 < rCount)
                        {
                            int s1 = rs[i + 1], e1 = re[i + 1];
                            bool psh1 = e1 == plen;
                            ok = WriteTcpPktBatch(raw, pkt, raw, pkt.PayloadOffset + s1, e1 - s1,
                                unchecked(pkt.TcpSeq + (uint)s1), pkt.TcpAck,
                                psh1 ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagAck,
                                fullTtl, step++, 0, false, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                            if (!ok) break;
                            int s0 = rs[i], e0 = re[i];
                            bool psh0 = (e0 == plen) || (i + 2 >= rCount);
                            ok = WriteTcpPktBatch(raw, pkt, raw, pkt.PayloadOffset + s0, e0 - s0,
                                unchecked(pkt.TcpSeq + (uint)s0), pkt.TcpAck,
                                psh0 ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagAck,
                                fullTtl, step++, 0, false, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                        else
                        {
                            int s0 = rs[i], e0 = re[i];
                            ok = WriteTcpPktBatch(raw, pkt, raw, pkt.PayloadOffset + s0, e0 - s0,
                                unchecked(pkt.TcpSeq + (uint)s0), pkt.TcpAck,
                                (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh),
                                fullTtl, step++, 0, false, 0, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
                        }
                    }
                    break;
                }
            }

            if (ok && segIdx > 0)
            {
                totalBytes = writeOff;
                return segIdx;
            }

            var fallback = BuildTcpContinuationDesync(raw, rawLen, pkt, strat, fakeTtl, sni, sniOff, sniLen);
            writeOff = 0;
            segIdx = 0;
            for (int i = 0; i < fallback.Count; i++)
            {
                PacketEmission e = fallback[i];
                if (e == null || e.Data == null || e.Length <= 0) continue;
                if (segIdx >= outAddrs.Length || writeOff + e.Length > outBatchBuf.Length)
                {
                    totalBytes = 0;
                    return 0;
                }
                Buffer.BlockCopy(e.Data, 0, outBatchBuf, writeOff, e.Length);
                writeOff += e.Length;
                outAddrs[segIdx++] = tmpl;
            }
            totalBytes = writeOff;
            return segIdx;
        }

        private static bool WriteSeqOvlPrefixBatch(
            byte[] raw, ParsedPacket pkt, int headLen, byte fullTtl, ref ushort step,
            ushort overrideTcpWindow, byte[] outBuf, ref int writeOff, WinDivertAddress[] outAddrs,
            ref int segIdx, ref WinDivertAddress tmpl)
        {
            byte[] pat = SeqOvlGoogleTemplate;
            int prefixLen = Math.Max(64, Math.Min(MaxSeqOvlPrefixLen, pat.Length));
            int safeHead = Math.Max(0, Math.Min(headLen, MaxSegPayload - prefixLen));
            int pcopy = Math.Min(prefixLen, pat.Length);
            int ipLen = pkt.IpHeaderLen;
            int thl = pkt.L4HeaderLen;
            int pLen = prefixLen + safeHead;
            int total = ipLen + thl + pLen;
            if (segIdx >= outAddrs.Length || writeOff + total > outBuf.Length) return false;
            int baseOff = writeOff;
            Buffer.BlockCopy(raw, 0, outBuf, baseOff, ipLen);
            Buffer.BlockCopy(raw, pkt.L4Offset, outBuf, baseOff + ipLen, thl);
            if (pcopy > 0)
            {
                Buffer.BlockCopy(pat, 0, outBuf, baseOff + ipLen + thl, pcopy);
                PatchTemplateRandomInPlace(outBuf, baseOff + ipLen + thl, pcopy);
            }
            if (safeHead > 0) Buffer.BlockCopy(raw, pkt.PayloadOffset, outBuf, baseOff + ipLen + thl + prefixLen, safeHead);
            byte flags = (safeHead >= pkt.PayloadLen) ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagAck;
            if (!pkt.IsIPv6)
            {
                IpUtil.WriteUInt16Be(outBuf, baseOff + 2, (ushort)total);
                ushort ipId = unchecked((ushort)(pkt.IpId + step++));
                if (ipId == 0) ipId = 1;
                IpUtil.WriteUInt16Be(outBuf, baseOff + 4, ipId);
                outBuf[baseOff + 8] = fullTtl;
            }
            else
            {
                IpUtil.WriteUInt16Be(outBuf, baseOff + 4, (ushort)((ipLen - 40) + thl + pLen));
                outBuf[baseOff + 7] = fullTtl;
                step++;
            }
            IpUtil.WriteUInt32Be(outBuf, baseOff + ipLen + 4, unchecked(pkt.TcpSeq - (uint)prefixLen));
            IpUtil.WriteUInt32Be(outBuf, baseOff + ipLen + 8, pkt.TcpAck);
            outBuf[baseOff + ipLen + 13] = flags;
            if (overrideTcpWindow > 0)
                IpUtil.WriteUInt16Be(outBuf, baseOff + ipLen + 14, overrideTcpWindow);
            IpUtil.WriteUInt16Be(outBuf, baseOff + ipLen + 18, 0);
            Checksums.UpdateIpAndTransportChecksumsAt(outBuf, baseOff, total, pkt.IsIPv6, ipLen, 6, thl + pLen);
            outAddrs[segIdx++] = tmpl;
            writeOff = baseOff + total;
            return true;
        }

        private static bool WriteRangeChunkedBatch(
            byte[] raw, ParsedPacket pkt, int start, int end, int realTotalEnd, bool forceLastPsh,
            byte ttl, ref ushort step, ushort overrideTcpWindow,
            byte[] outBuf, ref int writeOff, WinDivertAddress[] outAddrs, ref int segIdx, ref WinDivertAddress tmpl)
        {
            int pos = start;
            while (pos < end)
            {
                int take = Math.Min(MaxSegPayload, end - pos);
                int chunkEnd = pos + take;
                bool isPsh = (chunkEnd == realTotalEnd) || (forceLastPsh && chunkEnd >= end);
                byte flags = isPsh ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagAck;
                if (!WriteTcpPktBatch(raw, pkt, raw, pkt.PayloadOffset + pos, take,
                        unchecked(pkt.TcpSeq + (uint)pos), pkt.TcpAck, flags, ttl, step++, 0, false,
                        overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return false;
                pos = chunkEnd;
            }
            return true;
        }

        private static bool WriteReverse1MidSldSplitBatch(
            byte[] raw, ParsedPacket pkt, int plen, int midSld, byte ttl,
            ref ushort step, ushort overrideTcpWindow,
            byte[] outBuf, ref int writeOff, WinDivertAddress[] outAddrs, ref int segIdx, ref WinDivertAddress tmpl)
        {
            if (plen <= 1)
                return WriteRangeChunkedBatch(raw, pkt, 0, plen, plen, true, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
            if (plen == 2 || midSld <= 1)
            {
                return WriteRangeChunkedBatch(raw, pkt, 1, plen, plen, true, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl)
                    && WriteRangeChunkedBatch(raw, pkt, 0, 1, plen, false, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
            }
            int cut = Math.Max(2, Math.Min(plen - 1, midSld));
            return WriteRangeChunkedBatch(raw, pkt, cut, plen, plen, true, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl)
                && WriteRangeChunkedBatch(raw, pkt, 1, cut, plen, false, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl)
                && WriteRangeChunkedBatch(raw, pkt, 0, 1, plen, false, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
        }

        private static bool WriteDualLabelDisorderBatch(
            byte[] raw, ParsedPacket pkt, int start, int end, int subMid, int midSld, byte ttl,
            ref ushort step, ushort overrideTcpWindow,
            byte[] outBuf, ref int writeOff, WinDivertAddress[] outAddrs, ref int segIdx, ref WinDivertAddress tmpl)
        {
            int len = end - start;
            if (len <= 0) return true;
            if (len <= 2)
                return WriteRangeChunkedBatch(raw, pkt, start, end, end, true, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
            int cursor = start;
            if (subMid > cursor && midSld > subMid && midSld + 2 < end)
            {
                return WriteRangeChunkedBatch(raw, pkt, subMid, midSld, end, false, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl)
                    && WriteRangeChunkedBatch(raw, pkt, cursor, subMid, end, false, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl)
                    && WriteRangeChunkedBatch(raw, pkt, midSld + 2, end, end, false, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl)
                    && WriteRangeChunkedBatch(raw, pkt, midSld, midSld + 2, end, true, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
            }
            if (midSld > cursor && midSld + 2 < end)
            {
                return WriteRangeChunkedBatch(raw, pkt, midSld + 2, end, end, false, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl)
                    && WriteRangeChunkedBatch(raw, pkt, cursor, midSld, end, false, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl)
                    && WriteRangeChunkedBatch(raw, pkt, midSld, midSld + 2, end, true, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
            }
            int mid = cursor + Math.Max(1, (end - cursor) / 2);
            if (mid > cursor && mid < end)
            {
                return WriteRangeChunkedBatch(raw, pkt, mid, end, end, false, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl)
                    && WriteRangeChunkedBatch(raw, pkt, cursor, mid, end, true, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
            }
            return WriteRangeChunkedBatch(raw, pkt, cursor, end, end, true, ttl, ref step, overrideTcpWindow, outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl);
        }

        public static List<PacketEmission> BuildTcpTlsDesync(
            byte[] raw, int rawLen, ParsedPacket pkt, TcpStrategyId strat, int fakeTtl,
            string sni, int sniOff, int sniLen, byte[] dupSid, ushort overrideTcpWindow = 0)
        {
            if (strat == TcpStrategyId.PlainPassthrough || raw == null || pkt.TotalLen <= 0 || pkt.PayloadLen <= 0)
                return new List<PacketEmission>(0);

            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLen;
            if (off < 0 || off + plen > rawLen || off + plen > raw.Length)
                return new List<PacketEmission>(0);

            var list = new List<PacketEmission>(8);
            uint seq = pkt.TcpSeq;
            uint ack = pkt.TcpAck;
            byte fullTtl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            byte ft = (byte)Math.Max(4, Math.Min(32, fakeTtl > 0 ? fakeTtl : 10));
            ushort step = 1;

            int sniRel = (sniOff >= off && sniLen > 0 && sniOff + sniLen <= off + plen) ? (sniOff - off) : -1;
            int subMid, midSld, lastDotRel;
            ComputeLabelCuts(raw, off, plen, sniRel, sniLen, out subMid, out midSld, out lastDotRel);

            switch (strat)
            {
                case TcpStrategyId.HostFakeSplitBadAck:
                {
                    EmitHostFakeSplitBadAck(raw, pkt, plen, sniRel, sniLen, midSld, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }

                case TcpStrategyId.SeqOvlMicroDisorder:
                {
                    int cut0 = Math.Min(2, plen);
                    EmitSeqOvlPrefix(raw, pkt, "www.google.com", cut0, fullTtl, ref step, list, overrideTcpWindow);
                    if (cut0 < plen)
                        EmitDualLabelMicroDisorder(raw, pkt, cut0, plen, subMid, midSld, false, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }

                case TcpStrategyId.SeqOvlSplit:
                {
                    int maxHead = MaxSegPayload - MaxSeqOvlPrefixLen;
                    int cut = Math.Max(1, Math.Min(plen, Math.Min(midSld > 1 ? midSld : Math.Max(1, plen / 2), maxHead)));
                    EmitSeqOvlPrefix(raw, pkt, "www.google.com", cut, fullTtl, ref step, list, overrideTcpWindow);
                    if (cut < plen)
                    {
                        if (midSld > cut && midSld < plen)
                        {
                            EmitRangeChunked(raw, pkt, cut, midSld, plen, fullTtl, ref step, list, overrideTcpWindow);
                            EmitRangeChunked(raw, pkt, midSld, plen, plen, fullTtl, ref step, list, overrideTcpWindow);
                        }
                        else
                        {
                            EmitRangeChunked(raw, pkt, cut, plen, plen, fullTtl, ref step, list, overrideTcpWindow);
                        }
                    }
                    return list;
                }

                case TcpStrategyId.BadAckMicroDisorder:
                {
                    EmitBenignFakeAtSeq(raw, pkt, "max.ru", dupSid, seq, unchecked(ack + BadAckDelta),
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, 0, ref step, list);
                    EmitBenignFakeAtSeq(raw, pkt, "www.google.com", dupSid, seq, unchecked(ack + BadAckDelta),
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, 0, ref step, list);
                    EmitDualLabelMicroDisorder(raw, pkt, 0, plen, subMid, midSld, true, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }

                case TcpStrategyId.ColexitBadSumDisorder:
                {
                    EmitBadSumGoogleFakeAtSeq(raw, pkt, seq, ack, (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, list);
                    EmitReverseMidSldSplit(raw, pkt, plen, midSld, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }

                case TcpStrategyId.ColexitCleanDisorder:
                {
                    EmitReverse1MidSldSplit(raw, pkt, plen, midSld, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }

                case TcpStrategyId.ColexitChronoWave:
                {
                    int b0Idx;
                    return BuildChronoWave(raw, rawLen, pkt, raw, pkt.PayloadOffset, pkt.PayloadLen, false, false, out b0Idx);
                }

                case TcpStrategyId.ColexitDualWave:
                {
                    int b0Idx;
                    return BuildDualWave(raw, rawLen, pkt, raw, pkt.PayloadOffset, pkt.PayloadLen, out b0Idx);
                }

                case TcpStrategyId.ColexitNullGate:
                    return BuildNullGate(raw, rawLen, pkt, raw, pkt.PayloadOffset, pkt.PayloadLen, false, true, 6, "www.google.com");

                case TcpStrategyId.ColexitNullGateInOrder:
                    return BuildNullGate(raw, rawLen, pkt, raw, pkt.PayloadOffset, pkt.PayloadLen, true, true, 6, "www.google.com");

                case TcpStrategyId.ColexitNullGateBadAck:
                    return BuildNullGate(raw, rawLen, pkt, raw, pkt.PayloadOffset, pkt.PayloadLen, false, false, 6, "www.google.com");

                case TcpStrategyId.ColexitFakeBadSeqDisorder:
                {
                    EmitBadSeqGoogleFake(raw, pkt, unchecked(seq - 10000u), ack, (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, ref step, list);
                    EmitReverse1MidSldSplit(raw, pkt, plen, midSld, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }

                case TcpStrategyId.MultiDisorder6:
                {
                    EmitMultiDisorder6(raw, pkt, plen, sniRel, subMid, midSld, lastDotRel, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }

                case TcpStrategyId.FakeAutoTtlDisorder:
                {
                    EmitBenignFakeAtSeq(raw, pkt, "max.ru", dupSid, seq, ack,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), ft, 0, ref step, list);
                    EmitBenignFakeAtSeq(raw, pkt, "www.google.com", dupSid, seq, ack,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), ft, 0, ref step, list);
                    EmitDualLabelMicroDisorder(raw, pkt, 0, plen, subMid, midSld, true, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }

                case TcpStrategyId.FakeBadTsDisorder:
                {
                    bool hasTs = HasTcpTimestampOption(raw, pkt.L4Offset, pkt.L4HeaderLen);
                    byte fakeFlags = hasTs ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagPsh;
                    int tsDelta = hasTs ? BadTsDelta : 0;
                    EmitBenignFakeAtSeq(raw, pkt, "max.ru", dupSid, seq, ack, fakeFlags, fullTtl, tsDelta, ref step, list);
                    EmitBenignFakeAtSeq(raw, pkt, "www.google.com", dupSid, seq, ack, fakeFlags, fullTtl, tsDelta, ref step, list);
                    EmitDualLabelMicroDisorder(raw, pkt, 0, plen, subMid, midSld, true, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }

                case TcpStrategyId.WhitelistSniPhantom:
                default:
                {
                    EmitBenignFakeAtSeq(raw, pkt, "max.ru", dupSid, seq, unchecked(ack + BadAckDelta),
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, 0, ref step, list);
                    EmitBenignFakeAtSeq(raw, pkt, "vk.com", dupSid, seq, ack,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), ft, 0, ref step, list);
                    int cut0 = Math.Min(2, plen);
                    EmitSeqOvlPrefix(raw, pkt, "gosuslugi.ru", cut0, fullTtl, ref step, list, overrideTcpWindow);
                    if (cut0 < plen)
                        EmitDualLabelMicroDisorder(raw, pkt, cut0, plen, subMid, midSld, false, fullTtl, ref step, list, overrideTcpWindow);
                    return list;
                }
            }
        }

        /// <summary>
        /// Stream-exact, MTU-safe (&lt;=1200B payload), MD5-free desync for PQ ClientHello continuation
        /// segments (Seg 2/3 where pkt.TcpSeq &gt; baseSeq). NEVER places prefix bytes below pkt.TcpSeq
        /// because seq - 211 would collide with real Seg 1 bytes in the server TCP receive buffer!
        /// </summary>
        public static List<PacketEmission> BuildTcpContinuationDesync(
            byte[] raw, int rawLen, ParsedPacket pkt, TcpStrategyId strat, int fakeTtl,
            string sni, int sniOff, int sniLen)
        {
            if (strat == TcpStrategyId.PlainPassthrough || raw == null || pkt.TotalLen <= 0 || pkt.PayloadLen <= 0)
                return new List<PacketEmission>(0);

            int off = pkt.PayloadOffset;
            int plen = pkt.PayloadLen;
            if (off < 0 || off + plen > rawLen || off + plen > raw.Length)
                return new List<PacketEmission>(0);

            var list = new List<PacketEmission>(8);

            uint seq = pkt.TcpSeq;
            uint ack = pkt.TcpAck;
            byte fullTtl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            byte ft = (byte)Math.Max(4, Math.Min(32, fakeTtl > 0 ? fakeTtl : 10));
            ushort step = 1;

            int sniRel = (sniOff >= off && sniLen > 0 && sniOff + sniLen <= off + plen) ? (sniOff - off) : -1;
            int subMid, midSld, lastDotRel;
            ComputeLabelCuts(raw, off, plen, sniRel, sniLen, out subMid, out midSld, out lastDotRel);

            switch (strat)
            {
                case TcpStrategyId.HostFakeSplitBadAck:
                    EmitHostFakeSplitBadAck(raw, pkt, plen, sniRel, sniLen, midSld, fullTtl, ref step, list);
                    return list;

                case TcpStrategyId.BadAckMicroDisorder:
                case TcpStrategyId.WhitelistSniPhantom:
                    EmitBenignFakeAtSeq(raw, pkt, "max.ru", null, seq, unchecked(ack + BadAckDelta),
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, 0, ref step, list);
                    EmitDualLabelMicroDisorder(raw, pkt, 0, plen, subMid, midSld, false, fullTtl, ref step, list);
                    return list;

                case TcpStrategyId.FakeAutoTtlDisorder:
                    EmitBenignFakeAtSeq(raw, pkt, "max.ru", null, seq, ack,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), ft, 0, ref step, list);
                    EmitDualLabelMicroDisorder(raw, pkt, 0, plen, subMid, midSld, false, fullTtl, ref step, list);
                    return list;

                case TcpStrategyId.FakeBadTsDisorder:
                {
                    bool hasTs = HasTcpTimestampOption(raw, pkt.L4Offset, pkt.L4HeaderLen);
                    byte fakeFlags = hasTs ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagPsh;
                    int tsDelta = hasTs ? BadTsDelta : 0;
                    EmitBenignFakeAtSeq(raw, pkt, "max.ru", null, seq, ack, fakeFlags, fullTtl, tsDelta, ref step, list);
                    EmitDualLabelMicroDisorder(raw, pkt, 0, plen, subMid, midSld, false, fullTtl, ref step, list);
                    return list;
                }

                case TcpStrategyId.SeqOvlSplit:
                {
                    int cut = Math.Max(1, Math.Min(plen - 1, midSld));
                    if (plen <= 1)
                    {
                        EmitRangeChunked(raw, pkt, 0, plen, plen, fullTtl, ref step, list);
                    }
                    else
                    {
                        EmitRangeChunked(raw, pkt, 0, cut, plen, fullTtl, ref step, list);
                        EmitRangeChunked(raw, pkt, cut, plen, plen, fullTtl, ref step, list);
                    }
                    return list;
                }

                case TcpStrategyId.ColexitBadSumDisorder:
                    EmitBadSumGoogleFakeAtSeq(raw, pkt, seq, ack, (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, list);
                    EmitReverseMidSldSplit(raw, pkt, plen, midSld, fullTtl, ref step, list);
                    return list;

                case TcpStrategyId.ColexitCleanDisorder:
                case TcpStrategyId.ColexitChronoWave:
                case TcpStrategyId.ColexitDualWave:
                case TcpStrategyId.ColexitNullGate:
                case TcpStrategyId.ColexitNullGateInOrder:
                case TcpStrategyId.ColexitNullGateBadAck:
                    EmitReverse1MidSldSplit(raw, pkt, plen, midSld, fullTtl, ref step, list);
                    return list;

                case TcpStrategyId.ColexitFakeBadSeqDisorder:
                    EmitBadSeqGoogleFake(raw, pkt, unchecked(seq - 66000u), ack, (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, ref step, list);
                    EmitReverse1MidSldSplit(raw, pkt, plen, midSld, fullTtl, ref step, list);
                    return list;

                case TcpStrategyId.MultiDisorder6:
                    EmitMultiDisorder6(raw, pkt, plen, sniRel, subMid, midSld, lastDotRel, fullTtl, ref step, list);
                    return list;

                case TcpStrategyId.SeqOvlMicroDisorder:
                default:
                    EmitDualLabelMicroDisorder(raw, pkt, 0, plen, subMid, midSld, false, fullTtl, ref step, list);
                    return list;
            }
        }

        private static void EmitHostFakeSplitBadAck(
            byte[] raw, ParsedPacket pkt, int plen, int sniRel, int sniLen, int midSld,
            byte fullTtl, ref ushort step, List<PacketEmission> list, ushort overrideTcpWindow = 0)
        {
            uint seq = pkt.TcpSeq;
            uint ack = pkt.TcpAck;
            uint badAck = unchecked(ack + BadAckDelta);
            if (sniRel >= 0 && sniLen >= 4 && sniRel + sniLen <= plen)
            {
                if (sniRel > 0)
                    EmitRangeChunked(raw, pkt, 0, sniRel, plen, fullTtl, ref step, list, overrideTcpWindow);

                list.Add(BuildTcpPkt(raw, pkt, HostFakePadBytes, 0, sniLen,
                    unchecked(seq + (uint)sniRel), badAck, ParsedPacket.FlagAck, fullTtl, step++, 0, false, true, overrideTcpWindow));

                int sniCut = (midSld > sniRel && midSld < sniRel + sniLen)
                    ? midSld
                    : (sniRel + Math.Max(1, sniLen / 2));
                if (sniCut <= sniRel) sniCut = sniRel + 1;
                if (sniCut >= plen) sniCut = plen - 1;

                if (sniCut > sniRel)
                    EmitRangeChunked(raw, pkt, sniRel, sniCut, plen, fullTtl, ref step, list, overrideTcpWindow);
                if (sniCut < plen)
                    EmitRangeChunked(raw, pkt, sniCut, plen, plen, fullTtl, ref step, list, overrideTcpWindow);
                return;
            }

            // No SNI in this segment (e.g., PQ Seg 1 before SNI): bad-ack www.google.com decoy + clean in-order 2-way split.
            EmitBenignFakeAtSeq(raw, pkt, "www.google.com", null, seq, badAck,
                (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh), fullTtl, 0, ref step, list);
            if (plen <= 1)
            {
                EmitRangeChunked(raw, pkt, 0, plen, plen, fullTtl, ref step, list, overrideTcpWindow);
            }
            else
            {
                int cut = Math.Max(1, Math.Min(plen - 1, midSld));
                EmitRangeChunked(raw, pkt, 0, cut, plen, fullTtl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, cut, plen, plen, fullTtl, ref step, list, overrideTcpWindow);
            }
        }

        private static void EmitSeqOvlPrefix(byte[] raw, ParsedPacket pkt, string fakeHost, int headLen, byte fullTtl, ref ushort step, List<PacketEmission> list, ushort overrideTcpWindow = 0)
        {
            byte[] pat = fakeHost == "www.google.com"
                ? DecoyRings.TryDequeueTlsGoogle(null)
                : DecoyRings.TryDequeueTlsWhitelist(fakeHost, null);
            if (pat == null) pat = DecoyRings.BuildFakeTlsClientHello(fakeHost, null);

            int prefixLen = Math.Max(64, Math.Min(MaxSeqOvlPrefixLen, pat.Length));
            int safeHead = Math.Max(0, Math.Min(headLen, MaxSegPayload - prefixLen));
            byte[] part0 = new byte[prefixLen + safeHead];
            int pcopy = Math.Min(prefixLen, pat.Length);
            if (pcopy > 0) Buffer.BlockCopy(pat, 0, part0, 0, pcopy);
            if (safeHead > 0) Buffer.BlockCopy(raw, pkt.PayloadOffset, part0, prefixLen, safeHead);

            byte flags = (safeHead >= pkt.PayloadLen)
                ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh)
                : ParsedPacket.FlagAck;

            list.Add(BuildTcpPkt(raw, pkt, part0, 0, part0.Length,
                unchecked(pkt.TcpSeq - (uint)prefixLen), pkt.TcpAck,
                flags, fullTtl, step++, 0, false, true, overrideTcpWindow));
        }

        private static void EmitBenignFakeAtSeq(
            byte[] raw, ParsedPacket pkt, string fakeHost, byte[] dupSid,
            uint seq, uint ack, byte flags, byte ttl, int tsDelta,
            ref ushort step, List<PacketEmission> list)
        {
            byte[] fk = fakeHost == "www.google.com"
                ? DecoyRings.TryDequeueTlsGoogle(dupSid)
                : DecoyRings.TryDequeueTlsWhitelist(fakeHost, dupSid);
            if (fk == null) fk = DecoyRings.BuildFakeTlsClientHello(fakeHost, dupSid);
            int fl = Math.Min(fk.Length, MaxSegPayload);
            list.Add(BuildTcpPkt(raw, pkt, fk, 0, fl, seq, ack, flags, ttl, step++, tsDelta, false, true));
        }

        private static void EmitBadSumGoogleFakeAtSeq(
            byte[] raw, ParsedPacket pkt, uint seq, uint ack, byte flags, byte ttl, List<PacketEmission> list)
        {
            byte[] fk = DecoyRings.TryDequeueTlsGoogle(null);
            if (fk == null) fk = DecoyRings.BuildFakeTlsClientHello("www.google.com", null);
            int fl = Math.Min(fk.Length, MaxSegPayload);
            list.Add(BuildTcpPkt(raw, pkt, fk, 0, fl, seq, ack, flags, ttl, 0, 0, true, true, 0, true));
        }

        private static void EmitBadSeqGoogleFake(
            byte[] raw, ParsedPacket pkt, uint fakeSeq, uint ack, byte flags, byte ttl, ref ushort step, List<PacketEmission> list)
        {
            byte[] fk = DecoyRings.TryDequeueTlsGoogle(null);
            if (fk == null) fk = DecoyRings.BuildFakeTlsClientHello("www.google.com", null);
            int fl = Math.Min(fk.Length, MaxSegPayload);
            list.Add(BuildTcpPkt(raw, pkt, fk, 0, fl, fakeSeq, ack, flags, ttl, step++, 0, false, true));
        }

        private static void EmitReverse1MidSldSplit(
            byte[] raw, ParsedPacket pkt, int plen, int midSld, byte ttl,
            ref ushort step, List<PacketEmission> list, ushort overrideTcpWindow = 0)
        {
            if (plen <= 1)
            {
                EmitRangeChunked(raw, pkt, 0, plen, plen, ttl, ref step, list, overrideTcpWindow, true);
                return;
            }
            if (plen == 2 || midSld <= 1)
            {
                EmitRangeChunked(raw, pkt, 1, plen, plen, ttl, ref step, list, overrideTcpWindow, true);
                EmitRangeChunked(raw, pkt, 0, 1, plen, ttl, ref step, list, overrideTcpWindow, false);
                return;
            }
            int cut = Math.Max(2, Math.Min(plen - 1, midSld));
            EmitRangeChunked(raw, pkt, cut, plen, plen, ttl, ref step, list, overrideTcpWindow, true);
            EmitRangeChunked(raw, pkt, 1, cut, plen, ttl, ref step, list, overrideTcpWindow, false);
            EmitRangeChunked(raw, pkt, 0, 1, plen, ttl, ref step, list, overrideTcpWindow, false);
        }

        private static void EmitReverseMidSldSplit(
            byte[] raw, ParsedPacket pkt, int plen, int midSld, byte ttl,
            ref ushort step, List<PacketEmission> list, ushort overrideTcpWindow = 0)
        {
            if (plen <= 1)
            {
                EmitRangeChunked(raw, pkt, 0, plen, plen, ttl, ref step, list, overrideTcpWindow, true);
                return;
            }
            int cut = Math.Max(1, Math.Min(plen - 1, midSld));
            EmitRangeChunked(raw, pkt, cut, plen, plen, ttl, ref step, list, overrideTcpWindow, true);
            EmitRangeChunked(raw, pkt, 0, cut, plen, ttl, ref step, list, overrideTcpWindow, false);
        }

        private static void EmitDualLabelMicroDisorder(
            byte[] raw, ParsedPacket pkt, int start, int end,
            int subMid, int midSld, bool headMicroSwap, byte ttl,
            ref ushort step, List<PacketEmission> list, ushort overrideTcpWindow = 0)
        {
            int len = end - start;
            if (len <= 0) return;
            if (len <= 2)
            {
                EmitRangeChunked(raw, pkt, start, end, end, ttl, ref step, list, overrideTcpWindow);
                return;
            }

            int cursor = start;
            if (headMicroSwap && start == 0 && subMid > 5 && end > 5)
            {
                EmitRangeChunked(raw, pkt, 1, 5, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, 0, 1, end, ttl, ref step, list, overrideTcpWindow);
                cursor = 5;
            }

            if (subMid > cursor && midSld > subMid && midSld + 2 < end)
            {
                EmitRangeChunked(raw, pkt, subMid, midSld, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, cursor, subMid, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, midSld + 2, end, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, midSld, midSld + 2, end, ttl, ref step, list, overrideTcpWindow, true);
                return;
            }

            if (midSld > cursor && midSld + 2 < end)
            {
                EmitRangeChunked(raw, pkt, midSld + 2, end, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, cursor, midSld, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, midSld, midSld + 2, end, ttl, ref step, list, overrideTcpWindow, true);
                return;
            }

            int mid = cursor + Math.Max(1, (end - cursor) / 2);
            if (mid > cursor && mid < end)
            {
                EmitRangeChunked(raw, pkt, mid, end, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, cursor, mid, end, ttl, ref step, list, overrideTcpWindow, true);
            }
            else
            {
                EmitRangeChunked(raw, pkt, cursor, end, end, ttl, ref step, list, overrideTcpWindow, true);
            }
        }

        private static void EmitMultiDisorder6(
            byte[] raw, ParsedPacket pkt, int plen,
            int sniRel, int subMid, int midSld, int lastDotRel,
            byte ttl, ref ushort step, List<PacketEmission> list, ushort overrideTcpWindow = 0)
        {
            EnsureCutArrays();
            int[] sc = t_sortedCuts;
            int scCount = 0;
            InsertSortedCut(sc, ref scCount, 1, plen);
            InsertSortedCut(sc, ref scCount, 2, plen);
            InsertSortedCut(sc, ref scCount, 5, plen);
            InsertSortedCut(sc, ref scCount, sniRel, plen);
            InsertSortedCut(sc, ref scCount, subMid, plen);
            InsertSortedCut(sc, ref scCount, midSld, plen);
            InsertSortedCut(sc, ref scCount, lastDotRel > 0 ? lastDotRel + 1 : -1, plen);

            int[] rs = t_cutStarts;
            int[] re = t_cutEnds;
            int rCount = 0;
            int prev = 0;
            for (int i = 0; i < scCount; i++)
            {
                int c = sc[i];
                if (c > prev && c < plen)
                {
                    AddChunkedRangesArr(prev, c, rs, re, ref rCount);
                    prev = c;
                }
            }
            AddChunkedRangesArr(prev, plen, rs, re, ref rCount);

            // Pairwise 2-segment micro-swaps keep SACK holes <= 1 (avoids 3-DupACK Fast Retransmit!).
            for (int i = 0; i < rCount; i += 2)
            {
                if (i + 1 < rCount)
                {
                    int s1 = rs[i + 1], e1 = re[i + 1];
                    byte f1 = (e1 == plen) ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagAck;
                    list.Add(BuildTcpPkt(raw, pkt, raw, pkt.PayloadOffset + s1, e1 - s1,
                        unchecked(pkt.TcpSeq + (uint)s1), pkt.TcpAck, f1, ttl, step++, 0, false, true, overrideTcpWindow));
                    int s0 = rs[i], e0 = re[i];
                    byte f0 = (e0 == plen || i + 2 >= rCount) ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagAck;
                    list.Add(BuildTcpPkt(raw, pkt, raw, pkt.PayloadOffset + s0, e0 - s0,
                        unchecked(pkt.TcpSeq + (uint)s0), pkt.TcpAck, f0, ttl, step++, 0, false, true, overrideTcpWindow));
                }
                else
                {
                    int s0 = rs[i], e0 = re[i];
                    list.Add(BuildTcpPkt(raw, pkt, raw, pkt.PayloadOffset + s0, e0 - s0,
                        unchecked(pkt.TcpSeq + (uint)s0), pkt.TcpAck, (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh),
                        ttl, step++, 0, false, true, overrideTcpWindow));
                }
            }
        }

        private static void EmitRangeChunked(
            byte[] raw, ParsedPacket pkt, int start, int end, int realTotalEnd,
            byte ttl, ref ushort step, List<PacketEmission> list, ushort overrideTcpWindow = 0, bool forceLastPsh = false)
        {
            int pos = start;
            while (pos < end)
            {
                int take = Math.Min(MaxSegPayload, end - pos);
                int chunkEnd = pos + take;
                bool isPsh = (chunkEnd == realTotalEnd) || (forceLastPsh && chunkEnd >= end);
                byte flags = isPsh
                    ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh)
                    : ParsedPacket.FlagAck;
                list.Add(BuildTcpPkt(raw, pkt, raw, pkt.PayloadOffset + pos, take,
                    unchecked(pkt.TcpSeq + (uint)pos), pkt.TcpAck, flags, ttl, step++, 0, false, true, overrideTcpWindow));
                pos = chunkEnd;
            }
        }

        private static void ComputeLabelCuts(byte[] raw, int off, int plen, int sniRel, int sniLen,
            out int subMid, out int midSld, out int lastDotRel)
        {
            lastDotRel = -1;
            if (sniRel >= 0 && sniLen >= 4 && sniRel + sniLen <= plen)
            {
                int prevDotAbs = off + sniRel - 1;
                int lastDotAbs = -1;
                int sniAbs = off + sniRel;
                int sniEndAbs = sniAbs + sniLen;
                for (int i = sniAbs; i < sniEndAbs; i++)
                {
                    if (raw[i] == (byte)'.')
                    {
                        if (lastDotAbs >= 0) prevDotAbs = lastDotAbs;
                        lastDotAbs = i;
                    }
                }
                if (lastDotAbs > sniAbs)
                {
                    lastDotRel = lastDotAbs - off;
                    int sldStartRel = prevDotAbs + 1 - off;
                    midSld = sldStartRel + Math.Max(1, (lastDotRel - sldStartRel) / 2);
                    if (prevDotAbs > sniAbs)
                        subMid = sniRel + Math.Max(1, ((prevDotAbs - off) - sniRel) / 2);
                    else
                        subMid = Math.Max(sniRel + 1, midSld - 1);

                    if (subMid >= midSld) subMid = Math.Max(1, midSld - 1);
                    if (midSld >= plen) midSld = Math.Max(2, plen - 2);
                    if (subMid < 1) subMid = 1;
                    return;
                }
            }

            // Fallback when SNI isn't located in this segment
            subMid = Math.Max(2, plen / 3);
            midSld = Math.Max(subMid + 1, (plen * 2) / 3);
            if (midSld + 2 >= plen && plen > 6)
            {
                midSld = plen - 3;
                subMid = Math.Max(2, midSld / 2);
            }
        }

        private static bool HasTcpTimestampOption(byte[] buf, int l4Off, int thl)
        {
            if (thl <= 20) return false;
            int i = l4Off + 20;
            int end = l4Off + thl;
            while (i < end)
            {
                byte k = buf[i];
                if (k == 0) return false;
                if (k == 1) { i++; continue; }
                if (i + 1 >= end) return false;
                int ol = buf[i + 1];
                if (ol < 2 || i + ol > end) return false;
                if (k == 8 && ol == 10) return true;
                i += ol;
            }
            return false;
        }

        public static List<PacketEmission> BuildHttpDesync(byte[] raw, int rawLen, ParsedPacket pkt, int hostValOff, int hostValLen)
        {
            var list = new List<PacketEmission>(4);
            if (raw == null || pkt.TotalLen <= 0 || pkt.PayloadLen < 8) return list;
            int split = Math.Min(3, pkt.PayloadLen - 1);
            byte ttl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            ushort step = 1;
            EmitRangeChunked(raw, pkt, 0, split, pkt.PayloadLen, ttl, ref step, list);
            EmitRangeChunked(raw, pkt, split, pkt.PayloadLen, pkt.PayloadLen, ttl, ref step, list);
            return list;
        }

        /// <summary>
        /// QUIC v1/v2 Initial desync: emits cryptographically valid Initial decoys matching real DCID &amp; version
        /// with benign SNI, protected by deliberately wrong non-zero UDP checksum (PreserveChecksum=true, IsImpostor=true).
        /// </summary>
        public static List<PacketEmission> BuildQuicDesync(byte[] raw, int rawLen, ParsedPacket pkt, QuicStrategyId strat, int cutoffTtl)
        {
            var list = new List<PacketEmission>(6);
            if (strat == QuicStrategyId.PlainPassthrough || raw == null || pkt.TotalLen <= 0 || !pkt.IsUdp) return list;

            byte[] dcid, scid; uint ver;
            if (!TlsAndQuicParser.TryExtractQuicDcid(raw, pkt.PayloadOffset, pkt.PayloadLen, out dcid, out scid, out ver))
                return list;
            if (ver != TlsAndQuicParser.QuicVersion1 && ver != TlsAndQuicParser.QuicVersion2)
                return list;

            byte fullTtl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            byte lowTtl = (byte)Math.Max(4, Math.Min(24, cutoffTtl > 0 ? cutoffTtl : 10));
            bool isCutoff = (strat == QuicStrategyId.MatchingDcidCutoff);
            int count = isCutoff ? 4 : 2;

            for (int i = 0; i < count; i++)
            {
                string sni = (i & 1) == 0 ? "max.ru" : "www.google.com";
                byte[] payload = DecoyRings.BuildQuicInitialForDcid(sni, dcid, scid, ver);
                byte ttl = isCutoff ? lowTtl : fullTtl;
                PacketEmission em = BuildUdpFake(raw, pkt, payload, ttl, (ushort)(i + 1));
                int l4 = pkt.IpHeaderLen;
                ushort cs = (ushort)(((em.Data[l4 + 6] << 8) | em.Data[l4 + 7]) ^ 0x5A5A);
                if (cs == 0) cs = 0x1234;
                IpUtil.WriteUInt16Be(em.Data, l4 + 6, cs);
                em.PreserveChecksum = true;
                em.IsImpostor = true;
                list.Add(em);
            }
            return list;
        }

        /// <summary>
        /// Colexit v17.0 ChronoWave: cuts a full (or reassembled Post-Quantum) TLS ClientHello at 7 SNI-aware
        /// boundaries ([1, sniExt+1, sniExt+2, host+2, sld+2, sld+5, endHost-2]), chunks every piece &lt;= 1180B,
        /// and emits in STRICT REVERSE TCP SEQ order (tail first -> byte 0 [0x16] LAST at byte0EmissionIndex)
        /// with optional PSH-all and BadSum host-sandwich decoy. Zero L5 mutation, zero TTL dependency.
        /// </summary>
        public static List<PacketEmission> BuildChronoWave(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen,
            bool pshAll, bool withBadSumHostSandwich,
            out int byte0EmissionIndex)
        {
            byte0EmissionIndex = -1;
            var list = new List<PacketEmission>(12);
            if (tmplRaw == null || tmplLen <= 0 || tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return list;

            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            int sniExtRel, hostRel, sldRel, endHostRel;
            string parsedSni;
            bool hasSni = TlsAndQuicParser.TryFindTlsSniCutPoints(
                fullCh, chOff, chLen, out sniExtRel, out hostRel, out sldRel, out endHostRel, out parsedSni);

            var cuts = new List<int>(8);
            if (hasSni)
            {
                int[] rawCuts = { 1, sniExtRel + 1, sniExtRel + 2, hostRel + 2, sldRel + 2, sldRel + 5, endHostRel - 2 };
                for (int i = 0; i < rawCuts.Length; i++)
                {
                    int c = rawCuts[i];
                    if (c >= 1 && c < chLen && !cuts.Contains(c))
                        cuts.Add(c);
                }
            }
            else
            {
                if (chLen > 1) cuts.Add(1);
                int half = Math.Max(2, chLen / 2);
                if (half > 1 && half < chLen && !cuts.Contains(half)) cuts.Add(half);
            }
            cuts.Sort();

            var segStarts = new List<int>(12);
            var segEnds = new List<int>(12);
            int prev = 0;
            for (int i = 0; i <= cuts.Count; i++)
            {
                int bound = i < cuts.Count ? cuts[i] : chLen;
                int cur = prev;
                while (cur < bound)
                {
                    int nxt = Math.Min(bound, cur + MaxSegPayload);
                    segStarts.Add(cur);
                    segEnds.Add(nxt);
                    cur = nxt;
                }
                prev = bound;
            }

            ushort step = 1;
            byte[] fakeHost = null;
            if (withBadSumHostSandwich && hasSni && endHostRel > hostRel)
            {
                int fLen = endHostRel - hostRel;
                fakeHost = new byte[fLen];
                const string decoy = "www.google.com";
                for (int i = 0; i < fLen; i++)
                    fakeHost[i] = (byte)decoy[i % decoy.Length];
            }

            for (int idx = segStarts.Count - 1; idx >= 0; idx--)
            {
                int s = segStarts[idx];
                int e = segEnds[idx];
                if (fakeHost != null && s == hostRel + 2)
                {
                    PacketEmission decoyEm = BuildTcpPkt(
                        tmplRaw, tmplPkt, fakeHost, 0, fakeHost.Length,
                        unchecked(tmplPkt.TcpSeq + (uint)hostRel), tmplPkt.TcpAck,
                        (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh),
                        fullTtl, step++, 0, false, true, 0, true);
                    decoyEm.PreserveChecksum = true;
                    list.Add(decoyEm);
                }

                byte flags = (pshAll || e == chLen || idx == 0)
                    ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh)
                    : ParsedPacket.FlagAck;
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, fullCh, chOff + s, e - s,
                    unchecked(tmplPkt.TcpSeq + (uint)s), tmplPkt.TcpAck,
                    flags, fullTtl, step++, 0, false, true));
                if (idx == 0)
                    byte0EmissionIndex = list.Count - 1;
            }
            return list;
        }

        /// <summary>
        /// Colexit v18.0 DualWave: emits 2x full 517B www.google.com TLS 1.3 ClientHello decoys at base TCP SEQ
        /// with negative 66000 bad-ACK (ack - 66000) and PSH|ACK (ipIdDelta = 1, 2), followed by BuildChronoWave
        /// (7-cut strict reverse SNI shred with PSH|ACK on every segment, zero BadSum sandwich, byte 0 last).
        /// </summary>
        public static List<PacketEmission> BuildDualWave(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen,
            out int byte0EmissionIndex)
        {
            byte0EmissionIndex = -1;
            var list = new List<PacketEmission>(14);
            if (tmplRaw == null || tmplLen <= 0 || tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return list;

            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            uint badAck = unchecked(tmplPkt.TcpAck - 66000u);
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);

            byte[] fk = DecoyRings.TryDequeueTlsGoogle(null) ?? DecoyRings.BuildFakeTlsClientHello("www.google.com", null);
            int fl = Math.Min(fk.Length, MaxSegPayload);
            list.Add(BuildTcpPkt(tmplRaw, tmplPkt, fk, 0, fl, tmplPkt.TcpSeq, badAck, pshAck, fullTtl, 1, 0, false, true));
            list.Add(BuildTcpPkt(tmplRaw, tmplPkt, fk, 0, fl, tmplPkt.TcpSeq, badAck, pshAck, fullTtl, 2, 0, false, true));

            ParsedPacket cwPkt = tmplPkt;
            cwPkt.IpId = unchecked((ushort)(tmplPkt.IpId + 2));
            if (cwPkt.IpId == 0) cwPkt.IpId = 1;
            int cwByte0;
            List<PacketEmission> cw = BuildChronoWave(tmplRaw, tmplLen, cwPkt, fullCh, chOff, chLen, true, false, out cwByte0);
            for (int i = 0; i < cw.Count; i++)
                list.Add(cw[i]);
            byte0EmissionIndex = cwByte0 >= 0 ? (2 + cwByte0) : -1;
            return list;
        }

        /// <summary>
        /// Colexit v18.0 GGC Paced 3-Segment Reverse Shred (and Dup2 when duplicateEach == true):
        /// splits full/reassembled ClientHello into [mid..chLen], [1..mid], [0..1] where mid = sldRel + 2
        /// (clamped to [2, chLen - 1], fallback chLen / 2), chunked &lt;= MaxSegPayload in strict reverse SEQ order
        /// with PSH|ACK and valid checksums on every segment (zero fakes, zero TTL dependency).
        /// </summary>
        public static List<PacketEmission> BuildPaced3SegReverse(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen,
            bool duplicateEach = false)
        {
            var list = new List<PacketEmission>(duplicateEach ? 12 : 6);
            if (tmplRaw == null || tmplLen <= 0 || tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return list;

            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);

            int sniExtRel, hostRel, sldRel, endHostRel;
            string parsedSni;
            bool hasSni = TlsAndQuicParser.TryFindTlsSniCutPoints(
                fullCh, chOff, chLen, out sniExtRel, out hostRel, out sldRel, out endHostRel, out parsedSni);

            var cuts = new List<int>(2);
            if (chLen > 1)
                cuts.Add(1);
            if (chLen > 2)
            {
                int rawMid = hasSni ? (sldRel + 2) : (chLen / 2);
                int mid = Math.Max(2, Math.Min(chLen - 1, rawMid));
                if (!cuts.Contains(mid))
                    cuts.Add(mid);
            }

            var segStarts = new List<int>(6);
            var segEnds = new List<int>(6);
            int prev = 0;
            for (int i = 0; i <= cuts.Count; i++)
            {
                int bound = i < cuts.Count ? cuts[i] : chLen;
                int cur = prev;
                while (cur < bound)
                {
                    int nxt = Math.Min(bound, cur + MaxSegPayload);
                    segStarts.Add(cur);
                    segEnds.Add(nxt);
                    cur = nxt;
                }
                prev = bound;
            }

            ushort step = 1;
            for (int idx = segStarts.Count - 1; idx >= 0; idx--)
            {
                int s = segStarts[idx];
                int e = segEnds[idx];
                uint segSeq = unchecked(tmplPkt.TcpSeq + (uint)s);
                int segLen = e - s;
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, fullCh, chOff + s, segLen,
                    segSeq, tmplPkt.TcpAck, pshAck, fullTtl, step++, 0, false, true));
                if (duplicateEach)
                {
                    list.Add(BuildTcpPkt(
                        tmplRaw, tmplPkt, fullCh, chOff + s, segLen,
                        segSeq, tmplPkt.TcpAck, pshAck, fullTtl, step++, 0, false, true));
                }
            }
            return list;
        }

        /// <summary>
        /// Colexit v18.0 GGC Paced 5-Segment Reverse Shred:
        /// cuts full/reassembled ClientHello at { 1, hostRel + 2, sldRel + 2, endHostRel - 2 }
        /// (deduped, sorted, clamped to [1, chLen - 1]; fallback { 1, chLen / 2 }), chunks &lt;= MaxSegPayload,
        /// and emits all segments in strict reverse SEQ order with PSH|ACK and valid checksums (zero fakes).
        /// </summary>
        public static List<PacketEmission> BuildPaced5SegReverse(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen)
        {
            var list = new List<PacketEmission>(8);
            if (tmplRaw == null || tmplLen <= 0 || tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return list;

            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);

            int sniExtRel, hostRel, sldRel, endHostRel;
            string parsedSni;
            bool hasSni = TlsAndQuicParser.TryFindTlsSniCutPoints(
                fullCh, chOff, chLen, out sniExtRel, out hostRel, out sldRel, out endHostRel, out parsedSni);

            var cuts = new List<int>(4);
            if (chLen > 1)
            {
                if (hasSni)
                {
                    int[] rawCuts = { 1, hostRel + 2, sldRel + 2, endHostRel - 2 };
                    for (int i = 0; i < rawCuts.Length; i++)
                    {
                        int c = Math.Max(1, Math.Min(chLen - 1, rawCuts[i]));
                        if (!cuts.Contains(c))
                            cuts.Add(c);
                    }
                }
                else
                {
                    cuts.Add(1);
                    int half = Math.Max(1, Math.Min(chLen - 1, chLen / 2));
                    if (!cuts.Contains(half))
                        cuts.Add(half);
                }
                cuts.Sort();
            }

            var segStarts = new List<int>(8);
            var segEnds = new List<int>(8);
            int prev = 0;
            for (int i = 0; i <= cuts.Count; i++)
            {
                int bound = i < cuts.Count ? cuts[i] : chLen;
                int cur = prev;
                while (cur < bound)
                {
                    int nxt = Math.Min(bound, cur + MaxSegPayload);
                    segStarts.Add(cur);
                    segEnds.Add(nxt);
                    cur = nxt;
                }
                prev = bound;
            }

            ushort step = 1;
            for (int idx = segStarts.Count - 1; idx >= 0; idx--)
            {
                int s = segStarts[idx];
                int e = segEnds[idx];
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, fullCh, chOff + s, e - s,
                    unchecked(tmplPkt.TcpSeq + (uint)s), tmplPkt.TcpAck,
                    pshAck, fullTtl, step++, 0, false, true));
            }
            return list;
        }

        /// <summary>
        /// Colexit v18.1 MirageWave v3: emits the single prebuilt static cached 8B-DCID (4B Magic SCID C0-1E-51-7A, PN=0) 1200B
        /// www.google.com QUIC v1 Initial repeated across a low-TTL ECMP ladder (10..15, zero 128 echo leak)
        /// with valid UDP checksums, zero hot-path crypto, and zero GGC multi-DCID rate limiting.
        /// </summary>
        public static List<PacketEmission> BuildQuicMirageWaveV2(
            byte[] raw, int rawLen, ParsedPacket pkt, byte[] ttlLadder)
        {
            if (ttlLadder == null || ttlLadder.Length == 0)
                ttlLadder = new byte[] { 10, 11, 12, 13, 14, 15 };
            var list = new List<PacketEmission>(ttlLadder.Length);
            if (raw == null || rawLen <= 0 || pkt.TotalLen <= 0 || !pkt.IsUdp) return list;

            byte[] payload = DecoyRings.GetStaticQuicGoogleDecoy();
            if (payload == null || payload.Length < 1200 || payload[5] != 8 || payload[14] != 4 ||
                payload[15] != 0xC0 || payload[16] != 0x1E || payload[17] != 0x51 || payload[18] != 0x7A)
                payload = DecoyRings.BuildQuicV1InitialMagicScid("www.google.com");

            for (int i = 0; i < ttlLadder.Length; i++)
            {
                byte ttl = (byte)Math.Max(5, Math.Min(128, (int)ttlLadder[i]));
                PacketEmission em = BuildUdpFake(raw, pkt, payload, ttl, (ushort)(i + 1));
                em.IsImpostor = true;
                em.PreserveChecksum = false;
                list.Add(em);
            }
            return list;
        }

        /// <summary>
        /// Zero-allocation direct-to-batch MirageWave v3.1 QUIC Initial decoy emitter.
        /// Computes full IP+UDP checksum once on packet #0, then clones with IPv4 header-only updates.
        /// </summary>
        public static int BuildQuicMirageWaveV2Batch(
            byte[] raw, int rawLen, ParsedPacket pkt, byte[] ttlLadder, int ladderCount,
            byte[] outBatchBuf, WinDivertAddress[] outAddrs, ref WinDivertAddress baseAddr, out int totalBytes)
        {
            totalBytes = 0;
            if (raw == null || rawLen <= 0 || outBatchBuf == null || outAddrs == null ||
                pkt.TotalLen <= 0 || !pkt.IsUdp || ttlLadder == null || ladderCount <= 0 ||
                ladderCount > ttlLadder.Length)
                return 0;

            byte[] staticPayload = DecoyRings.GetStaticQuicGoogleDecoy();
            bool isStatic = staticPayload != null && staticPayload.Length >= 1200 &&
                            staticPayload[5] == 8 && staticPayload[14] == 4 &&
                            staticPayload[15] == 0xC0 && staticPayload[16] == 0x1E &&
                            staticPayload[17] == 0x51 && staticPayload[18] == 0x7A;
            byte[] payload = isStatic ? staticPayload : DecoyRings.BuildQuicV1InitialMagicScid("www.google.com");

            int ipLen = pkt.IpHeaderLen;
            int udpLen = 8 + payload.Length;
            int total = ipLen + udpLen;
            if (ladderCount > outAddrs.Length || total * ladderCount > outBatchBuf.Length ||
                ipLen > rawLen || pkt.L4Offset + 8 > rawLen)
                return 0;

            WinDivertAddress tmpl = baseAddr;
            tmpl.Impostor = true;
            tmpl.IPChecksum = true;
            tmpl.TCPChecksum = true;
            tmpl.UDPChecksum = true;

            byte ttl0 = (byte)Math.Max(5, Math.Min(128, (int)ttlLadder[0]));
            Buffer.BlockCopy(raw, 0, outBatchBuf, 0, ipLen);
            Buffer.BlockCopy(raw, pkt.L4Offset, outBatchBuf, ipLen, 8);
            Buffer.BlockCopy(payload, 0, outBatchBuf, ipLen + 8, payload.Length);
            if (!pkt.IsIPv6)
            {
                IpUtil.WriteUInt16Be(outBatchBuf, 2, (ushort)total);
                ushort ipId0 = unchecked((ushort)(pkt.IpId + 1));
                if (ipId0 == 0) ipId0 = 1;
                IpUtil.WriteUInt16Be(outBatchBuf, 4, ipId0);
                outBatchBuf[8] = ttl0;
            }
            else
            {
                IpUtil.WriteUInt16Be(outBatchBuf, 4, (ushort)((ipLen - 40) + udpLen));
                outBatchBuf[7] = ttl0;
            }
            IpUtil.WriteUInt16Be(outBatchBuf, ipLen + 4, (ushort)udpLen);
            if (isStatic)
                Checksums.UpdateIpAndUdpChecksumsPrecomputedAt(outBatchBuf, 0, total, pkt.IsIPv6, ipLen, udpLen, DecoyRings.GetStaticQuicGoogleDecoySum());
            else
                Checksums.UpdateIpAndTransportChecksumsAt(outBatchBuf, 0, total, pkt.IsIPv6, ipLen, 17, udpLen);

            int segIdx = 0;
            int writeOff = total;
            outAddrs[segIdx++] = tmpl;

            for (int i = 1; i < ladderCount; i++)
            {
                byte ttlI = (byte)Math.Max(5, Math.Min(128, (int)ttlLadder[i]));
                if (!WriteIdenticalIpCloneBatch(outBatchBuf, 0, total, pkt, ttlI, (ushort)(i + 1), false,
                        ref writeOff, outAddrs, ref segIdx, ref tmpl))
                {
                    totalBytes = 0;
                    return 0;
                }
            }

            totalBytes = writeOff;
            return segIdx;
        }

        /// <summary>
        /// Colexit QuantumWave QUIC Mirage: emits valid-checksum 1200B www.google.com QUIC v1 Initial decoys
        /// with fresh random DCIDs and Impostor-compensated alternating TTLs before forwarding the real packet.
        /// </summary>
        public static List<PacketEmission> BuildQuicQuantumMirage(
            byte[] raw, int rawLen, ParsedPacket pkt,
            byte primaryImpostorTtl, byte altImpostorTtl, int repeats)
        {
            int reps = Math.Max(1, Math.Min(12, repeats));
            var list = new List<PacketEmission>(reps);
            if (raw == null || rawLen <= 0 || pkt.TotalLen <= 0 || !pkt.IsUdp) return list;
            byte pTtl = (byte)Math.Max(5, Math.Min(128, (int)primaryImpostorTtl));
            byte aTtl = (byte)Math.Max(5, Math.Min(128, (int)altImpostorTtl));

            for (int i = 0; i < reps; i++)
            {
                byte[] payload = DecoyRings.TryDequeueQuicGoogle();
                if (payload == null || payload.Length < 1200)
                    payload = DecoyRings.BuildQuicV1Initial("www.google.com");
                byte ttl = (i & 1) == 0 ? pTtl : aTtl;
                PacketEmission em = BuildUdpFake(raw, pkt, payload, ttl, (ushort)(i + 1));
                em.IsImpostor = true;
                em.PreserveChecksum = false;
                list.Add(em);
            }
            return list;
        }

        /// <summary>
        /// Colexit v19.0 NullGate: emits Null-Prelude (4x 0x00) + 681B/664B synthetic TLS 1.3 Mirage Anchor decoys
        /// with negative bad-ACK (ack - 66000) and optional PAWS TSval shift + TS-to-front reordering, followed by
        /// real ClientHello segments (with optional seqovl=681/664 on byte 0) chunked &lt;= MaxNullGateChunk (1360B).
        /// Supports IPv4 and IPv6 and full/reassembled PQ ClientHellos up to 6144B+.
        /// </summary>
        public static List<PacketEmission> BuildNullGate(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen,
            bool inOrder, bool usePaws, int repeats, string decoySni,
            ushort overrideTcpWindow = 0, bool multiSniCut = false, int preSniRel = -1, int preSniLen = 0)
        {
            if (tmplRaw == null || tmplLen <= 0 || tmplLen > tmplRaw.Length || tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                tmplPkt.IpHeaderLen < 20 || tmplPkt.IpHeaderLen > tmplLen ||
                tmplPkt.L4Offset < 0 || tmplPkt.L4HeaderLen < 20 || tmplPkt.L4Offset + tmplPkt.L4HeaderLen > tmplLen ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return new List<PacketEmission>(0);

            byte[] fk = (decoySni == "max.ru")
                ? DecoyRings.GetStaticTlsMax664()
                : DecoyRings.GetStaticTlsGoogle681();
            bool hasTs = HasTcpTimestampOption(tmplRaw, tmplPkt.L4Offset, tmplPkt.L4HeaderLen);
            uint decoyAck = (usePaws && hasTs)
                ? unchecked(tmplPkt.TcpAck - 66000u)
                : unchecked(tmplPkt.TcpAck + BadAckDelta);
            int tsDelta = (usePaws && hasTs) ? BadTsDelta : 0;
            bool doTsUp = (usePaws && hasTs);
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            int reps = Math.Max(2, Math.Min(10, repeats));
            ushort step = 1;
            var list = new List<PacketEmission>(reps * 2 + 10);

            for (int i = 0; i < reps; i++)
            {
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, NullPrelude4, 0, NullPrelude4.Length,
                    tmplPkt.TcpSeq, decoyAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), tsDelta, false, true, 0, false, doTsUp));
            }
            for (int i = 0; i < reps; i++)
            {
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, fk, 0, fk.Length,
                    tmplPkt.TcpSeq, decoyAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), tsDelta, false, true, 0, false, doTsUp));
            }

            int[] cuts = t_ngCuts;
            if (cuts == null) { cuts = new int[4]; t_ngCuts = cuts; }
            int cutCount = ComputeNullGateCutsNoAlloc(fullCh, chOff, chLen, multiSniCut, preSniRel, preSniLen, cuts);

            byte[] p1SeqOvl = new byte[fk.Length + 1];
            Buffer.BlockCopy(fk, 0, p1SeqOvl, 0, fk.Length);
            p1SeqOvl[fk.Length] = fullCh[chOff];

            uint p1Seq = unchecked(tmplPkt.TcpSeq - (uint)fk.Length);
            if (inOrder)
            {
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, p1SeqOvl, 0, p1SeqOvl.Length,
                    p1Seq, tmplPkt.TcpAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, true, overrideTcpWindow));
                if (chLen > 1)
                {
                    int start = 1;
                    for (int ci = 0; ci < cutCount; ci++)
                    {
                        int c = cuts[ci];
                        if (c > start)
                        {
                            EmitNullGateRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, start, c, pshAck, fullTtl, ref step, list, overrideTcpWindow);
                            start = c;
                        }
                    }
                    if (start < chLen)
                        EmitNullGateRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, start, chLen, pshAck, fullTtl, ref step, list, overrideTcpWindow);
                }
            }
            else
            {
                if (chLen > 1)
                {
                    int end = chLen;
                    for (int ci = cutCount - 1; ci >= 0; ci--)
                    {
                        int c = cuts[ci];
                        if (c < end)
                        {
                            EmitNullGateRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, c, end, pshAck, fullTtl, ref step, list, overrideTcpWindow);
                            end = c;
                        }
                    }
                    if (end > 1)
                        EmitNullGateRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, 1, end, pshAck, fullTtl, ref step, list, overrideTcpWindow);
                }
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, p1SeqOvl, 0, p1SeqOvl.Length,
                    p1Seq, tmplPkt.TcpAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, true, overrideTcpWindow));
            }

            return list;
        }

        private static ushort NextNonZeroIpIdStep(ParsedPacket tmplPkt, ref ushort step)
        {
            ushort s = step++;
            if (!tmplPkt.IsIPv6 && unchecked((ushort)(tmplPkt.IpId + s)) == 0)
                s = step++;
            return s;
        }

        private static int ComputeNullGateCutsNoAlloc(
            byte[] fullCh, int chOff, int chLen, bool multiSniCut, int preSniRel, int preSniLen, int[] outCuts)
        {
            if (chLen <= 2) return 0;
            int hostRel, sldRel, endHostRel;
            bool hasSni = TlsAndQuicParser.TryFindSldBoundsNoAlloc(
                fullCh, chOff, chLen, preSniRel, preSniLen, out hostRel, out sldRel, out endHostRel);
            int count = 0;
            if (!multiSniCut || !hasSni)
            {
                int rawMid = hasSni ? (sldRel + 2) : (chLen / 2);
                int mid = Math.Max(2, Math.Min(chLen - 1, rawMid));
                outCuts[count++] = mid;
                return count;
            }
            int c1 = sldRel + 2;
            int c2 = (sldRel + 6 < endHostRel) ? (sldRel + 6) : -1;
            int c3 = (endHostRel - 2 > sldRel + 2) ? (endHostRel - 2) : -1;
            InsertSortedCutRange(outCuts, ref count, c1, 2, chLen - 1);
            if (c2 > 0) InsertSortedCutRange(outCuts, ref count, c2, 2, chLen - 1);
            if (c3 > 0) InsertSortedCutRange(outCuts, ref count, c3, 2, chLen - 1);
            if (count == 0)
                outCuts[count++] = Math.Max(2, Math.Min(chLen - 1, chLen / 2));
            return count;
        }

        private static void InsertSortedCutRange(int[] arr, ref int count, int val, int minVal, int maxVal)
        {
            int c = Math.Max(minVal, Math.Min(maxVal, val));
            if (count >= arr.Length) return;
            int idx = count;
            for (int i = 0; i < count; i++)
            {
                if (arr[i] == c) return;
                if (arr[i] > c) { idx = i; break; }
            }
            for (int i = count; i > idx; i--) arr[i] = arr[i - 1];
            arr[idx] = c;
            count++;
        }

        private static void EmitNullGateRangeChunked(
            byte[] tmplRaw, ParsedPacket tmplPkt, byte[] fullCh, int chOff,
            int start, int end, byte flags, byte ttl, ref ushort step, List<PacketEmission> list,
            ushort overrideTcpWindow = 0)
        {
            int pos = start;
            while (pos < end)
            {
                int take = Math.Min(MaxNullGateChunk, end - pos);
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, fullCh, chOff + pos, take,
                    unchecked(tmplPkt.TcpSeq + (uint)pos), tmplPkt.TcpAck,
                    flags, ttl, NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, true, overrideTcpWindow));
                pos += take;
            }
        }

        private static void EmitQuadGateRangeChunked(
            byte[] tmplRaw, ParsedPacket tmplPkt, byte[] fullCh, int chOff,
            int start, int end, byte flags, byte ttl, bool forceZeroIpId, ref ushort step, List<PacketEmission> list)
        {
            int pos = start;
            while (pos < end)
            {
                int take = Math.Min(MaxNullGateChunk, end - pos);
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, fullCh, chOff + pos, take,
                    unchecked(tmplPkt.TcpSeq + (uint)pos), tmplPkt.TcpAck,
                    flags, ttl, NextNonZeroIpIdStep(tmplPkt, ref step), 0, forceZeroIpId, true));
                pos += take;
            }
        }

        private static int ComputeQuadGateMidCut(byte[] fullCh, int chOff, int chLen)
        {
            int hostRel, sldRel, endHostRel;
            bool hasSni = TlsAndQuicParser.TryFindSldBoundsNoAlloc(
                fullCh, chOff, chLen, -1, 0, out hostRel, out sldRel, out endHostRel);
            if (chLen == 2) return 2;
            if (chLen > 2)
            {
                int rawMid = hasSni ? (sldRel + 2) : (chLen / 2);
                return Math.Max(2, Math.Min(chLen - 1, rawMid));
            }
            return 1;
        }

        private static bool WriteNullGateSeqOvlByte0Batch(
            byte[] tmplRaw, ParsedPacket tmplPkt, byte[] fk, uint fkSum, byte realByte0,
            uint p1Seq, byte flags, byte ttl, ushort ipIdDelta, ushort overrideTcpWindow,
            byte[] outBuf, ref int writeOff, WinDivertAddress[] outAddrs, ref int segIdx, ref WinDivertAddress tmpl)
        {
            int ipLen = tmplPkt.IpHeaderLen;
            int thl = tmplPkt.L4HeaderLen;
            int pLen = fk.Length + 1;
            int total = ipLen + thl + pLen;
            if (segIdx >= outAddrs.Length || writeOff + total > outBuf.Length) return false;
            int baseOff = writeOff;
            Buffer.BlockCopy(tmplRaw, 0, outBuf, baseOff, ipLen);
            Buffer.BlockCopy(tmplRaw, tmplPkt.L4Offset, outBuf, baseOff + ipLen, thl);
            Buffer.BlockCopy(fk, 0, outBuf, baseOff + ipLen + thl, fk.Length);
            outBuf[baseOff + ipLen + thl + fk.Length] = realByte0;
            if (!tmplPkt.IsIPv6)
            {
                IpUtil.WriteUInt16Be(outBuf, baseOff + 2, (ushort)total);
                ushort ipId = unchecked((ushort)(tmplPkt.IpId + ipIdDelta));
                if (ipId == 0) ipId = 1;
                IpUtil.WriteUInt16Be(outBuf, baseOff + 4, ipId);
                outBuf[baseOff + 8] = ttl;
            }
            else
            {
                IpUtil.WriteUInt16Be(outBuf, baseOff + 4, (ushort)((ipLen - 40) + thl + pLen));
                outBuf[baseOff + 7] = ttl;
            }
            IpUtil.WriteUInt32Be(outBuf, baseOff + ipLen + 4, p1Seq);
            IpUtil.WriteUInt32Be(outBuf, baseOff + ipLen + 8, tmplPkt.TcpAck);
            outBuf[baseOff + ipLen + 13] = flags;
            if (overrideTcpWindow > 0)
                IpUtil.WriteUInt16Be(outBuf, baseOff + ipLen + 14, overrideTcpWindow);
            IpUtil.WriteUInt16Be(outBuf, baseOff + ipLen + 18, 0);
            uint p1Sum = fkSum + ((fk.Length & 1) == 1 ? (uint)realByte0 : ((uint)realByte0 << 8));
            Checksums.UpdateIpAndTcpChecksumsPrecomputedAt(outBuf, baseOff, total, tmplPkt.IsIPv6, ipLen, thl, pLen, p1Sum);
            outAddrs[segIdx++] = tmpl;
            writeOff = baseOff + total;
            return true;
        }

        private static bool WriteNullGateRangeChunkedBatch(
            byte[] tmplRaw, ParsedPacket tmplPkt, byte[] fullCh, int chOff,
            int start, int end, byte flags, byte ttl, bool forceZeroIpId, ref ushort step,
            byte[] outBuf, ref int writeOff, WinDivertAddress[] outAddrs, ref int segIdx, ref WinDivertAddress tmpl,
            ushort overrideTcpWindow = 0)
        {
            int pos = start;
            while (pos < end)
            {
                int take = Math.Min(MaxNullGateChunk, end - pos);
                if (!WriteTcpPktBatch(
                        tmplRaw, tmplPkt, fullCh, chOff + pos, take,
                        unchecked(tmplPkt.TcpSeq + (uint)pos), tmplPkt.TcpAck,
                        flags, ttl, NextNonZeroIpIdStep(tmplPkt, ref step), 0, forceZeroIpId, overrideTcpWindow,
                        outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return false;
                pos += take;
            }
            return true;
        }

        /// <summary>
        /// Zero-allocation direct-to-batch Colexit NullGate / WinPulse emitter for WinDivertSendEx.
        /// Clones repeated NullPrelude4 and static Mirage Anchor packets with IPv4 header-only checksum updates.
        /// </summary>
        public static int BuildNullGateBatch(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen,
            bool inOrder, bool usePaws, int repeats, string decoySni,
            byte[] outBatchBuf, WinDivertAddress[] outAddrs, ref WinDivertAddress baseAddr, out int totalBytes,
            ushort overrideTcpWindow = 0, bool multiSniCut = false, int preSniRel = -1, int preSniLen = 0)
        {
            totalBytes = 0;
            if (tmplRaw == null || tmplLen <= 0 || tmplLen > tmplRaw.Length || outBatchBuf == null || outAddrs == null ||
                tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                tmplPkt.IpHeaderLen < 20 || tmplPkt.IpHeaderLen > tmplLen ||
                tmplPkt.L4Offset < 0 || tmplPkt.L4HeaderLen < 20 || tmplPkt.L4Offset + tmplPkt.L4HeaderLen > tmplLen ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return 0;

            bool isMax = (decoySni == "max.ru");
            byte[] fk = isMax ? DecoyRings.GetStaticTlsMax664() : DecoyRings.GetStaticTlsGoogle681();
            uint fkSum = isMax ? DecoyRings.GetStaticTlsMax664Sum() : DecoyRings.GetStaticTlsGoogle681Sum();
            bool hasTs = HasTcpTimestampOption(tmplRaw, tmplPkt.L4Offset, tmplPkt.L4HeaderLen);
            uint decoyAck = (usePaws && hasTs)
                ? unchecked(tmplPkt.TcpAck - 66000u)
                : unchecked(tmplPkt.TcpAck + BadAckDelta);
            int tsDelta = (usePaws && hasTs) ? BadTsDelta : 0;
            bool doTsUp = (usePaws && hasTs);
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            int reps = Math.Max(2, Math.Min(10, repeats));
            ushort step = 1;
            int writeOff = 0;
            int segIdx = 0;

            WinDivertAddress tmpl = baseAddr;
            tmpl.Impostor = true;
            tmpl.IPChecksum = true;
            tmpl.TCPChecksum = true;
            tmpl.UDPChecksum = true;

            int nullSrcOff = writeOff;
            if (!WriteTcpPktBatch(
                    tmplRaw, tmplPkt, NullPrelude4, 0, NullPrelude4.Length,
                    tmplPkt.TcpSeq, decoyAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), tsDelta, false, 0,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, false, false, doTsUp,
                    null, 0, 0, true, 0u))
                return 0;
            int nullPktLen = writeOff - nullSrcOff;
            for (int i = 1; i < reps; i++)
            {
                if (!WriteIdenticalIpCloneBatch(outBatchBuf, nullSrcOff, nullPktLen, tmplPkt, 0,
                        NextNonZeroIpIdStep(tmplPkt, ref step), false, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return 0;
            }

            int fkSrcOff = writeOff;
            if (!WriteTcpPktBatch(
                    tmplRaw, tmplPkt, fk, 0, fk.Length,
                    tmplPkt.TcpSeq, decoyAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), tsDelta, false, 0,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, false, false, doTsUp,
                    null, 0, 0, true, fkSum))
                return 0;
            int fkPktLen = writeOff - fkSrcOff;
            for (int i = 1; i < reps; i++)
            {
                if (!WriteIdenticalIpCloneBatch(outBatchBuf, fkSrcOff, fkPktLen, tmplPkt, 0,
                        NextNonZeroIpIdStep(tmplPkt, ref step), false, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return 0;
            }

            int[] cuts = t_ngCuts;
            if (cuts == null) { cuts = new int[4]; t_ngCuts = cuts; }
            int cutCount = ComputeNullGateCutsNoAlloc(fullCh, chOff, chLen, multiSniCut, preSniRel, preSniLen, cuts);
            uint p1Seq = unchecked(tmplPkt.TcpSeq - (uint)fk.Length);
            if (inOrder)
            {
                if (!WriteNullGateSeqOvlByte0Batch(tmplRaw, tmplPkt, fk, fkSum, fullCh[chOff], p1Seq, pshAck, fullTtl,
                        NextNonZeroIpIdStep(tmplPkt, ref step), overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return 0;
                if (chLen > 1)
                {
                    int start = 1;
                    for (int ci = 0; ci < cutCount; ci++)
                    {
                        int c = cuts[ci];
                        if (c > start)
                        {
                            if (!WriteNullGateRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, start, c, pshAck, fullTtl, false, ref step,
                                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, overrideTcpWindow))
                                return 0;
                            start = c;
                        }
                    }
                    if (start < chLen && !WriteNullGateRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, start, chLen, pshAck, fullTtl, false, ref step,
                            outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, overrideTcpWindow))
                        return 0;
                }
            }
            else
            {
                if (chLen > 1)
                {
                    int end = chLen;
                    for (int ci = cutCount - 1; ci >= 0; ci--)
                    {
                        int c = cuts[ci];
                        if (c < end)
                        {
                            if (!WriteNullGateRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, c, end, pshAck, fullTtl, false, ref step,
                                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, overrideTcpWindow))
                                return 0;
                            end = c;
                        }
                    }
                    if (end > 1 && !WriteNullGateRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, 1, end, pshAck, fullTtl, false, ref step,
                            outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, overrideTcpWindow))
                        return 0;
                }
                if (!WriteNullGateSeqOvlByte0Batch(tmplRaw, tmplPkt, fk, fkSum, fullCh[chOff], p1Seq, pshAck, fullTtl,
                        NextNonZeroIpIdStep(tmplPkt, ref step), overrideTcpWindow, outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return 0;
            }

            totalBytes = writeOff;
            return segIdx;
        }

        private static byte[] BuildFastGoogleDecoyClone(byte[] realSid)
        {
            if (realSid != null && realSid.Length != 32)
                return DecoyRings.BuildFakeTlsClientHello("www.google.com", realSid);
            byte[] fk = (byte[])SeqOvlGoogleTemplate.Clone();
            PatchTemplateRandomInPlace(fk, 0, fk.Length);
            if (realSid != null && fk.Length >= 76 && fk[43] == 32)
                Buffer.BlockCopy(realSid, 0, fk, 44, 32);
            return fk;
        }

        /// <summary>
        /// Zero-allocation direct-to-batch Colexit QuadGate BadSeq emitter for WinDivertSendEx.
        /// Uses SeqOvlGoogleTemplate + XorShift32 randomization + in-place 32B SessionId copy.
        /// </summary>
        public static int BuildQuadGateBadSeqBatch(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen, int repeats,
            byte[] realSidSrc, int realSidOff, int realSidLen,
            byte[] outBatchBuf, WinDivertAddress[] outAddrs, ref WinDivertAddress baseAddr, out int totalBytes)
        {
            totalBytes = 0;
            if (tmplRaw == null || tmplLen <= 0 || tmplLen > tmplRaw.Length || outBatchBuf == null || outAddrs == null ||
                tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                tmplPkt.IpHeaderLen < 20 || tmplPkt.IpHeaderLen > tmplLen ||
                tmplPkt.L4Offset < 0 || tmplPkt.L4HeaderLen < 20 || tmplPkt.L4Offset + tmplPkt.L4HeaderLen > tmplLen ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length ||
                (realSidLen > 0 && realSidLen != 32))
                return 0;

            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            int reps = Math.Max(2, Math.Min(12, repeats));
            uint badSeq = unchecked(tmplPkt.TcpSeq - 10000u);
            ushort step = 1;
            int writeOff = 0;
            int segIdx = 0;

            WinDivertAddress tmpl = baseAddr;
            tmpl.Impostor = true;
            tmpl.IPChecksum = true;
            tmpl.TCPChecksum = true;
            tmpl.UDPChecksum = true;

            int nullSrcOff = writeOff;
            if (!WriteTcpPktBatch(
                    tmplRaw, tmplPkt, NullPrelude4, 0, NullPrelude4.Length,
                    badSeq, tmplPkt.TcpAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, true, 0,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl,
                    false, false, false, null, 0, 0, true, 0u))
                return 0;
            int nullPktLen = writeOff - nullSrcOff;
            for (int i = 1; i < reps; i++)
            {
                if (!WriteIdenticalIpCloneBatch(outBatchBuf, nullSrcOff, nullPktLen, tmplPkt, 0,
                        NextNonZeroIpIdStep(tmplPkt, ref step), true, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return 0;
            }

            byte[] fkTmpl = SeqOvlGoogleTemplate;
            int fkSrcOff = writeOff;
            if (!WriteTcpPktBatch(
                    tmplRaw, tmplPkt, fkTmpl, 0, fkTmpl.Length,
                    badSeq, tmplPkt.TcpAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, true, 0,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl,
                    true, false, false, realSidSrc, realSidOff, realSidLen))
                return 0;
            int fkPktLen = writeOff - fkSrcOff;
            bool hasRealSid = realSidSrc != null && realSidLen == 32;
            uint baseFixedTcpSum = ComputeBaseFixedTcpSumForGoogleClone(outBatchBuf, fkSrcOff, tmplPkt);
            for (int i = 1; i < reps; i++)
            {
                if (!WriteRandomizedGoogleCloneBatch(
                        outBatchBuf, fkSrcOff, fkPktLen, tmplPkt,
                        NextNonZeroIpIdStep(tmplPkt, ref step), true, hasRealSid, baseFixedTcpSum,
                        ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return 0;
            }

            int mid = ComputeQuadGateMidCut(fullCh, chOff, chLen);
            if (mid < chLen && !WriteNullGateRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, mid, chLen, pshAck, fullTtl, true, ref step,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                return 0;
            if (chLen > 1 && !WriteNullGateRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, 1, Math.Min(mid, chLen), pshAck, fullTtl, true, ref step,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                return 0;
            if (!WriteTcpPktBatch(
                    tmplRaw, tmplPkt, fullCh, chOff, 1,
                    tmplPkt.TcpSeq, tmplPkt.TcpAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, true, 0,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                return 0;

            totalBytes = writeOff;
            return segIdx;
        }

        /// <summary>
        /// Zero-allocation direct-to-batch Colexit QuadGate RandAck emitter for WinDivertSendEx.
        /// Uses SeqOvlGoogleTemplate + XorShift32 randomization + in-place 32B SessionId copy + TS-to-front.
        /// </summary>
        public static int BuildQuadGateRandAckBatch(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen, int repeats,
            byte[] realSidSrc, int realSidOff, int realSidLen,
            byte[] outBatchBuf, WinDivertAddress[] outAddrs, ref WinDivertAddress baseAddr, out int totalBytes)
        {
            totalBytes = 0;
            if (tmplRaw == null || tmplLen <= 0 || tmplLen > tmplRaw.Length || outBatchBuf == null || outAddrs == null ||
                tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                tmplPkt.IpHeaderLen < 20 || tmplPkt.IpHeaderLen > tmplLen ||
                tmplPkt.L4Offset < 0 || tmplPkt.L4HeaderLen < 20 || tmplPkt.L4Offset + tmplPkt.L4HeaderLen > tmplLen ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length ||
                (realSidLen > 0 && realSidLen != 32))
                return 0;

            bool hasTs = HasTcpTimestampOption(tmplRaw, tmplPkt.L4Offset, tmplPkt.L4HeaderLen);
            uint decoyAck = hasTs
                ? unchecked(tmplPkt.TcpAck - 66000u)
                : unchecked(tmplPkt.TcpAck + BadAckDelta);
            bool doTsUp = hasTs;
            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            int reps = Math.Max(2, Math.Min(12, repeats));
            ushort step = 1;
            int writeOff = 0;
            int segIdx = 0;

            WinDivertAddress tmpl = baseAddr;
            tmpl.Impostor = true;
            tmpl.IPChecksum = true;
            tmpl.TCPChecksum = true;
            tmpl.UDPChecksum = true;

            int nullSrcOff = writeOff;
            if (!WriteTcpPktBatch(
                    tmplRaw, tmplPkt, NullPrelude4, 0, NullPrelude4.Length,
                    tmplPkt.TcpSeq, decoyAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, 0,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl, false, false, doTsUp,
                    null, 0, 0, true, 0u))
                return 0;
            int nullPktLen = writeOff - nullSrcOff;
            for (int i = 1; i < reps; i++)
            {
                if (!WriteIdenticalIpCloneBatch(outBatchBuf, nullSrcOff, nullPktLen, tmplPkt, 0,
                        NextNonZeroIpIdStep(tmplPkt, ref step), false, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return 0;
            }

            byte[] fkTmpl = SeqOvlGoogleTemplate;
            int fkSrcOff = writeOff;
            if (!WriteTcpPktBatch(
                    tmplRaw, tmplPkt, fkTmpl, 0, fkTmpl.Length,
                    tmplPkt.TcpSeq, decoyAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, 0,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl,
                    true, false, doTsUp, realSidSrc, realSidOff, realSidLen))
                return 0;
            int fkPktLen = writeOff - fkSrcOff;
            bool hasRealSid = realSidSrc != null && realSidLen == 32;
            uint baseFixedTcpSum = ComputeBaseFixedTcpSumForGoogleClone(outBatchBuf, fkSrcOff, tmplPkt);
            for (int i = 1; i < reps; i++)
            {
                if (!WriteRandomizedGoogleCloneBatch(
                        outBatchBuf, fkSrcOff, fkPktLen, tmplPkt,
                        NextNonZeroIpIdStep(tmplPkt, ref step), false, hasRealSid, baseFixedTcpSum,
                        ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return 0;
            }

            int mid = ComputeQuadGateMidCut(fullCh, chOff, chLen);
            if (mid < chLen && !WriteNullGateRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, mid, chLen, pshAck, fullTtl, false, ref step,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                return 0;
            if (chLen > 1 && !WriteNullGateRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, 1, Math.Min(mid, chLen), pshAck, fullTtl, false, ref step,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                return 0;
            if (!WriteTcpPktBatch(
                    tmplRaw, tmplPkt, fullCh, chOff, 1,
                    tmplPkt.TcpSeq, tmplPkt.TcpAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, 0,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                return 0;

            totalBytes = writeOff;
            return segIdx;
        }

        /// <summary>
        /// Colexit v19.3 QuadGate BadSeq: emits Null-Prelude (4x 0x00) + randomized www.google.com TLS 1.3 ClientHellos
        /// (echoing realSid) at (seq - 10000) with valid ACK, unchanged TSval, and IP.ID = 0, followed by a clean
        /// 3-piece reverse SNI-split disorder of the real ClientHello at full TTL (zero seqovl, IP.ID = 0, byte 0 last).
        /// </summary>
        public static List<PacketEmission> BuildQuadGateBadSeq(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen,
            int repeats, byte[] realSid)
        {
            if (tmplRaw == null || tmplLen <= 0 || tmplLen > tmplRaw.Length || tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                tmplPkt.IpHeaderLen < 20 || tmplPkt.IpHeaderLen > tmplLen ||
                tmplPkt.L4Offset < 0 || tmplPkt.L4HeaderLen < 20 || tmplPkt.L4Offset + tmplPkt.L4HeaderLen > tmplLen ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return new List<PacketEmission>(0);

            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            int reps = Math.Max(2, Math.Min(12, repeats));
            uint badSeq = unchecked(tmplPkt.TcpSeq - 10000u);
            ushort step = 1;
            var list = new List<PacketEmission>(reps * 2 + 8);

            for (int i = 0; i < reps; i++)
            {
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, NullPrelude4, 0, NullPrelude4.Length,
                    badSeq, tmplPkt.TcpAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, true, true, 0, false, false));
            }
            for (int i = 0; i < reps; i++)
            {
                byte[] fk = BuildFastGoogleDecoyClone(realSid);
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, fk, 0, fk.Length,
                    badSeq, tmplPkt.TcpAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, true, true, 0, false, false));
            }

            int mid = ComputeQuadGateMidCut(fullCh, chOff, chLen);
            if (mid < chLen)
                EmitQuadGateRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, mid, chLen, pshAck, fullTtl, true, ref step, list);
            if (chLen > 1)
                EmitQuadGateRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, 1, Math.Min(mid, chLen), pshAck, fullTtl, true, ref step, list);
            list.Add(BuildTcpPkt(
                tmplRaw, tmplPkt, fullCh, chOff, 1,
                tmplPkt.TcpSeq, tmplPkt.TcpAck, pshAck, fullTtl,
                NextNonZeroIpIdStep(tmplPkt, ref step), 0, true, true, 0, false, false));

            return list;
        }

        /// <summary>
        /// Colexit v19.3 QuadGate RandAck: emits Null-Prelude (4x 0x00) + randomized www.google.com TLS 1.3 ClientHellos
        /// (echoing realSid) with negative bad-ACK (ack - 66000) and TS-to-front WITHOUT PAWS TSval shift, followed by a
        /// clean 3-piece reverse SNI-split disorder of the real ClientHello at full TTL (zero seqovl, distinct non-zero IP.IDs).
        /// </summary>
        public static List<PacketEmission> BuildQuadGateRandAck(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen,
            int repeats, byte[] realSid)
        {
            if (tmplRaw == null || tmplLen <= 0 || tmplLen > tmplRaw.Length || tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                tmplPkt.IpHeaderLen < 20 || tmplPkt.IpHeaderLen > tmplLen ||
                tmplPkt.L4Offset < 0 || tmplPkt.L4HeaderLen < 20 || tmplPkt.L4Offset + tmplPkt.L4HeaderLen > tmplLen ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return new List<PacketEmission>(0);

            bool hasTs = HasTcpTimestampOption(tmplRaw, tmplPkt.L4Offset, tmplPkt.L4HeaderLen);
            uint decoyAck = hasTs
                ? unchecked(tmplPkt.TcpAck - 66000u)
                : unchecked(tmplPkt.TcpAck + BadAckDelta);
            bool doTsUp = hasTs;
            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            int reps = Math.Max(2, Math.Min(12, repeats));
            ushort step = 1;
            var list = new List<PacketEmission>(reps * 2 + 8);

            for (int i = 0; i < reps; i++)
            {
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, NullPrelude4, 0, NullPrelude4.Length,
                    tmplPkt.TcpSeq, decoyAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, true, 0, false, doTsUp));
            }
            for (int i = 0; i < reps; i++)
            {
                byte[] fk = BuildFastGoogleDecoyClone(realSid);
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, fk, 0, fk.Length,
                    tmplPkt.TcpSeq, decoyAck, pshAck, fullTtl,
                    NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, true, 0, false, doTsUp));
            }

            int mid = ComputeQuadGateMidCut(fullCh, chOff, chLen);
            if (mid < chLen)
                EmitQuadGateRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, mid, chLen, pshAck, fullTtl, false, ref step, list);
            if (chLen > 1)
                EmitQuadGateRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, 1, Math.Min(mid, chLen), pshAck, fullTtl, false, ref step, list);
            list.Add(BuildTcpPkt(
                tmplRaw, tmplPkt, fullCh, chOff, 1,
                tmplPkt.TcpSeq, tmplPkt.TcpAck, pshAck, fullTtl,
                NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, true, 0, false, false));

            return list;
        }

        private static bool WriteFakedDisorderRangeChunkedBatch(
            byte[] tmplRaw, ParsedPacket tmplPkt, byte[] fullCh, int chOff,
            int start, int end, byte pshAck, byte fakeNoAck, byte ttl, ref ushort step,
            byte[] outBuf, ref int writeOff, WinDivertAddress[] outAddrs, ref int segIdx, ref WinDivertAddress tmpl)
        {
            int pos = start;
            while (pos < end)
            {
                int take = Math.Min(MaxNullGateChunk, end - pos);
                uint segSeq = unchecked(tmplPkt.TcpSeq + (uint)pos);
                if (!WriteTcpPktBatch(
                        tmplRaw, tmplPkt, ZeroFakeBuf, 0, take,
                        segSeq, 0u, fakeNoAck, ttl, NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, 0,
                        outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl,
                        false, false, false, null, 0, 0, true, 0u))
                    return false;
                if (!WriteTcpPktBatch(
                        tmplRaw, tmplPkt, fullCh, chOff + pos, take,
                        segSeq, tmplPkt.TcpAck, pshAck, ttl, NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, 0,
                        outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return false;
                if (!WriteTcpPktBatch(
                        tmplRaw, tmplPkt, ZeroFakeBuf, 0, take,
                        segSeq, 0u, fakeNoAck, ttl, NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, 0,
                        outBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl,
                        false, false, false, null, 0, 0, true, 0u))
                    return false;
                pos += take;
            }
            return true;
        }

        private static void EmitFakedDisorderRangeChunked(
            byte[] tmplRaw, ParsedPacket tmplPkt, byte[] fullCh, int chOff,
            int start, int end, byte pshAck, byte fakeNoAck, byte ttl, ref ushort step, List<PacketEmission> list)
        {
            int pos = start;
            while (pos < end)
            {
                int take = Math.Min(MaxNullGateChunk, end - pos);
                uint segSeq = unchecked(tmplPkt.TcpSeq + (uint)pos);
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, ZeroFakeBuf, 0, take,
                    segSeq, 0u, fakeNoAck, ttl, NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, true));
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, fullCh, chOff + pos, take,
                    segSeq, tmplPkt.TcpAck, pshAck, ttl, NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, true));
                list.Add(BuildTcpPkt(
                    tmplRaw, tmplPkt, ZeroFakeBuf, 0, take,
                    segSeq, 0u, fakeNoAck, ttl, NextNonZeroIpIdStep(tmplPkt, ref step), 0, false, true));
                pos += take;
            }
        }

        /// <summary>
        /// Zero-allocation direct-to-batch Colexit FakedDisorder DataNoAck emitter for WinDivertSendEx.
        /// Wraps every reverse SNI-split ClientHello chunk with leading and trailing 0x00-filled PSH-only (no ACK)
        /// fakes at the exact same SEQ so servers silently drop fakes while DPI sees overwritten bytes.
        /// </summary>
        public static int BuildFakedDisorderDataNoAckBatch(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen,
            byte[] outBatchBuf, WinDivertAddress[] outAddrs, ref WinDivertAddress baseAddr, out int totalBytes,
            int preSniRel = -1, int preSniLen = 0)
        {
            totalBytes = 0;
            if (tmplRaw == null || tmplLen <= 0 || tmplLen > tmplRaw.Length || outBatchBuf == null || outAddrs == null ||
                tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                tmplPkt.IpHeaderLen < 20 || tmplPkt.IpHeaderLen > tmplLen ||
                tmplPkt.L4Offset < 0 || tmplPkt.L4HeaderLen < 20 || tmplPkt.L4Offset + tmplPkt.L4HeaderLen > tmplLen ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return 0;

            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            byte fakeNoAck = ParsedPacket.FlagPsh;
            ushort step = 1;
            int writeOff = 0;
            int segIdx = 0;

            WinDivertAddress tmpl = baseAddr;
            tmpl.Impostor = true;
            tmpl.IPChecksum = true;
            tmpl.TCPChecksum = true;
            tmpl.UDPChecksum = true;

            int[] cuts = t_ngCuts;
            if (cuts == null) { cuts = new int[4]; t_ngCuts = cuts; }
            int cutCount = ComputeNullGateCutsNoAlloc(fullCh, chOff, chLen, false, preSniRel, preSniLen, cuts);

            if (chLen > 1)
            {
                int end = chLen;
                for (int ci = cutCount - 1; ci >= 0; ci--)
                {
                    int c = cuts[ci];
                    if (c < end)
                    {
                        if (!WriteFakedDisorderRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, c, end, pshAck, fakeNoAck, fullTtl, ref step,
                                outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                            return 0;
                        end = c;
                    }
                }
                if (end > 1 && !WriteFakedDisorderRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, 1, end, pshAck, fakeNoAck, fullTtl, ref step,
                        outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                    return 0;
            }
            if (!WriteFakedDisorderRangeChunkedBatch(tmplRaw, tmplPkt, fullCh, chOff, 0, 1, pshAck, fakeNoAck, fullTtl, ref step,
                    outBatchBuf, ref writeOff, outAddrs, ref segIdx, ref tmpl))
                return 0;

            totalBytes = writeOff;
            return segIdx;
        }

        /// <summary>
        /// Allocating fallback matching BuildFakedDisorderDataNoAckBatch byte-for-byte.
        /// </summary>
        public static List<PacketEmission> BuildFakedDisorderDataNoAck(
            byte[] tmplRaw, int tmplLen, ParsedPacket tmplPkt,
            byte[] fullCh, int chOff, int chLen,
            int preSniRel = -1, int preSniLen = 0)
        {
            if (tmplRaw == null || tmplLen <= 0 || tmplLen > tmplRaw.Length || tmplPkt.TotalLen <= 0 || !tmplPkt.IsTcp ||
                tmplPkt.IpHeaderLen < 20 || tmplPkt.IpHeaderLen > tmplLen ||
                tmplPkt.L4Offset < 0 || tmplPkt.L4HeaderLen < 20 || tmplPkt.L4Offset + tmplPkt.L4HeaderLen > tmplLen ||
                fullCh == null || chOff < 0 || chLen <= 0 || chOff + chLen > fullCh.Length)
                return new List<PacketEmission>(0);

            byte fullTtl = tmplPkt.Ttl >= 32 ? tmplPkt.Ttl : (byte)128;
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            byte fakeNoAck = ParsedPacket.FlagPsh;
            ushort step = 1;
            var list = new List<PacketEmission>(15);

            int[] cuts = t_ngCuts;
            if (cuts == null) { cuts = new int[4]; t_ngCuts = cuts; }
            int cutCount = ComputeNullGateCutsNoAlloc(fullCh, chOff, chLen, false, preSniRel, preSniLen, cuts);

            if (chLen > 1)
            {
                int end = chLen;
                for (int ci = cutCount - 1; ci >= 0; ci--)
                {
                    int c = cuts[ci];
                    if (c < end)
                    {
                        EmitFakedDisorderRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, c, end, pshAck, fakeNoAck, fullTtl, ref step, list);
                        end = c;
                    }
                }
                if (end > 1)
                    EmitFakedDisorderRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, 1, end, pshAck, fakeNoAck, fullTtl, ref step, list);
            }
            EmitFakedDisorderRangeChunked(tmplRaw, tmplPkt, fullCh, chOff, 0, 1, pshAck, fakeNoAck, fullTtl, ref step, list);
            return list;
        }

        public static List<PacketEmission> BuildVoiceDecoys(byte[] raw, int rawLen, ParsedPacket pkt, int autoTtl)
        {
            var list = new List<PacketEmission>(3);
            if (raw == null || pkt.TotalLen <= 0 || !pkt.IsUdp) return list;
            byte fullTtl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            for (int i = 0; i < 3; i++)
            {
                byte[] junk = new byte[64];
                DecoyRings.FillRandom(junk, 0, junk.Length);
                junk[0] = (byte)(0x80 | (i & 0x3F));
                var em = BuildUdpFake(raw, pkt, junk, fullTtl, (ushort)(i + 1));
                em.PreserveChecksum = true;
                list.Add(em);
            }
            return list;
        }

        /// <summary>
        /// In-place IPv4/TCP NAT address &amp; port rewrite (normalizes TotalLength for LSOv2 packets) with valid checksums.
        /// </summary>
        public static bool RewriteIpv4TcpNat(byte[] buf, int len, uint newSrcIp, ushort newSrcPort, uint newDstIp, ushort newDstPort)
        {
            if (buf == null || len < 40 || len > 65535 || ((buf[0] >> 4) & 0x0F) != 4) return false;
            int ihl = (buf[0] & 0x0F) * 4;
            if (ihl < 20 || len < ihl + 20 || buf[9] != 6) return false;

            IpUtil.WriteUInt16Be(buf, 2, (ushort)len);
            IpUtil.WriteUInt32Be(buf, 12, newSrcIp);
            IpUtil.WriteUInt32Be(buf, 16, newDstIp);
            IpUtil.WriteUInt16Be(buf, ihl, newSrcPort);
            IpUtil.WriteUInt16Be(buf, ihl + 2, newDstPort);
            Checksums.UpdateIpAndTransportChecksums(buf, len, false, ihl, 6, ihl, len - ihl);
            return true;
        }

        /// <summary>
        /// Splits an oversized LSOv2/TSO IPv4/TCP NAT packet into MTU-safe (&lt;= interfaceMtu) segments with rewritten
        /// addresses/ports, incremented TCP SEQ &amp; IP ID, PSH/FIN/CWR preserved only on final segment, and valid checksums.
        /// </summary>
        public static List<byte[]> SegmentIpv4TcpNatPacket(
            byte[] orig, int origLen, ParsedPacket pkt,
            uint newSrcIp, ushort newSrcPort, uint newDstIp, ushort newDstPort, int maxPayload = 1460, int interfaceMtu = 1500)
        {
            var segments = new List<byte[]>(4);
            if (orig == null || pkt.TotalLen <= 0 || pkt.IsIPv6 || !pkt.IsTcp || pkt.PayloadLen <= 0)
                return segments;

            int ipHdrLen = pkt.IpHeaderLen;
            int tcpHdrLen = pkt.L4HeaderLen;
            int hdrLen = ipHdrLen + tcpHdrLen;
            int payloadOff = pkt.PayloadOffset;
            int payloadLen = pkt.PayloadLen;
            if (payloadOff + payloadLen > origLen || payloadOff + payloadLen > orig.Length) return segments;

            int mss = Math.Max(536, Math.Min(maxPayload, Math.Max(536, interfaceMtu - ipHdrLen - tcpHdrLen)));
            ushort origIpId = pkt.IpId;
            byte baseFlags = pkt.TcpFlags;
            int sent = 0;
            int segIdx = 0;

            while (sent < payloadLen)
            {
                int chunk = Math.Min(mss, payloadLen - sent);
                bool isLast = (sent + chunk >= payloadLen);
                int totalLen = hdrLen + chunk;
                byte[] seg = new byte[totalLen];

                Buffer.BlockCopy(orig, 0, seg, 0, ipHdrLen);
                Buffer.BlockCopy(orig, pkt.L4Offset, seg, ipHdrLen, tcpHdrLen);
                Buffer.BlockCopy(orig, payloadOff + sent, seg, hdrLen, chunk);

                IpUtil.WriteUInt16Be(seg, 2, (ushort)totalLen);
                IpUtil.WriteUInt16Be(seg, 4, (ushort)(origIpId + segIdx));
                IpUtil.WriteUInt32Be(seg, 12, newSrcIp);
                IpUtil.WriteUInt32Be(seg, 16, newDstIp);
                IpUtil.WriteUInt16Be(seg, ipHdrLen, newSrcPort);
                IpUtil.WriteUInt16Be(seg, ipHdrLen + 2, newDstPort);
                IpUtil.WriteUInt32Be(seg, ipHdrLen + 4, unchecked(pkt.TcpSeq + (uint)sent));
                seg[ipHdrLen + 13] = isLast
                    ? baseFlags
                    : (byte)(baseFlags & ~(ParsedPacket.FlagPsh | ParsedPacket.FlagFin | 0x80));

                Checksums.UpdateIpAndTransportChecksums(seg, totalLen, false, ipHdrLen, 6, ipHdrLen, tcpHdrLen + chunk);
                segments.Add(seg);
                sent += chunk;
                segIdx++;
            }
            return segments;
        }

        /// <summary>
        /// Zero-allocation contiguous IPv4/TCP NAT segmentation into a pre-allocated batch buffer for WinDivertSendEx.
        /// Returns 0 if outBuf or outAddrs cannot fit all segments so caller can fall back to SegmentIpv4TcpNatPacket.
        /// </summary>
        public static int SegmentIpv4TcpNatBatch(
            byte[] orig, int origLen, ParsedPacket pkt,
            uint newSrcIp, ushort newSrcPort, uint newDstIp, ushort newDstPort,
            int maxSegPayload, int interfaceMtu,
            byte[] outBuf, int outBufLen, WinDivertAddress[] outAddrs,
            ref WinDivertAddress baseAddr, out int totalBytesWritten)
        {
            totalBytesWritten = 0;
            if (orig == null || outBuf == null || outAddrs == null || pkt.TotalLen <= 0 ||
                pkt.IsIPv6 || !pkt.IsTcp || pkt.PayloadLen <= 0)
                return 0;

            int ipHdrLen = pkt.IpHeaderLen;
            int tcpHdrLen = pkt.L4HeaderLen;
            int hdrLen = ipHdrLen + tcpHdrLen;
            int payloadOff = pkt.PayloadOffset;
            int payloadLen = pkt.PayloadLen;
            if (payloadOff + payloadLen > origLen || payloadOff + payloadLen > orig.Length) return 0;

            int mss = Math.Max(536, Math.Min(maxSegPayload, Math.Max(536, interfaceMtu - ipHdrLen - tcpHdrLen)));
            int estSegs = (payloadLen + mss - 1) / mss;
            if (estSegs <= 0 || estSegs > outAddrs.Length) return 0;
            if (estSegs * hdrLen + payloadLen > outBufLen || estSegs * hdrLen + payloadLen > outBuf.Length) return 0;

            ushort origIpId = pkt.IpId;
            byte baseFlags = pkt.TcpFlags;
            int sent = 0;
            int segIdx = 0;
            int writeOff = 0;

            WinDivertAddress tmpl = baseAddr;
            tmpl.Outbound = false;
            tmpl.Impostor = true;
            tmpl.IPv6 = false;
            tmpl.IPChecksum = true;
            tmpl.TCPChecksum = true;

            while (sent < payloadLen)
            {
                int chunk = Math.Min(mss, payloadLen - sent);
                bool isLast = (sent + chunk >= payloadLen);
                int totalLen = hdrLen + chunk;
                if (writeOff + totalLen > outBufLen || segIdx >= outAddrs.Length)
                {
                    totalBytesWritten = 0;
                    return 0;
                }

                Buffer.BlockCopy(orig, 0, outBuf, writeOff, ipHdrLen);
                Buffer.BlockCopy(orig, pkt.L4Offset, outBuf, writeOff + ipHdrLen, tcpHdrLen);
                Buffer.BlockCopy(orig, payloadOff + sent, outBuf, writeOff + hdrLen, chunk);

                IpUtil.WriteUInt16Be(outBuf, writeOff + 2, (ushort)totalLen);
                IpUtil.WriteUInt16Be(outBuf, writeOff + 4, (ushort)(origIpId + segIdx));
                IpUtil.WriteUInt32Be(outBuf, writeOff + 12, newSrcIp);
                IpUtil.WriteUInt32Be(outBuf, writeOff + 16, newDstIp);
                IpUtil.WriteUInt16Be(outBuf, writeOff + ipHdrLen, newSrcPort);
                IpUtil.WriteUInt16Be(outBuf, writeOff + ipHdrLen + 2, newDstPort);
                IpUtil.WriteUInt32Be(outBuf, writeOff + ipHdrLen + 4, unchecked(pkt.TcpSeq + (uint)sent));
                outBuf[writeOff + ipHdrLen + 13] = isLast
                    ? baseFlags
                    : (byte)(baseFlags & ~(ParsedPacket.FlagPsh | ParsedPacket.FlagFin | 0x80));

                Checksums.UpdateIpAndTransportChecksumsAt(outBuf, writeOff, totalLen, ipHdrLen, 6, tcpHdrLen + chunk);
                outAddrs[segIdx] = tmpl;

                writeOff += totalLen;
                sent += chunk;
                segIdx++;
            }

            totalBytesWritten = writeOff;
            return segIdx;
        }

        /// <summary>
        /// Builds an RFC-exact inbound TCP RST|ACK (remote -> local) for GGC ECMP rehash or IPv6 fail-fast.
        /// </summary>
        public static byte[] BuildInboundTcpRstForFlow(
            bool isIPv6, uint localV4, uint remoteV4,
            ulong localV6Hi, ulong localV6Lo, ulong remoteV6Hi, ulong remoteV6Lo,
            ushort localPort, ushort remotePort, uint serverNextSeq, uint clientNextSeq)
        {
            int ipLen = isIPv6 ? 40 : 20;
            int total = ipLen + 20;
            byte[] outp = new byte[total];
            if (!isIPv6)
            {
                outp[0] = 0x45;
                IpUtil.WriteUInt16Be(outp, 2, (ushort)total);
                IpUtil.WriteUInt16Be(outp, 4, (ushort)(localPort ^ remotePort ^ 0x4A7D));
                outp[8] = 64;
                outp[9] = 6;
                IpUtil.WriteUInt32Be(outp, 12, remoteV4);
                IpUtil.WriteUInt32Be(outp, 16, localV4);
            }
            else
            {
                outp[0] = 0x60;
                IpUtil.WriteUInt16Be(outp, 4, 20);
                outp[6] = 6;
                outp[7] = 64;
                IpUtil.WriteUInt64Be(outp, 8, remoteV6Hi);
                IpUtil.WriteUInt64Be(outp, 16, remoteV6Lo);
                IpUtil.WriteUInt64Be(outp, 24, localV6Hi);
                IpUtil.WriteUInt64Be(outp, 32, localV6Lo);
            }

            IpUtil.WriteUInt16Be(outp, ipLen, remotePort);
            IpUtil.WriteUInt16Be(outp, ipLen + 2, localPort);
            IpUtil.WriteUInt32Be(outp, ipLen + 4, serverNextSeq);
            IpUtil.WriteUInt32Be(outp, ipLen + 8, clientNextSeq);
            outp[ipLen + 12] = 0x50;
            outp[ipLen + 13] = (byte)(ParsedPacket.FlagRst | ParsedPacket.FlagAck);
            IpUtil.WriteUInt16Be(outp, ipLen + 14, 0);
            Checksums.UpdateIpAndTransportChecksums(outp, total, isIPv6, ipLen, 6, ipLen, 20);
            return outp;
        }

        /// <summary>
        /// Builds an inbound IPv4 or IPv6 TCP RST|ACK answering an outbound SYN (&lt;1ms fail-fast).
        /// </summary>
        public static byte[] BuildInboundTcpRstForSyn(byte[] origSyn, ParsedPacket pkt)
        {
            if (origSyn == null || pkt.TotalLen <= 0 || !pkt.IsTcp) return null;
            return BuildInboundTcpRstForFlow(
                pkt.IsIPv6,
                pkt.IPv4Src, pkt.IPv4Dst,
                pkt.SrcHi, pkt.SrcLo, pkt.DstHi, pkt.DstLo,
                pkt.SrcPort, pkt.DstPort,
                0u, unchecked(pkt.TcpSeq + 1u));
        }

        public static byte[] BuildIpv4UdpDnsPacket(uint serverIp, uint clientIp, ushort serverPort, ushort clientPort, byte[] dnsWire)
        {
            if (dnsWire == null || dnsWire.Length < 12 || dnsWire.Length > 65000) return null;
            int udpLen = 8 + dnsWire.Length;
            int total = 20 + udpLen;
            byte[] pkt = new byte[total];
            pkt[0] = 0x45;
            IpUtil.WriteUInt16Be(pkt, 2, (ushort)total);
            IpUtil.WriteUInt16Be(pkt, 4, (ushort)(clientPort ^ 0x5A5A));
            pkt[8] = 64;
            pkt[9] = 17;
            IpUtil.WriteUInt32Be(pkt, 12, serverIp);
            IpUtil.WriteUInt32Be(pkt, 16, clientIp);
            IpUtil.WriteUInt16Be(pkt, 20, serverPort);
            IpUtil.WriteUInt16Be(pkt, 22, clientPort);
            IpUtil.WriteUInt16Be(pkt, 24, (ushort)udpLen);
            Buffer.BlockCopy(dnsWire, 0, pkt, 28, dnsWire.Length);
            Checksums.UpdateIpAndTransportChecksums(pkt, total, false, 20, 17, 20, udpLen);
            return pkt;
        }

        /// <summary>
        /// Builds an exact IPv6 UDP DNS reply preserving source/destination addresses from origRespPkt
        /// and computing a valid IPv6 pseudo-header UDP checksum.
        /// </summary>
        public static byte[] BuildIpv6UdpDnsPacket(byte[] origRespPkt, ParsedPacket origPkt, byte[] dnsWire)
        {
            if (origRespPkt == null || origRespPkt.Length < 40 || origPkt.TotalLen <= 0 || dnsWire == null || dnsWire.Length < 12)
                return null;
            int udpLen = 8 + dnsWire.Length;
            int total = 40 + udpLen;
            byte[] pkt = new byte[total];
            pkt[0] = 0x60;
            IpUtil.WriteUInt16Be(pkt, 4, (ushort)udpLen);
            pkt[6] = 17;
            pkt[7] = 64;
            Buffer.BlockCopy(origRespPkt, 8, pkt, 8, 32); // preserve IPv6 src (16B) and dst (16B)
            IpUtil.WriteUInt16Be(pkt, 40, origPkt.SrcPort);
            IpUtil.WriteUInt16Be(pkt, 42, origPkt.DstPort);
            IpUtil.WriteUInt16Be(pkt, 44, (ushort)udpLen);
            Buffer.BlockCopy(dnsWire, 0, pkt, 48, dnsWire.Length);
            Checksums.UpdateIpAndTransportChecksums(pkt, total, true, 40, 17, 40, udpLen);
            return pkt;
        }

        /// <summary>
        /// Builds an exact IPv6 UDP DNS reply from an outbound IPv6 DNS query header by swapping
        /// IPv6 src/dst addresses and UDP src/dst ports with a valid IPv6 pseudo-header checksum.
        /// </summary>
        public static byte[] BuildIpv6UdpDnsReplyFromQuery(byte[] origQueryHdr40, ParsedPacket queryPkt, byte[] dnsWire)
        {
            if (origQueryHdr40 == null || origQueryHdr40.Length < 40 || queryPkt.TotalLen <= 0 ||
                dnsWire == null || dnsWire.Length < 12 || dnsWire.Length > 65000)
                return null;
            int udpLen = 8 + dnsWire.Length;
            int total = 40 + udpLen;
            byte[] pkt = new byte[total];
            pkt[0] = 0x60;
            IpUtil.WriteUInt16Be(pkt, 4, (ushort)udpLen);
            pkt[6] = 17;
            pkt[7] = 64;
            // Swap IPv6 src (8..24) and dst (24..40) so reply flows from DNS server back to client.
            Buffer.BlockCopy(origQueryHdr40, 24, pkt, 8, 16);
            Buffer.BlockCopy(origQueryHdr40, 8, pkt, 24, 16);
            IpUtil.WriteUInt16Be(pkt, 40, queryPkt.DstPort);
            IpUtil.WriteUInt16Be(pkt, 42, queryPkt.SrcPort);
            IpUtil.WriteUInt16Be(pkt, 44, (ushort)udpLen);
            Buffer.BlockCopy(dnsWire, 0, pkt, 48, dnsWire.Length);
            Checksums.UpdateIpAndTransportChecksums(pkt, total, true, 40, 17, 40, udpLen);
            return pkt;
        }

        public static byte[] BuildQuicVersionNegotiationReply(byte[] req, int reqLen, ParsedPacket pkt)
        {
            if (req == null || pkt.TotalLen <= 0 || !pkt.IsUdp) return null;
            if (reqLen <= 0 || reqLen > req.Length || pkt.PayloadOffset < 0 || pkt.PayloadOffset + pkt.PayloadLen > reqLen)
                return null;
            byte[] dcid, scid; uint ver;
            if (!TlsAndQuicParser.TryExtractQuicDcid(req, pkt.PayloadOffset, pkt.PayloadLen, out dcid, out scid, out ver))
                return null;
            if (ver == 0) return null;
            byte[] vn = new byte[1 + 4 + 1 + scid.Length + 1 + dcid.Length + 8];
            int p = 0;
            vn[p++] = (byte)(0xC0 | (NextBatchPrng() & 0x3Fu));
            IpUtil.WriteUInt32Be(vn, p, 0); p += 4;
            vn[p++] = (byte)scid.Length;
            if (scid.Length > 0) { Buffer.BlockCopy(scid, 0, vn, p, scid.Length); p += scid.Length; }
            vn[p++] = (byte)dcid.Length;
            if (dcid.Length > 0) { Buffer.BlockCopy(dcid, 0, vn, p, dcid.Length); p += dcid.Length; }
            IpUtil.WriteUInt32Be(vn, p, 0xFAFAFAFAu); p += 4;
            IpUtil.WriteUInt32Be(vn, p, 0x1A2A3A4Au);
            return BuildInboundSwappedUdp(req, pkt, vn, 60);
        }

        public static bool TryWriteIcmpPortUnreachableReply(byte[] req, int reqLen, ParsedPacket pkt, byte[] outBuf, out int outLen, byte icmpCode = 3)
        {
            outLen = 0;
            if (req == null || outBuf == null || pkt.TotalLen <= 0 || pkt.IsIPv6) return false;
            int copyLen = Math.Min(reqLen, pkt.IpHeaderLen + 8);
            int total = 20 + 8 + copyLen;
            if (copyLen < 0 || total > outBuf.Length || copyLen > req.Length) return false;
            outBuf[0] = 0x45;
            outBuf[1] = 0;
            IpUtil.WriteUInt16Be(outBuf, 2, (ushort)total);
            IpUtil.WriteUInt16Be(outBuf, 4, 0x5A5E);
            outBuf[6] = 0;
            outBuf[7] = 0;
            outBuf[8] = 60;
            outBuf[9] = 1;
            outBuf[10] = 0;
            outBuf[11] = 0;
            Buffer.BlockCopy(req, 16, outBuf, 12, 4);
            Buffer.BlockCopy(req, 12, outBuf, 16, 4);
            outBuf[20] = 3;
            outBuf[21] = icmpCode;
            outBuf[22] = 0;
            outBuf[23] = 0;
            outBuf[24] = 0;
            outBuf[25] = 0;
            outBuf[26] = 0;
            outBuf[27] = 0;
            Buffer.BlockCopy(req, 0, outBuf, 28, copyLen);
            Checksums.UpdateIpAndTransportChecksums(outBuf, total, false, 20, 1, 20, total - 20);
            outLen = total;
            return true;
        }

        public static byte[] BuildIcmpPortUnreachableReply(byte[] req, int reqLen, ParsedPacket pkt, byte icmpCode = 3)
        {
            if (req == null || pkt.TotalLen <= 0 || pkt.IsIPv6) return null;
            int copyLen = Math.Min(reqLen, pkt.IpHeaderLen + 8);
            int total = 20 + 8 + copyLen;
            byte[] outp = new byte[total];
            outp[0] = 0x45;
            IpUtil.WriteUInt16Be(outp, 2, (ushort)total);
            IpUtil.WriteUInt16Be(outp, 4, 0x5A5E);
            outp[8] = 60;
            outp[9] = 1;
            Buffer.BlockCopy(req, 16, outp, 12, 4);
            Buffer.BlockCopy(req, 12, outp, 16, 4);
            outp[20] = 3;
            outp[21] = icmpCode;
            Buffer.BlockCopy(req, 0, outp, 28, copyLen);
            Checksums.UpdateIpAndTransportChecksums(outp, total, false, 20, 1, 20, total - 20);
            return outp;
        }

        public static byte[] BuildIcmpv6UnreachableReply(byte[] req, int reqLen, ParsedPacket pkt, byte icmpv6Code = 4)
        {
            if (req == null || pkt.TotalLen <= 0 || !pkt.IsIPv6 || reqLen < 48 || reqLen > req.Length) return null;
            int copyLen = Math.Min(reqLen, 120);
            int icmpLen = 8 + copyLen;
            int total = 40 + icmpLen;
            byte[] outp = new byte[total];
            outp[0] = 0x60;
            IpUtil.WriteUInt16Be(outp, 4, (ushort)icmpLen);
            outp[6] = 58; // ICMPv6
            outp[7] = 64; // HopLimit
            Buffer.BlockCopy(req, 24, outp, 8, 16);
            Buffer.BlockCopy(req, 8, outp, 24, 16);
            outp[40] = 1; // Destination Unreachable
            outp[41] = icmpv6Code;
            Buffer.BlockCopy(req, 0, outp, 48, copyLen);
            Checksums.UpdateIpAndTransportChecksums(outp, total, true, 40, 58, 40, icmpLen);
            return outp;
        }

        public static byte[] BuildTcpRstReply(ParsedPacket pkt, ushort ipId)
        {
            if (pkt.TotalLen <= 0 || !pkt.IsTcp || pkt.IsIPv6) return null;
            const int total = 40;
            byte[] outp = new byte[total];
            outp[0] = 0x45;
            IpUtil.WriteUInt16Be(outp, 2, total);
            IpUtil.WriteUInt16Be(outp, 4, ipId);
            outp[8] = 63;
            outp[9] = 6;
            IpUtil.WriteUInt32Be(outp, 12, pkt.IPv4Dst);
            IpUtil.WriteUInt32Be(outp, 16, pkt.IPv4Src);
            IpUtil.WriteUInt16Be(outp, 20, pkt.DstPort);
            IpUtil.WriteUInt16Be(outp, 22, pkt.SrcPort);
            IpUtil.WriteUInt32Be(outp, 24, pkt.TcpAck);
            IpUtil.WriteUInt32Be(outp, 28, unchecked(pkt.TcpSeq + (uint)Math.Max(0, pkt.PayloadLen)));
            outp[32] = 0x50;
            outp[33] = (byte)(ParsedPacket.FlagRst | ParsedPacket.FlagAck);
            IpUtil.WriteUInt16Be(outp, 34, 0);
            Checksums.UpdateIpAndTransportChecksums(outp, total, false, 20, 6, 20, 20);
            return outp;
        }

        private static byte[] BuildInboundSwappedUdp(byte[] req, ParsedPacket pkt, byte[] payload, byte ttl)
        {
            int ipLen = pkt.IsIPv6 ? 40 : 20;
            int udpLen = 8 + payload.Length;
            int total = ipLen + udpLen;
            byte[] outp = new byte[total];
            if (!pkt.IsIPv6)
            {
                outp[0] = 0x45;
                IpUtil.WriteUInt16Be(outp, 2, (ushort)total);
                IpUtil.WriteUInt16Be(outp, 4, (ushort)(1u + (NextBatchPrng() % 65534u)));
                outp[8] = ttl;
                outp[9] = 17;
                Buffer.BlockCopy(req, 16, outp, 12, 4);
                Buffer.BlockCopy(req, 12, outp, 16, 4);
            }
            else
            {
                outp[0] = 0x60;
                IpUtil.WriteUInt16Be(outp, 4, (ushort)udpLen);
                outp[6] = 17;
                outp[7] = ttl;
                Buffer.BlockCopy(req, 24, outp, 8, 16);
                Buffer.BlockCopy(req, 8, outp, 24, 16);
            }
            IpUtil.WriteUInt16Be(outp, ipLen, pkt.DstPort);
            IpUtil.WriteUInt16Be(outp, ipLen + 2, pkt.SrcPort);
            IpUtil.WriteUInt16Be(outp, ipLen + 4, (ushort)udpLen);
            Buffer.BlockCopy(payload, 0, outp, ipLen + 8, payload.Length);
            Checksums.UpdateIpAndTransportChecksums(outp, total, pkt.IsIPv6, ipLen, 17, ipLen, udpLen);
            return outp;
        }

        private static PacketEmission BuildUdpFake(byte[] raw, ParsedPacket pkt, byte[] payload, byte ttl, ushort ipIdDelta)
        {
            int ipLen = pkt.IpHeaderLen;
            int udpLen = 8 + payload.Length;
            int total = ipLen + udpLen;
            byte[] outp = new byte[total];
            Buffer.BlockCopy(raw, 0, outp, 0, ipLen);
            Buffer.BlockCopy(raw, pkt.L4Offset, outp, ipLen, 8);
            Buffer.BlockCopy(payload, 0, outp, ipLen + 8, payload.Length);
            if (!pkt.IsIPv6)
            {
                IpUtil.WriteUInt16Be(outp, 2, (ushort)total);
                ushort ipId = unchecked((ushort)(pkt.IpId + ipIdDelta));
                if (ipId == 0) ipId = 1;
                IpUtil.WriteUInt16Be(outp, 4, ipId);
                outp[8] = ttl;
            }
            else
            {
                IpUtil.WriteUInt16Be(outp, 4, (ushort)((ipLen - 40) + udpLen));
                outp[7] = ttl;
            }
            IpUtil.WriteUInt16Be(outp, ipLen + 4, (ushort)udpLen);
            Checksums.UpdateIpAndTransportChecksums(outp, total, pkt.IsIPv6, ipLen, 17, ipLen, udpLen);
            return new PacketEmission { Data = outp, Length = total, IsImpostor = true };
        }

        /// <summary>
        /// Always MD5-free (never emits TCP Option 19). Copies original TCP options intact.
        /// </summary>
        private static PacketEmission BuildTcpPkt(
            byte[] raw, ParsedPacket pkt, byte[] payload, int pOff, int pLen,
            uint seq, uint ack, byte flags, byte ttl,
            ushort ipIdDelta, int tsDelta, bool forceZeroIpId, bool isImpostor,
            ushort overrideTcpWindow = 0, bool corruptTcpChecksum = false, bool tsUp = false)
        {
            int ipLen = pkt.IpHeaderLen;
            int thl = pkt.L4HeaderLen;
            int total = ipLen + thl + pLen;
            byte[] outp = new byte[total];
            Buffer.BlockCopy(raw, 0, outp, 0, ipLen);
            Buffer.BlockCopy(raw, pkt.L4Offset, outp, ipLen, thl);

            if (pLen > 0 && payload != null)
                Buffer.BlockCopy(payload, pOff, outp, ipLen + thl, pLen);

            if (!pkt.IsIPv6)
            {
                IpUtil.WriteUInt16Be(outp, 2, (ushort)total);
                ushort ipId = unchecked((ushort)(pkt.IpId + ipIdDelta));
                if (ipId == 0) ipId = 1;
                IpUtil.WriteUInt16Be(outp, 4, forceZeroIpId ? (ushort)0 : ipId);
                outp[8] = ttl;
            }
            else
            {
                IpUtil.WriteUInt16Be(outp, 4, (ushort)((ipLen - 40) + thl + pLen));
                outp[7] = ttl;
            }
            IpUtil.WriteUInt32Be(outp, ipLen + 4, seq);
            IpUtil.WriteUInt32Be(outp, ipLen + 8, ack);
            outp[ipLen + 13] = flags;
            if (overrideTcpWindow > 0)
                IpUtil.WriteUInt16Be(outp, ipLen + 14, overrideTcpWindow);
            IpUtil.WriteUInt16Be(outp, ipLen + 18, 0);
            if (thl > 20)
            {
                if (tsDelta != 0)
                    ShiftTcpTimestampOption(outp, ipLen, thl, tsDelta);
                if (tsUp)
                    MoveTcpTimestampOptionToFront(outp, ipLen, thl);
            }
            Checksums.UpdateIpAndTransportChecksums(outp, total, pkt.IsIPv6, ipLen, 6, ipLen, thl + pLen);
            if (corruptTcpChecksum)
            {
                outp[ipLen + 16] ^= 0xFF;
                outp[ipLen + 17] ^= 0x55;
            }
            return new PacketEmission { Data = outp, Length = total, IsImpostor = isImpostor, PreserveChecksum = corruptTcpChecksum };
        }

        public static bool ShiftTcpTimestampOption(byte[] pkt, int tcpOff, int tcpHdrLen, int delta)
        {
            if (pkt == null || tcpOff < 0 || tcpHdrLen <= 20 || tcpOff + tcpHdrLen > pkt.Length)
                return false;
            int i = tcpOff + 20, end = tcpOff + tcpHdrLen;
            while (i < end)
            {
                byte k = pkt[i];
                if (k == 0) return false;
                if (k == 1) { i++; continue; }
                if (i + 1 >= end) return false;
                int ol = pkt[i + 1];
                if (ol < 2 || i + ol > end) return false;
                if (k == 8 && ol == 10)
                {
                    if (delta != 0)
                    {
                        uint ts = IpUtil.ToUInt32Be(pkt, i + 2);
                        IpUtil.WriteUInt32Be(pkt, i + 2, unchecked((uint)((long)ts + delta)));
                    }
                    return true;
                }
                i += ol;
            }
            return false;
        }

        public static bool MoveTcpTimestampOptionToFront(byte[] pkt, int tcpOff, int tcpHdrLen)
        {
            if (pkt == null || tcpOff < 0 || tcpHdrLen <= 20 || tcpOff + tcpHdrLen > pkt.Length)
                return false;
            int optStart = tcpOff + 20;
            int end = tcpOff + tcpHdrLen;
            int i = optStart;
            while (i < end)
            {
                byte k = pkt[i];
                if (k == 0) return false;
                if (k == 1) { i++; continue; }
                if (i + 1 >= end) return false;
                int ol = pkt[i + 1];
                if (ol < 2 || i + ol > end) return false;
                if (k == 8 && ol == 10)
                {
                    if (i == optStart) return true;
                    byte b0 = pkt[i], b1 = pkt[i + 1], b2 = pkt[i + 2], b3 = pkt[i + 3], b4 = pkt[i + 4];
                    byte b5 = pkt[i + 5], b6 = pkt[i + 6], b7 = pkt[i + 7], b8 = pkt[i + 8], b9 = pkt[i + 9];
                    Buffer.BlockCopy(pkt, optStart, pkt, optStart + 10, i - optStart);
                    pkt[optStart] = b0; pkt[optStart + 1] = b1; pkt[optStart + 2] = b2; pkt[optStart + 3] = b3; pkt[optStart + 4] = b4;
                    pkt[optStart + 5] = b5; pkt[optStart + 6] = b6; pkt[optStart + 7] = b7; pkt[optStart + 8] = b8; pkt[optStart + 9] = b9;
                    return true;
                }
                i += ol;
            }
            return false;
        }

        private static void ApplyTsDelta(byte[] pkt, int ipLen, int thl, int tsDelta)
        {
            ShiftTcpTimestampOption(pkt, ipLen, thl, tsDelta);
        }
    }
}
