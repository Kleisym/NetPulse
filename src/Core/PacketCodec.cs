using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace NetPulse.V6
{
    public sealed class ParsedPacket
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
            pkt = null;
            if (buf == null || len < 20 || len > buf.Length) return false;
            int ver = (buf[0] >> 4) & 0x0F;
            var p = new ParsedPacket();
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

        private static uint SumBytes(uint sum, byte[] buf, int off, int len)
        {
            int end = off + len;
            int i = off;
            int end4 = end - 3;
            while (i < end4)
            {
                sum += (uint)(((buf[i] << 8) | buf[i + 1]) + ((buf[i + 2] << 8) | buf[i + 3]));
                i += 4;
            }
            if (i + 1 < end)
            {
                sum += (uint)((buf[i] << 8) | buf[i + 1]);
                i += 2;
            }
            if (i < end)
                sum += (uint)(buf[i] << 8);
            return sum;
        }

        public static void UpdateIpAndTransportChecksums(byte[] buf, int len, bool isIPv6, int ipHdrLen, byte proto, int l4Offset, int l4Len)
        {
            if (buf == null || len <= 0 || len > buf.Length) return;
            if (!isIPv6 && ipHdrLen >= 20 && ipHdrLen <= len)
            {
                buf[10] = 0;
                buf[11] = 0;
                ushort ipCsum = OnesComplement16(SumBytes(0, buf, 0, ipHdrLen));
                IpUtil.WriteUInt16Be(buf, 10, ipCsum);
            }

            if (l4Offset < 0 || l4Len <= 0 || l4Offset + l4Len > len) return;
            if (proto == 6 && l4Len >= 20)
            {
                buf[l4Offset + 16] = 0;
                buf[l4Offset + 17] = 0;
                uint sum = PseudoHeaderSum(buf, isIPv6, 6, l4Len);
                ushort csum = OnesComplement16(SumBytes(sum, buf, l4Offset, l4Len));
                IpUtil.WriteUInt16Be(buf, l4Offset + 16, csum);
            }
            else if (proto == 17 && l4Len >= 8)
            {
                buf[l4Offset + 6] = 0;
                buf[l4Offset + 7] = 0;
                uint sum = PseudoHeaderSum(buf, isIPv6, 17, l4Len);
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
                uint sum = PseudoHeaderSum(buf, true, 58, l4Len);
                ushort csum = OnesComplement16(SumBytes(sum, buf, l4Offset, l4Len));
                IpUtil.WriteUInt16Be(buf, l4Offset + 2, csum);
            }
        }

        private static uint PseudoHeaderSum(byte[] buf, bool isIPv6, byte proto, int l4Len)
        {
            uint sum = 0;
            if (!isIPv6)
            {
                sum = SumBytes(sum, buf, 12, 8);
                sum += proto;
                sum += (uint)l4Len;
            }
            else
            {
                sum = SumBytes(sum, buf, 8, 32);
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
            "t.me"
        };

        public static bool TryParseTlsClientHello(
            byte[] buf, int off, int len,
            out string sni, out int sniOffset, out int sniLen,
            out int sessionIdOff, out int sessionIdLen,
            out int totalRecordLen, out bool isMultiSegPq)
        {
            sni = null;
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
            int recCursor = off + totalRecordLen;
            while (recCursor + 5 <= off + len &&
                   buf[recCursor] == 0x16 && buf[recCursor + 1] == 0x03)
            {
                int nextRecLen = IpUtil.ToUInt16Be(buf, recCursor + 3);
                if (nextRecLen < 1 || totalRecordLen + 5 + nextRecLen > 16384) break;
                totalRecordLen += 5 + nextRecLen;
                recCursor += 5 + nextRecLen;
            }
            if (totalRecordLen > len) isMultiSegPq = true;

            int end = Math.Min(off + len, off + totalRecordLen);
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
                            sni = DecodeAsciiLower(buf, lp, nameLen);
                            break;
                        }
                        lp += nameLen;
                    }
                }
                p += extLen;
            }
            return true;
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

        private static string DecodeAsciiLower(byte[] buf, int off, int len)
        {
            char[] c = new char[len];
            for (int i = 0; i < len; i++)
            {
                int b = buf[off + i] & 0x7F;
                if (b >= 'A' && b <= 'Z') b += 32;
                c[i] = (char)b;
            }
            return new string(c);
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

        private static readonly string[] HttpMethods = new string[]
        {
            "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "PATCH ", "OPTIONS ", "CONNECT "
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

        private static readonly string[] DefaultWhitelist = { "max.ru", "vk.com", "gosuslugi.ru" };
        private static readonly byte[] FallbackTlsGoog = BuildFakeTlsClientHello("www.google.com", null);
        private static readonly byte[][] FallbackTlsWhitelist =
        {
            BuildFakeTlsClientHello("max.ru", null),
            BuildFakeTlsClientHello("vk.com", null),
            BuildFakeTlsClientHello("gosuslugi.ru", null)
        };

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

        public static void WarmSync(int tlsSlots = 8, int quicSlots = 4)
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
            WarmAsync();
        }

        public static void WarmAsync()
        {
            ScheduleTlsGoogleRefill();
            ScheduleTlsWhitelistRefill();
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
                            byte[] pkt = BuildQuicV1Initial("www.google.com");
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
            return BuildQuicV1Initial("www.google.com");
        }

        private static void ApplyDupSid(byte[] ch, byte[] dupSid)
        {
            if (dupSid != null && dupSid.Length == 32 && ch != null && ch.Length >= 76 && ch[43] == 32)
                Buffer.BlockCopy(dupSid, 0, ch, 44, 32);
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

        private static byte[] BuildTlsHandshakeClientHello(string host, byte[] dupSid, bool isQuic)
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

            using (var exts = new MemoryStream(256))
            {
                WriteExt(exts, 0x0000, ms =>
                {
                    WriteU16(ms, 3 + hostBytes.Length);
                    ms.WriteByte(0);
                    WriteU16(ms, hostBytes.Length);
                    ms.Write(hostBytes, 0, hostBytes.Length);
                });
                WriteExt(exts, 0x000a, ms =>
                {
                    WriteU16(ms, 4); WriteU16(ms, 0x001D); WriteU16(ms, 0x0017);
                });
                if (!isQuic) WriteExt(exts, 0x000b, ms => { ms.WriteByte(1); ms.WriteByte(0); });
                WriteExt(exts, 0x000d, ms =>
                {
                    WriteU16(ms, 8);
                    WriteU16(ms, 0x0403); WriteU16(ms, 0x0804); WriteU16(ms, 0x0401); WriteU16(ms, 0x0503);
                });
                byte[] alpn = Encoding.ASCII.GetBytes(isQuic ? "h3" : "h2");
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
                if (isQuic)
                {
                    WriteExt(exts, 0x0039, ms =>
                    {
                        ms.WriteByte(0x01); ms.WriteByte(0x01); ms.WriteByte(0x1E);
                        ms.WriteByte(0x04); ms.WriteByte(0x02); ms.WriteByte(0x44); ms.WriteByte(0x00);
                    });
                }

                byte[] extBytes = exts.ToArray();
                using (var body = new MemoryStream(128 + extBytes.Length))
                {
                    body.WriteByte(0x03); body.WriteByte(0x03);
                    body.Write(rnd, 0, 32);
                    body.WriteByte((byte)sid.Length);
                    if (sid.Length > 0) body.Write(sid, 0, sid.Length);
                    WriteU16(body, 6);
                    WriteU16(body, 0x1301); WriteU16(body, 0x1302); WriteU16(body, 0x1303);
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

            byte[] ch = BuildTlsHandshakeClientHello(string.IsNullOrWhiteSpace(sni) ? "max.ru" : sni, null, true);
            const int totalPacketLen = 1200;

            byte[] pn = new byte[2];
            FillRandom(pn, 0, 2);
            int hdrPrefixLen = 1 + 4 + 1 + dcid.Length + 1 + scid.Length + 1 + 2;
            int cipherAndTagLen = totalPacketLen - hdrPrefixLen - 2;
            int plaintextLen = cipherAndTagLen - 16;

            byte[] pkt = new byte[totalPacketLen];
            // v1: Long header, fixed=1, Initial type=00, pnLen=2 -> 0xC1
            // v2: Long header, fixed=1, Initial type=01, pnLen=2 -> 0xD1 (RFC 9369)
            pkt[0] = isV2 ? (byte)0xD1 : (byte)0xC1;
            IpUtil.WriteUInt32Be(pkt, 1, wireVersion);
            pkt[5] = (byte)dcid.Length;
            Buffer.BlockCopy(dcid, 0, pkt, 6, dcid.Length);
            pkt[6 + dcid.Length] = (byte)scid.Length;
            if (scid.Length > 0) Buffer.BlockCopy(scid, 0, pkt, 7 + dcid.Length, scid.Length);
            pkt[7 + dcid.Length + scid.Length] = 0; // token length = 0
            int remLenField = 2 + cipherAndTagLen;
            pkt[8 + dcid.Length + scid.Length] = (byte)(0x40 | ((remLenField >> 8) & 0x3F));
            pkt[9 + dcid.Length + scid.Length] = (byte)(remLenField & 0xFF);
            int pnOff = hdrPrefixLen;
            pkt[pnOff] = pn[0];
            pkt[pnOff + 1] = pn[1];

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

            byte[] nonce = (byte[])iv.Clone();
            nonce[10] ^= pn[0];
            nonce[11] ^= pn[1];
            byte[] aad = new byte[hdrPrefixLen + 2];
            Buffer.BlockCopy(pkt, 0, aad, 0, aad.Length);

            byte[] ct = Aes128GcmEncrypt(key, nonce, plain, aad);
            Buffer.BlockCopy(ct, 0, pkt, hdrPrefixLen + 2, ct.Length);

            byte[] sample = new byte[16];
            Buffer.BlockCopy(pkt, pnOff + 4, sample, 0, 16);
            byte[] mask = Aes128EcbEncryptBlock(hp, sample);
            pkt[0] ^= (byte)(mask[0] & 0x0F);
            pkt[pnOff] ^= mask[1];
            pkt[pnOff + 1] ^= mask[2];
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
        private const int SeqOvlPrefixLen = 211;
        public const uint BadAckDelta = 0x40000000u;
        internal const uint BadAckDeltaForTest = BadAckDelta;
        private const int BadTsDelta = -600000;

        /// <summary>
        /// Splits a TLS ClientHello payload into TWO valid RFC 8446 TLS Handshake records right across the SNI SLD
        /// (preserving any trailing records/bytes after 5 + recLen verbatim). Total output length is clientHello.Length + 5.
        /// Used on user-mode TCP sockets (e.g. GgcPhantomRacer) where WinDivert L3/L4 packet forging is bypassed.
        /// </summary>
        public static bool TryBuildTlsRecordSplit(byte[] clientHello, out byte[] splitRecords)
        {
            splitRecords = null;
            if (clientHello == null || clientHello.Length < 16) return false;
            if (clientHello[0] != 0x16 || clientHello[1] != 0x03 || clientHello[5] != 0x01) return false;

            int recLen = (clientHello[3] << 8) | clientHello[4];
            if (recLen < 10 || recLen > 16384 || 5 + recLen > clientHello.Length) return false;

            int firstRecTotal = 5 + recLen;
            string sni;
            int sniOff, sniLen, sidOff, sidLen, totalRecordLen;
            bool isMultiSegPq;
            TlsAndQuicParser.TryParseTlsClientHello(
                clientHello, 0, firstRecTotal,
                out sni, out sniOff, out sniLen,
                out sidOff, out sidLen, out totalRecordLen, out isMultiSegPq);

            int splitHandshakeOff;
            if (sniOff >= 5 && sniLen >= 4 && sniOff + sniLen <= firstRecTotal)
            {
                int prevDotAbs = sniOff - 1;
                int lastDotAbs = -1;
                int sniEndAbs = sniOff + sniLen;
                for (int i = sniOff; i < sniEndAbs; i++)
                {
                    if (clientHello[i] == (byte)'.')
                    {
                        if (lastDotAbs >= 0) prevDotAbs = lastDotAbs;
                        lastDotAbs = i;
                    }
                }
                if (lastDotAbs > sniOff)
                {
                    int sldStartAbs = prevDotAbs + 1;
                    int midSldAbs = sldStartAbs + Math.Max(1, (lastDotAbs - sldStartAbs) / 2);
                    splitHandshakeOff = midSldAbs - 5;
                }
                else
                {
                    splitHandshakeOff = (sniOff - 5) + Math.Max(1, sniLen / 2);
                }
                if (splitHandshakeOff < 2) splitHandshakeOff = 2;
                if (splitHandshakeOff > recLen - 2) splitHandshakeOff = recLen - 2;
            }
            else
            {
                splitHandshakeOff = Math.Max(2, Math.Min(recLen - 2, recLen / 2));
            }

            int len1 = splitHandshakeOff;
            int len2 = recLen - splitHandshakeOff;
            int trailingLen = clientHello.Length - firstRecTotal;
            byte[] outBuf = new byte[clientHello.Length + 5];

            outBuf[0] = 0x16;
            outBuf[1] = clientHello[1];
            outBuf[2] = clientHello[2];
            IpUtil.WriteUInt16Be(outBuf, 3, (ushort)len1);
            Buffer.BlockCopy(clientHello, 5, outBuf, 5, len1);

            int rec2Off = 5 + len1;
            outBuf[rec2Off] = 0x16;
            outBuf[rec2Off + 1] = clientHello[1];
            outBuf[rec2Off + 2] = clientHello[2];
            IpUtil.WriteUInt16Be(outBuf, rec2Off + 3, (ushort)len2);
            Buffer.BlockCopy(clientHello, 5 + len1, outBuf, rec2Off + 5, len2);

            if (trailingLen > 0)
                Buffer.BlockCopy(clientHello, firstRecTotal, outBuf, rec2Off + 5 + len2, trailingLen);

            splitRecords = outBuf;
            return true;
        }

        /// <summary>
        /// Stream-exact, MTU-safe (&lt;=1200B payload), MD5-free TCP TLS desync for ClientHello Segment 1.
        /// Every real byte at sequence >= pkt.TcpSeq reconstructs byte-for-byte regardless of arrival order.
        /// </summary>
        public static List<PacketEmission> BuildTcpTlsDesync(
            byte[] raw, int rawLen, ParsedPacket pkt, TcpStrategyId strat, int fakeTtl,
            string sni, int sniOff, int sniLen, byte[] dupSid, ushort overrideTcpWindow = 0)
        {
            if (strat == TcpStrategyId.PlainPassthrough || raw == null || pkt == null || pkt.PayloadLen <= 0)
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
                    int maxHead = MaxSegPayload - SeqOvlPrefixLen;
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
            if (strat == TcpStrategyId.PlainPassthrough || raw == null || pkt == null || pkt.PayloadLen <= 0)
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
                byte[] fakeHost = new byte[sniLen];
                const string decoy = "max.ru";
                for (int i = 0; i < sniLen; i++)
                    fakeHost[i] = i < decoy.Length ? (byte)decoy[i] : (byte)'a';

                if (sniRel > 0)
                    EmitRangeChunked(raw, pkt, 0, sniRel, plen, fullTtl, ref step, list, overrideTcpWindow);

                list.Add(BuildTcpPkt(raw, pkt, fakeHost, 0, fakeHost.Length,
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

            // No SNI in this segment (e.g., PQ Seg 1 before SNI): bad-ack decoy + clean in-order 2-way split.
            EmitBenignFakeAtSeq(raw, pkt, "max.ru", null, seq, badAck,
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

            int safeHead = Math.Max(0, Math.Min(headLen, MaxSegPayload - SeqOvlPrefixLen));
            byte[] part0 = new byte[SeqOvlPrefixLen + safeHead];
            int pcopy = Math.Min(SeqOvlPrefixLen, pat.Length);
            if (pcopy > 0) Buffer.BlockCopy(pat, 0, part0, 0, pcopy);
            if (safeHead > 0) Buffer.BlockCopy(raw, pkt.PayloadOffset, part0, SeqOvlPrefixLen, safeHead);

            byte flags = (safeHead >= pkt.PayloadLen)
                ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh)
                : ParsedPacket.FlagAck;

            list.Add(BuildTcpPkt(raw, pkt, part0, 0, part0.Length,
                unchecked(pkt.TcpSeq - (uint)SeqOvlPrefixLen), pkt.TcpAck,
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
                EmitRangeChunked(raw, pkt, midSld, midSld + 2, end, ttl, ref step, list, overrideTcpWindow);
                return;
            }

            if (midSld > cursor && midSld + 2 < end)
            {
                EmitRangeChunked(raw, pkt, midSld + 2, end, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, cursor, midSld, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, midSld, midSld + 2, end, ttl, ref step, list, overrideTcpWindow);
                return;
            }

            int mid = cursor + Math.Max(1, (end - cursor) / 2);
            if (mid > cursor && mid < end)
            {
                EmitRangeChunked(raw, pkt, mid, end, end, ttl, ref step, list, overrideTcpWindow);
                EmitRangeChunked(raw, pkt, cursor, mid, end, ttl, ref step, list, overrideTcpWindow);
            }
            else
            {
                EmitRangeChunked(raw, pkt, cursor, end, end, ttl, ref step, list, overrideTcpWindow);
            }
        }

        private static void EmitMultiDisorder6(
            byte[] raw, ParsedPacket pkt, int plen,
            int sniRel, int subMid, int midSld, int lastDotRel,
            byte ttl, ref ushort step, List<PacketEmission> list, ushort overrideTcpWindow = 0)
        {
            SortedSet<int> cuts = ThreadBufferPool.AcquireCutSet();
            int[] cands = { 1, 2, 5, sniRel, subMid, midSld, lastDotRel > 0 ? lastDotRel + 1 : -1 };
            for (int i = 0; i < cands.Length; i++)
            {
                int c = cands[i];
                if (c > 0 && c < plen) cuts.Add(c);
            }

            List<int> rangesStart = ThreadBufferPool.AcquireCutList();
            var rangesEnd = new List<int>(cuts.Count + 4);
            int prev = 0;
            foreach (int c in cuts)
            {
                if (c > prev && c < plen)
                {
                    AddChunkedRanges(prev, c, rangesStart, rangesEnd);
                    prev = c;
                }
            }
            AddChunkedRanges(prev, plen, rangesStart, rangesEnd);

            for (int i = rangesStart.Count - 1; i >= 0; i--)
            {
                int s = rangesStart[i];
                int e = rangesEnd[i];
                byte flags = (e == plen)
                    ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh)
                    : ParsedPacket.FlagAck;
                list.Add(BuildTcpPkt(raw, pkt, raw, pkt.PayloadOffset + s, e - s,
                    unchecked(pkt.TcpSeq + (uint)s), pkt.TcpAck, flags, ttl, step++, 0, false, true, overrideTcpWindow));
            }
        }

        private static void AddChunkedRanges(int start, int end, List<int> starts, List<int> ends)
        {
            int pos = start;
            while (pos < end)
            {
                int take = Math.Min(MaxSegPayload, end - pos);
                starts.Add(pos);
                ends.Add(pos + take);
                pos += take;
            }
        }

        private static void EmitRangeChunked(
            byte[] raw, ParsedPacket pkt, int start, int end, int realTotalEnd,
            byte ttl, ref ushort step, List<PacketEmission> list, ushort overrideTcpWindow = 0)
        {
            int pos = start;
            while (pos < end)
            {
                int take = Math.Min(MaxSegPayload, end - pos);
                int chunkEnd = pos + take;
                byte flags = (chunkEnd == realTotalEnd)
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
            if (raw == null || pkt == null || pkt.PayloadLen < 8) return list;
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
            if (strat == QuicStrategyId.PlainPassthrough || raw == null || pkt == null || !pkt.IsUdp) return list;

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

        public static List<PacketEmission> BuildVoiceDecoys(byte[] raw, int rawLen, ParsedPacket pkt, int autoTtl)
        {
            var list = new List<PacketEmission>(2);
            if (raw == null || pkt == null || !pkt.IsUdp) return list;
            byte fullTtl = pkt.Ttl >= 32 ? pkt.Ttl : (byte)128;
            for (int i = 0; i < 2; i++)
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
            if (orig == null || pkt == null || pkt.IsIPv6 || !pkt.IsTcp || pkt.PayloadLen <= 0)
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
            if (origSyn == null || pkt == null || !pkt.IsTcp) return null;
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
            if (origRespPkt == null || origRespPkt.Length < 40 || origPkt == null || dnsWire == null || dnsWire.Length < 12)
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
            if (origQueryHdr40 == null || origQueryHdr40.Length < 40 || queryPkt == null ||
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
            if (req == null || pkt == null || !pkt.IsUdp) return null;
            if (reqLen <= 0 || reqLen > req.Length || pkt.PayloadOffset < 0 || pkt.PayloadOffset + pkt.PayloadLen > reqLen)
                return null;
            byte[] dcid, scid; uint ver;
            if (!TlsAndQuicParser.TryExtractQuicDcid(req, pkt.PayloadOffset, pkt.PayloadLen, out dcid, out scid, out ver))
                return null;
            if (ver == 0) return null;
            byte[] vn = new byte[1 + 4 + 1 + scid.Length + 1 + dcid.Length + 8];
            int p = 0;
            vn[p++] = (byte)(0xC0 | DecoyRings.Rng().Next(0, 64));
            IpUtil.WriteUInt32Be(vn, p, 0); p += 4;
            vn[p++] = (byte)scid.Length;
            if (scid.Length > 0) { Buffer.BlockCopy(scid, 0, vn, p, scid.Length); p += scid.Length; }
            vn[p++] = (byte)dcid.Length;
            if (dcid.Length > 0) { Buffer.BlockCopy(dcid, 0, vn, p, dcid.Length); p += dcid.Length; }
            IpUtil.WriteUInt32Be(vn, p, 0xFAFAFAFAu); p += 4;
            IpUtil.WriteUInt32Be(vn, p, 0x1A2A3A4Au);
            return BuildInboundSwappedUdp(req, pkt, vn, 60);
        }

        public static byte[] BuildIcmpPortUnreachableReply(byte[] req, int reqLen, ParsedPacket pkt, byte icmpCode = 3)
        {
            if (req == null || pkt == null || pkt.IsIPv6) return null;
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
            if (req == null || pkt == null || !pkt.IsIPv6 || reqLen < 48 || reqLen > req.Length) return null;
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
            if (pkt == null || !pkt.IsTcp || pkt.IsIPv6) return null;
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
                IpUtil.WriteUInt16Be(outp, 4, (ushort)DecoyRings.Rng().Next(1, 65535));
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
                IpUtil.WriteUInt16Be(outp, 4, (ushort)(pkt.IpId + ipIdDelta));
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
            ushort overrideTcpWindow = 0)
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
                IpUtil.WriteUInt16Be(outp, 4, forceZeroIpId ? (ushort)0 : (ushort)(pkt.IpId + ipIdDelta));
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
            if (tsDelta != 0 && thl > 20)
                ApplyTsDelta(outp, ipLen, thl, tsDelta);
            Checksums.UpdateIpAndTransportChecksums(outp, total, pkt.IsIPv6, ipLen, 6, ipLen, thl + pLen);
            return new PacketEmission { Data = outp, Length = total, IsImpostor = isImpostor };
        }

        private static void ApplyTsDelta(byte[] pkt, int ipLen, int thl, int tsDelta)
        {
            int i = ipLen + 20, end = ipLen + thl;
            while (i < end)
            {
                byte k = pkt[i];
                if (k == 0) return;
                if (k == 1) { i++; continue; }
                if (i + 1 >= end) return;
                int ol = pkt[i + 1];
                if (ol < 2 || i + ol > end) return;
                if (k == 8 && ol == 10)
                {
                    uint ts = IpUtil.ToUInt32Be(pkt, i + 2);
                    IpUtil.WriteUInt32Be(pkt, i + 2, unchecked((uint)((long)ts + tsDelta)));
                    return;
                }
                i += ol;
            }
        }
    }
}
