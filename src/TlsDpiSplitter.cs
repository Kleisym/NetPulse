using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    public enum BypassProfile
    {
        SmartMultiSplit = 0,
        AggressiveDpiWss = 1,
        L3RelayBridge = 2
    }

    public enum HostDesyncStrategy
    {
        SldHeaderMicroSplit = 0,
        MultiRecordSni3 = 1,
        ReverseSldSplit = 2,
        Hybrid1BRecordSplit = 3
    }

    public enum UserspaceDesyncStrategy
    {
        Micro6SldFlush = 0,       // v6.0 fixed: bounded <=128 recs (1B + hdr@2B + mid@24..32B + SNI@2B + tail@32B)
        Micro4FullFlush = 1,      // 2B + hdr@2B + mid@24B + SNI@2B + tail@24B (<=140 recs)
        SldRecord3Tcp1BFlush = 2, // Intact TLS record TCP micro-chunks
        OobSniSplit = 3,          // 2-record SLD split + PolymorphicStealthCodec.NextNonZeroOobByte() URG
        Compact4Record = 4,       // v6.0: 4 compact TLS records (5/5 non-GGC in ~90-108ms)
        Hdr2Sni2Bulk = 5,         // v6.0: 1B + hdr@2B + bulk mid + SNI@2B + bulk tail (~42-60 recs, 125 Mbps GGC)
        Compact4Tcp16 = 6         // v2.1.2: 4 compact <=512B TLS records concatenated & sent in 16B TCP chunks (0 OOB, 0 fake)
    }

    /// <summary>
    /// Layer-1 Local DPI Desync & TLS 1.2/1.3 ClientHello SNI Multi-Splitter (MODE_MULTI_SPLIT_SNI)
    /// plus HTTP/1.x Host header case-mixing and verb segmentation.
    /// Zero-sleep TCP_NODELAY emission: emits distinct TCP segments at 0ms latency without blocking ThreadPool threads.
    /// </summary>
    public static class TlsDpiSplitter
    {
        public const int DefaultMicroPauseMs = 0;

        /// <summary>
        /// Checks whether the buffer starts with a TLS 1.x Handshake ClientHello (0x16 0x03 .. 0x01).
        /// </summary>
        public static bool LooksLikeClientHello(byte[] buf, int len)
        {
            if (buf == null || len < 11) return false;
            return buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01;
        }

        /// <summary>
        /// Returns total announced TLS record length (5 + recordPayloadLen) for a ClientHello, or -1 if invalid.
        /// </summary>
        public static int ExpectedClientHelloLength(byte[] buf, int len)
        {
            if (!LooksLikeClientHello(buf, len)) return -1;
            int recordLen = ((buf[3] & 0xFF) << 8) | (buf[4] & 0xFF);
            if (recordLen < 40 || recordLen > 16384) return -1;
            return 5 + recordLen;
        }

        /// <summary>
        /// Parses a TLS 1.2 / 1.3 ClientHello (RFC 5246 / RFC 8446) and locates the exact byte span
        /// [sniStart, sniEnd) of the Server Name Indication (extension 0x0000) hostname in the buffer.
        /// Works with Chrome/Edge/Firefox/SChannel GREASE and post-quantum X25519MLKEM768 key shares,
        /// including partial Packet-1 prefixes where the SNI extension straddles the TCP segment boundary.
        /// </summary>
        public static int[] FindTlsSniSpan(byte[] buf, int len)
        {
            return FindTlsSniSpan(buf, 0, len);
        }

        public static string FormatDesyncStrategy(HostDesyncStrategy strategy)
        {
            switch (strategy)
            {
                case HostDesyncStrategy.MultiRecordSni3: return "MultiRecordSni3";
                case HostDesyncStrategy.SldHeaderMicroSplit: return "SldHeaderMicroSplit";
                case HostDesyncStrategy.ReverseSldSplit: return "ReverseSldSplit";
                case HostDesyncStrategy.Hybrid1BRecordSplit: return "Hybrid1B+RecordSplit";
                default: return strategy.ToString();
            }
        }

        public static string FormatUserspaceDesyncStrategy(UserspaceDesyncStrategy strategy)
        {
            switch (strategy)
            {
                case UserspaceDesyncStrategy.Micro6SldFlush: return "Micro6SldFlush";
                case UserspaceDesyncStrategy.Micro4FullFlush: return "Micro4FullFlush";
                case UserspaceDesyncStrategy.SldRecord3Tcp1BFlush: return "SldRecord3Tcp1BFlush";
                case UserspaceDesyncStrategy.OobSniSplit: return "OobSniSplit";
                case UserspaceDesyncStrategy.Compact4Record: return "Compact4Record";
                case UserspaceDesyncStrategy.Hdr2Sni2Bulk: return "Hdr2Sni2Bulk";
                case UserspaceDesyncStrategy.Compact4Tcp16: return "Compact4Tcp16";
                default: return strategy.ToString();
            }
        }

        /// <summary>
        /// High-precision sub-millisecond pause using Stopwatch + Thread.SpinWait so Windows tcpip.sys
        /// flushes separate wire TCP segments instead of coalescing back-to-back Socket.Send() calls
        /// (which Thread.Yield() fails to prevent), without hitting 15.6ms Thread.Sleep(1) stalls.
        /// </summary>
        public static void WaitMicroFlush(int microseconds)
        {
            if (microseconds <= 0) return;
            // V4.0: Per-call bounded micro-flush without global concurrency collapse so parallel handshakes
            // never degrade into premature Thread.Yield() segment coalescing.
            int clampedUs = microseconds > 120 ? 120 : microseconds;
            long waitTicks = (StopwatchTicksPerSecond * clampedUs) / 1000000L;
            if (waitTicks <= 0) waitTicks = 1;
            long start = System.Diagnostics.Stopwatch.GetTimestamp();
            int iters = 0;
            while ((System.Diagnostics.Stopwatch.GetTimestamp() - start) < waitTicks && iters < 1024)
            {
                iters++;
                if ((iters & 15) == 0)
                {
                    Thread.Yield();
                }
                else
                {
                    Thread.SpinWait(8);
                }
            }
        }

        private static readonly long StopwatchTicksPerSecond = System.Diagnostics.Stopwatch.Frequency;

        private static bool TryGetExtensionsBounds(byte[] buf, int offset, int len, out int extStart, out int extEnd, out int limit)
        {
            extStart = 0;
            extEnd = 0;
            limit = 0;
            if (buf == null || offset < 0 || len < 48 || offset + len > buf.Length) return false;
            if (buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 5] != 0x01) return false;

            int recLen = ((buf[offset + 3] & 0xFF) << 8) | (buf[offset + 4] & 0xFF);
            limit = Math.Min(offset + len, offset + 5 + recLen);
            if (limit - offset < 48) return false;

            // record(5) + handshake header(4) + legacy_version(2) + client_random(32) = 43
            int pos = offset + 5 + 4 + 2 + 32;
            if (pos >= limit) return false;

            int sessionIdLen = buf[pos] & 0xFF;
            pos += 1 + sessionIdLen;
            if (pos + 2 > limit) return false;

            int cipherSuitesLen = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
            pos += 2 + cipherSuitesLen;
            if (pos + 1 > limit) return false;

            int compressionLen = buf[pos] & 0xFF;
            pos += 1 + compressionLen;
            if (pos + 2 > limit) return false;

            int extTotalLen = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
            pos += 2;
            extStart = pos;
            extEnd = Math.Min(limit, pos + extTotalLen);
            return extStart <= extEnd;
        }

        public static int[] FindTlsSniSpan(byte[] buf, int offset, int len)
        {
            int pos, extEnd, limit;
            if (!TryGetExtensionsBounds(buf, offset, len, out pos, out extEnd, out limit)) return null;

            while (pos + 4 <= extEnd)
            {
                int extType = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
                int extLen = ((buf[pos + 2] & 0xFF) << 8) | (buf[pos + 3] & 0xFF);
                pos += 4;

                if (extType == 0x0000)
                {
                    int availEnd = Math.Min(extEnd, pos + extLen);
                    if (availEnd - pos >= 5)
                    {
                        int listLen = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
                        int p = pos + 2;
                        int listEnd = Math.Min(availEnd, p + listLen);
                        while (p + 3 <= listEnd)
                        {
                            int nameType = buf[p] & 0xFF;
                            int nameLen = ((buf[p + 1] & 0xFF) << 8) | (buf[p + 2] & 0xFF);
                            p += 3;
                            if (nameType == 0 && nameLen >= 2)
                            {
                                int spanEnd = Math.Min(listEnd, p + nameLen);
                                if (spanEnd >= p + 2)
                                {
                                    return new int[] { p, spanEnd };
                                }
                            }
                            if (p + nameLen > listEnd) break;
                            p += nameLen;
                        }
                    }
                    break;
                }

                if (pos + extLen > extEnd) break;
                pos += extLen;
            }
            return null;
        }

        /// <summary>
        /// Extracts a partial SNI hostname prefix when a multi-segment TLS ClientHello's SNI extension (0x0000)
        /// starts in Seg 1 and its declared host_name spans past <paramref name="offset"/> + <paramref name="len"/>.
        /// Returns false when the SNI is complete inside Seg 1, absent, or malformed.
        /// </summary>
        public static bool TryExtractPartialTlsSniPrefix(byte[] buf, int offset, int len, out string prefix, out int remainingBytes)
        {
            prefix = null;
            remainingBytes = 0;
            int pos, extEnd, limit;
            if (!TryGetExtensionsBounds(buf, offset, len, out pos, out extEnd, out limit)) return false;

            int bufEnd = offset + len;
            int recLen = ((buf[offset + 3] & 0xFF) << 8) | (buf[offset + 4] & 0xFF);
            if (recLen < 40 || recLen > 16384) return false;
            int declaredRecEnd = offset + 5 + recLen;
            if (declaredRecEnd <= bufEnd) return false;

            while (pos + 4 <= extEnd)
            {
                int extType = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
                int extLen = ((buf[pos + 2] & 0xFF) << 8) | (buf[pos + 3] & 0xFF);
                pos += 4;

                if (extType == 0x0000)
                {
                    int declaredExtEnd = pos + extLen;
                    if (declaredExtEnd > declaredRecEnd) return false;
                    int availEnd = Math.Min(extEnd, declaredExtEnd);
                    if (availEnd - pos < 5) return false;

                    int listLen = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
                    int p = pos + 2;
                    int declaredListEnd = p + listLen;
                    if (listLen < 3 || declaredListEnd > declaredExtEnd) return false;

                    while (p + 3 <= availEnd)
                    {
                        int nameType = buf[p] & 0xFF;
                        int nameLen = ((buf[p + 1] & 0xFF) << 8) | (buf[p + 2] & 0xFF);
                        p += 3;
                        if (nameType == 0 && nameLen >= 2 && nameLen <= 253 && p + nameLen <= declaredListEnd)
                        {
                            if (p + nameLen <= bufEnd) return false;
                            for (int i = p; i < bufEnd; i++)
                            {
                                int c = buf[i] & 0xFF;
                                bool valid = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                                          || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
                                if (!valid) return false;
                            }
                            int availBytes = bufEnd - p;
                            prefix = availBytes > 0
                                ? Encoding.ASCII.GetString(buf, p, availBytes).ToLowerInvariant()
                                : string.Empty;
                            remainingBytes = (p + nameLen) - bufEnd;
                            return remainingBytes > 0;
                        }
                        if (p + nameLen > availEnd) break;
                        p += nameLen;
                    }
                    return false;
                }

                if (pos + extLen > extEnd) break;
                pos += extLen;
            }
            return false;
        }

        private static bool IsGreaseValue(int val)
        {
            return (val & 0x0F0F) == 0x0A0A && ((val >> 8) & 0xFF) == (val & 0xFF);
        }

        /// <summary>
        /// Zero-allocation scanner for TLS 1.3 GREASE extensions (0x?A?A) and KeyShare (0x0033 / PQ X25519MLKEM768)
        /// boundaries inside a ClientHello (or partial Packet-1 ClientHello), appending up to 3 well-spaced
        /// relative payload cut offsets into cutsOut.
        /// </summary>
        public static void FindTlsGreaseAndKeyShareCuts(byte[] buf, int offset, int len, List<int> cutsOut)
        {
            if (cutsOut == null) return;
            int pos, extEnd, limit;
            if (!TryGetExtensionsBounds(buf, offset, len, out pos, out extEnd, out limit)) return;

            int added = 0;
            int lastCut = 0;
            while (pos + 4 <= extEnd && added < 3)
            {
                int extHeaderRel = pos - offset;
                int extType = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
                int extLen = ((buf[pos + 2] & 0xFF) << 8) | (buf[pos + 3] & 0xFF);
                pos += 4;

                if (IsGreaseValue(extType) && extHeaderRel > 4 && extHeaderRel < len - 4 && extHeaderRel - lastCut >= 4)
                {
                    cutsOut.Add(extHeaderRel);
                    lastCut = extHeaderRel;
                    added++;
                }
                else if (extType == 0x0033 && added < 3) // key_share
                {
                    if (extHeaderRel > 4 && extHeaderRel < len - 4 && extHeaderRel - lastCut >= 4)
                    {
                        cutsOut.Add(extHeaderRel);
                        lastCut = extHeaderRel;
                        added++;
                    }
                    int ksAvailEnd = Math.Min(limit, pos + extLen);
                    if (ksAvailEnd - pos >= 6 && added < 3)
                    {
                        int ksMidRel = ((pos + ksAvailEnd) / 2) - offset;
                        if (ksMidRel > lastCut + 16 && ksMidRel < len - 4)
                        {
                            cutsOut.Add(ksMidRel);
                            lastCut = ksMidRel;
                            added++;
                        }
                    }
                }

                if (pos + extLen > extEnd) break;
                pos += extLen;
            }
        }

        /// <summary>
        /// Extracts lowercase ASCII SNI hostname from a TLS ClientHello, or null if not found.
        /// </summary>
        public static string ExtractSniHostname(byte[] buf, int len)
        {
            return ExtractSniHostname(buf, 0, len);
        }

        public static string ExtractSniHostname(byte[] buf, int offset, int len)
        {
            int[] span = FindTlsSniSpan(buf, offset, len);
            if (span == null || span[1] <= span[0]) return null;
            for (int i = span[0]; i < span[1]; i++)
            {
                int c = buf[i] & 0xFF;
                bool valid = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                          || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
                if (!valid) return null;
            }
            return Encoding.ASCII.GetString(buf, span[0], span[1] - span[0]).ToLowerInvariant();
        }

        /// <summary>
        /// Computes the midpoint offset inside the Second-Level Domain (SLD) of an SNI span [sniStart, sniEnd).
        /// On long CDN hostnames like "rr2---sn-xapbiu-ov1e.googlevideo.com", the full-hostname midpoint falls
        /// before "googlevideo.com", leaving the root domain unbroken; SLD midpoint cuts directly inside
        /// "googlevideo" ("googl|evideo.com") so DPI cannot match the parent domain.
        /// </summary>
        public static int FindSldMidpoint(byte[] buf, int sniStart, int sniEnd)
        {
            int fallback = sniStart + Math.Max(1, (sniEnd - sniStart) / 2);
            if (buf == null || sniEnd <= sniStart + 2) return fallback;

            int lastDot = -1;
            for (int i = sniEnd - 1; i >= sniStart; i--)
            {
                if (buf[i] == (byte)'.')
                {
                    lastDot = i;
                    break;
                }
            }
            if (lastDot <= sniStart + 1) return fallback;

            int prevDot = sniStart - 1;
            for (int i = lastDot - 1; i >= sniStart; i--)
            {
                if (buf[i] == (byte)'.')
                {
                    prevDot = i;
                    break;
                }
            }

            int sldStart = prevDot + 1;
            int sldLen = lastDot - sldStart;
            if (sldLen < 2) return fallback;

            return sldStart + Math.Max(1, sldLen / 2);
        }

        private static bool TryFindSniExtensionBounds(byte[] buf, int offset, int len, out int extStartRel, out int extEndRel)
        {
            extStartRel = -1;
            extEndRel = -1;
            int pos, extEnd, limit;
            if (!TryGetExtensionsBounds(buf, offset, len, out pos, out extEnd, out limit)) return false;

            while (pos + 4 <= extEnd)
            {
                int headerRel = pos - offset;
                int extType = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
                int extLen = ((buf[pos + 2] & 0xFF) << 8) | (buf[pos + 3] & 0xFF);
                pos += 4;
                if (extType == 0x0000)
                {
                    extStartRel = headerRel;
                    extEndRel = Math.Min(limit, pos + extLen) - offset;
                    return extEndRel > extStartRel;
                }
                if (pos + extLen > extEnd) break;
                pos += extLen;
            }
            return false;
        }

        /// <summary>
        /// Splits a complete TLS ClientHello into v4.0 userspace micro-records tuned against modern TSPUs:
        /// - First TLS record is always 2 bytes (0x16 0x03 .. 0x00 0x02 ..).
        /// - Handshake header prefix and the entire SNI extension (split cleanly at SLD midpoint) use tiny
        ///   4-6B records; for >750B PQ ClientHellos, non-SNI key_share padding uses compact 28B chunks
        ///   in Micro6Sld mode (fast ~15ms handshake, <=70 records) or full 4-6B records in Micro4Full mode.
        /// </summary>
        public static List<byte[]> BuildUserspaceMicroRecords(
            byte[] buf, int offset, int len, int sniChunkBytes, int nonSniChunkBytes, out string detectedSni)
        {
            return BuildUserspaceMicroRecords(buf, offset, len, sniChunkBytes, nonSniChunkBytes, false, out detectedSni);
        }

        public static List<byte[]> BuildUserspaceMicroRecords(
            byte[] buf, int offset, int len, int sniChunkBytes, int nonSniChunkBytes, bool offset2Grid, out string detectedSni)
        {
            detectedSni = null;
            var records = new List<byte[]>(64);
            if (buf == null || offset < 0 || len <= 0 || offset + len > buf.Length)
                return records;

            if (len < 11 || buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 5] != 0x01)
            {
                records.Add(Slice(buf, offset, len));
                return records;
            }

            int recPayloadLen = ((buf[offset + 3] & 0xFF) << 8) | (buf[offset + 4] & 0xFF);
            int recEnd = 5 + recPayloadLen;
            if (recPayloadLen < 40 || recPayloadLen > 16384 || len < recEnd)
            {
                detectedSni = ExtractSniHostname(buf, offset, len);
                records.Add(Slice(buf, offset, len));
                return records;
            }

            detectedSni = ExtractSniHostname(buf, offset, recEnd);
            byte verMaj = buf[offset + 1];
            byte verMin = buf[offset + 2];
            int trailingLen = len - recEnd;
            int trailingOff = offset + recEnd;
            int payloadEnd = offset + recEnd;

            int[] sniSpan = FindTlsSniSpan(buf, offset, recEnd);
            int sldMidAbs = (sniSpan != null && sniSpan[1] > sniSpan[0] + 1)
                ? FindSldMidpoint(buf, sniSpan[0], sniSpan[1])
                : -1;

            int sniExtStartRel, sniExtEndRel;
            int sniExtStartAbs = -1;
            int sniExtEndAbs = -1;
            if (TryFindSniExtensionBounds(buf, offset, recEnd, out sniExtStartRel, out sniExtEndRel))
            {
                sniExtStartAbs = offset + sniExtStartRel;
                sniExtEndAbs = offset + sniExtEndRel;
            }
            else if (sniSpan != null)
            {
                sniExtStartAbs = Math.Max(offset + 5, sniSpan[0] - 9);
                sniExtEndAbs = Math.Min(payloadEnd, sniSpan[1]);
            }

            int pos = offset + 5;
            // Preserve 2B first record when callers pass sniChunkBytes >= 4 (e.g. Test 23 invariant); use 1B first cut for 2B mode.
            int firstCutSize = (sniChunkBytes == 2 && !offset2Grid) ? 1 : 2;
            int firstLen = Math.Min(firstCutSize, recPayloadLen);
            bool firstIsLast = (pos + firstLen >= payloadEnd);
            records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, pos, firstLen,
                (firstIsLast && trailingLen > 0) ? buf : null, trailingOff, firstIsLast ? trailingLen : 0));
            pos += firstLen;

            // Grid A (default): 0..2, 2..4, 4..64@step (or 0..1, 1..sniEnd@2 when sniChunkBytes==2); Grid B (offset-2): 0..2, then 2..64
            if (!offset2Grid && sniChunkBytes > 2 && sniChunkBytes <= 4 && pos + 2 <= payloadEnd)
            {
                bool secondIsLast = (pos + 2 >= payloadEnd);
                records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, pos, 2,
                    (secondIsLast && trailingLen > 0) ? buf : null, trailingOff, secondIsLast ? trailingLen : 0));
                pos += 2;
            }

            int smallStep = Math.Max(2, sniChunkBytes);
            int largeStep = (offset2Grid || recPayloadLen > 750 || smallStep == 2)
                ? Math.Max(smallStep, nonSniChunkBytes)
                : smallStep;
            if (smallStep == 2 && recPayloadLen > 750 && largeStep < 24)
            {
                largeStep = 24;
            }
            int headerFineEndAbs = Math.Min(payloadEnd, offset + 5 + 64);
            // Only keep 2B pre-SNI fine segmentation when SNI appears early (<= 320B).
            // For PQ ClientHellos (SNI at ~1500B after ML-KEM key_share), keep preSniFineEndAbs capped at
            // headerFineEndAbs so middle bytes use 24..32B chunks and total records NEVER explode to ~923!
            int preSniFineEndAbs = headerFineEndAbs;
            if (smallStep == 2 && sniExtEndAbs > 0 && sniExtStartAbs > 0 && sniExtStartAbs <= offset + 5 + 320)
            {
                if (!offset2Grid || sniExtEndAbs <= offset + 5 + 600)
                {
                    preSniFineEndAbs = Math.Max(headerFineEndAbs, sniExtEndAbs);
                }
            }

            while (pos < payloadEnd)
            {
                bool inHeaderOrPreSniFine = pos < preSniFineEndAbs;
                bool inSniFine = sniExtStartAbs >= 0 && pos >= sniExtStartAbs && pos < sniExtEndAbs;
                int step = (inHeaderOrPreSniFine || inSniFine) ? smallStep : largeStep;
                int take = Math.Min(step, payloadEnd - pos);

                if (pos < headerFineEndAbs && pos + take > headerFineEndAbs)
                {
                    take = headerFineEndAbs - pos;
                }
                if (sniExtStartAbs > pos && pos + take > sniExtStartAbs)
                {
                    take = sniExtStartAbs - pos;
                }
                if (sldMidAbs > pos && pos + take > sldMidAbs)
                {
                    take = sldMidAbs - pos;
                }
                if (inSniFine && sniExtEndAbs > pos && pos + take > sniExtEndAbs)
                {
                    take = sniExtEndAbs - pos;
                }

                bool isLast = (pos + take >= payloadEnd);
                records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, pos, take,
                    (isLast && trailingLen > 0) ? buf : null, trailingOff, isLast ? trailingLen : 0));
                pos += take;
            }

            return records;
        }

        public const int MaxCompactRecordPayloadBytes = 512;

        private static void AddMssSafeChunkedTlsRecords(
            List<byte[]> records, byte verMaj, byte verMin,
            byte[] buf, int start, int length,
            byte[] trailingBuf, int trailingOff, int trailingLen)
        {
            if (length <= 0)
            {
                if (trailingLen > 0 && trailingBuf != null)
                {
                    records.Add(Slice(trailingBuf, trailingOff, trailingLen));
                }
                return;
            }

            int pos = start;
            int end = start + length;
            while (pos < end)
            {
                int take = Math.Min(MaxCompactRecordPayloadBytes, end - pos);
                bool isLast = (pos + take >= end);
                records.Add(BuildTlsRecord(
                    0x16, verMaj, verMin, buf, pos, take,
                    (isLast && trailingLen > 0) ? trailingBuf : null,
                    isLast ? trailingOff : 0,
                    isLast ? trailingLen : 0));
                pos += take;
            }
        }

        /// <summary>
        /// Splits a ClientHello into compact TLS records preserving the [0..2], pre-SNI, [sniStart..sldMid], [sldMid..end]
        /// boundaries while chunking any span > 512B into &lt;= 512B records so NO TLS record exceeds TCP MSS (1460B)
        /// even on 1850B+ post-quantum ClientHellos.
        /// </summary>
        public static List<byte[]> BuildCompact4Records(byte[] buf, int offset, int len, out string detectedSni)
        {
            detectedSni = null;
            int estRecords = (len > 0) ? Math.Max(4, (len / MaxCompactRecordPayloadBytes) + 4) : 4;
            var records = new List<byte[]>(estRecords);
            if (buf == null || offset < 0 || len <= 0 || offset + len > buf.Length)
                return records;

            if (len < 11 || buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 5] != 0x01)
            {
                records.Add(Slice(buf, offset, len));
                return records;
            }

            int recPayloadLen = ((buf[offset + 3] & 0xFF) << 8) | (buf[offset + 4] & 0xFF);
            int recEnd = 5 + recPayloadLen;
            if (recPayloadLen < 40 || recPayloadLen > 16384 || len < recEnd)
            {
                detectedSni = ExtractSniHostname(buf, offset, len);
                records.Add(Slice(buf, offset, len));
                return records;
            }

            detectedSni = ExtractSniHostname(buf, offset, recEnd);
            byte verMaj = buf[offset + 1];
            byte verMin = buf[offset + 2];
            int payloadStart = offset + 5;
            int payloadEnd = offset + recEnd;
            int trailingOff = offset + recEnd;
            int trailingLen = len - recEnd;

            int[] sniSpan = FindTlsSniSpan(buf, offset, recEnd);
            int sldMidAbs = (sniSpan != null && sniSpan[1] > sniSpan[0] + 1)
                ? FindSldMidpoint(buf, sniSpan[0], sniSpan[1])
                : -1;

            int cut1 = Math.Min(payloadStart + 2, payloadEnd);
            int cut2 = -1;
            int cut3 = -1;

            if (sniSpan != null && sldMidAbs > cut1 + 2 && sldMidAbs < payloadEnd - 1)
            {
                int minCut2 = Math.Max(cut1 + 1, sniSpan[0] - 2);
                int maxCut2 = Math.Min(sldMidAbs - 1, sniSpan[0] + 1);
                cut2 = minCut2 <= maxCut2
                    ? PolymorphicStealthCodec.JitterSplitOffset(sniSpan[0], minCut2, maxCut2)
                    : Math.Max(cut1 + 1, Math.Min(sniSpan[0], sldMidAbs - 1));

                int minCut3 = Math.Max(cut2 + 1, Math.Min(sldMidAbs, sniSpan[1] - 1));
                int maxCut3 = Math.Min(payloadEnd - 1, Math.Max(minCut3, sniSpan[1] - 1));
                cut3 = minCut3 <= maxCut3
                    ? PolymorphicStealthCodec.JitterSplitOffset(sldMidAbs, minCut3, maxCut3)
                    : Math.Max(cut2 + 1, Math.Min(sldMidAbs, payloadEnd - 1));
            }
            else if (payloadEnd - cut1 >= 6)
            {
                int rem = payloadEnd - cut1;
                cut2 = cut1 + Math.Max(1, Math.Min(64, rem / 3));
                cut3 = cut2 + Math.Max(1, (payloadEnd - cut2) / 2);
            }

            if (cut2 > cut1 && cut3 > cut2 && cut3 < payloadEnd)
            {
                AddMssSafeChunkedTlsRecords(records, verMaj, verMin, buf, payloadStart, cut1 - payloadStart, null, 0, 0);
                AddMssSafeChunkedTlsRecords(records, verMaj, verMin, buf, cut1, cut2 - cut1, null, 0, 0);
                AddMssSafeChunkedTlsRecords(records, verMaj, verMin, buf, cut2, cut3 - cut2, null, 0, 0);
                AddMssSafeChunkedTlsRecords(records, verMaj, verMin, buf, cut3, payloadEnd - cut3,
                    trailingLen > 0 ? buf : null, trailingOff, trailingLen);
            }
            else
            {
                AddMssSafeChunkedTlsRecords(records, verMaj, verMin, buf, payloadStart, payloadEnd - payloadStart,
                    trailingLen > 0 ? buf : null, trailingOff, trailingLen);
            }
            return records;
        }

        /// <summary>
        /// Splits a ClientHello into 1B + header@2B + middle bulk (&lt;=2 recs) + SNI extension@2B + tail bulk (&lt;=2 recs),
        /// yielding ~42-60 records even on 1850B PQ ClientHellos (125 Mbps on YouTube GGC without 923-rec explosion).
        /// </summary>
        public static List<byte[]> BuildHdr2Sni2BulkRecords(
            byte[] buf, int offset, int len, out string detectedSni, out List<bool> isCriticalRecord)
        {
            detectedSni = null;
            var records = new List<byte[]>(64);
            isCriticalRecord = new List<bool>(64);
            if (buf == null || offset < 0 || len <= 0 || offset + len > buf.Length)
                return records;

            if (len < 11 || buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 5] != 0x01)
            {
                records.Add(Slice(buf, offset, len));
                isCriticalRecord.Add(false);
                return records;
            }

            int recPayloadLen = ((buf[offset + 3] & 0xFF) << 8) | (buf[offset + 4] & 0xFF);
            int recEnd = 5 + recPayloadLen;
            if (recPayloadLen < 40 || recPayloadLen > 16384 || len < recEnd)
            {
                detectedSni = ExtractSniHostname(buf, offset, len);
                records.Add(Slice(buf, offset, len));
                isCriticalRecord.Add(false);
                return records;
            }

            detectedSni = ExtractSniHostname(buf, offset, recEnd);
            byte verMaj = buf[offset + 1];
            byte verMin = buf[offset + 2];
            int pos = offset + 5;
            int payloadEnd = offset + recEnd;
            int trailingOff = offset + recEnd;
            int trailingLen = len - recEnd;

            int[] sniSpan = FindTlsSniSpan(buf, offset, recEnd);
            int sldMidAbs = (sniSpan != null && sniSpan[1] > sniSpan[0] + 1)
                ? FindSldMidpoint(buf, sniSpan[0], sniSpan[1])
                : -1;

            int sniExtStartRel, sniExtEndRel;
            int sniExtStartAbs = -1;
            int sniExtEndAbs = -1;
            if (TryFindSniExtensionBounds(buf, offset, recEnd, out sniExtStartRel, out sniExtEndRel))
            {
                sniExtStartAbs = offset + sniExtStartRel;
                sniExtEndAbs = offset + sniExtEndRel;
            }
            else if (sniSpan != null)
            {
                sniExtStartAbs = Math.Max(offset + 5, sniSpan[0] - 9);
                sniExtEndAbs = Math.Min(payloadEnd, sniSpan[1]);
            }

            // 1. First 2-byte record
            int firstTake = Math.Min(2, payloadEnd - pos);
            bool firstIsLast = (pos + firstTake >= payloadEnd);
            records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, pos, firstTake,
                (firstIsLast && trailingLen > 0) ? buf : null, trailingOff, firstIsLast ? trailingLen : 0));
            isCriticalRecord.Add(true);
            pos += firstTake;

            // 2. Header prefix [1..64] @ 2B
            int headerFineEndAbs = Math.Min(payloadEnd, offset + 5 + 64);
            while (pos < headerFineEndAbs)
            {
                int take = Math.Min(2, headerFineEndAbs - pos);
                if (sniExtStartAbs > pos && pos + take > sniExtStartAbs) take = sniExtStartAbs - pos;
                if (sldMidAbs > pos && pos + take > sldMidAbs) take = sldMidAbs - pos;
                bool isLast = (pos + take >= payloadEnd);
                records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, pos, take,
                    (isLast && trailingLen > 0) ? buf : null, trailingOff, isLast ? trailingLen : 0));
                isCriticalRecord.Add(true);
                pos += take;
            }

            // 3. Middle bulk [headerFineEnd .. sniExtStart] in <= 2 records
            int midBulkEnd = (sniExtStartAbs > pos && sniExtStartAbs < payloadEnd) ? sniExtStartAbs : -1;
            if (midBulkEnd > pos)
            {
                EmitBulkSpan(records, isCriticalRecord, buf, verMaj, verMin, pos, midBulkEnd, payloadEnd, trailingOff, trailingLen);
                pos = midBulkEnd;
            }

            // 4. SNI extension @ 2B (respecting SLD midpoint)
            if (sniExtStartAbs >= 0 && sniExtEndAbs > pos)
            {
                int sniEndLimit = Math.Min(payloadEnd, sniExtEndAbs);
                while (pos < sniEndLimit)
                {
                    int take = Math.Min(2, sniEndLimit - pos);
                    if (sldMidAbs > pos && pos + take > sldMidAbs) take = sldMidAbs - pos;
                    bool isLast = (pos + take >= payloadEnd);
                    records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, pos, take,
                        (isLast && trailingLen > 0) ? buf : null, trailingOff, isLast ? trailingLen : 0));
                    isCriticalRecord.Add(true);
                    pos += take;
                }
            }

            // 5. Tail bulk [pos .. payloadEnd] in <= 2 records
            if (pos < payloadEnd)
            {
                EmitBulkSpan(records, isCriticalRecord, buf, verMaj, verMin, pos, payloadEnd, payloadEnd, trailingOff, trailingLen);
            }

            return records;
        }

        private static void EmitBulkSpan(
            List<byte[]> records, List<bool> isCriticalRecord,
            byte[] buf, byte verMaj, byte verMin,
            int startAbs, int endAbs, int payloadEnd, int trailingOff, int trailingLen)
        {
            int spanLen = endAbs - startAbs;
            if (spanLen <= 0) return;

            if (spanLen > 64)
            {
                int mid = startAbs + (spanLen / 2);
                int cut = PolymorphicStealthCodec.JitterSplitOffset(mid, startAbs + 16, endAbs - 16);
                if (cut > startAbs && cut < endAbs)
                {
                    records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, startAbs, cut - startAbs, null, 0, 0));
                    isCriticalRecord.Add(false);

                    bool isLast2 = (endAbs >= payloadEnd);
                    records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, cut, endAbs - cut,
                        (isLast2 && trailingLen > 0) ? buf : null, trailingOff, isLast2 ? trailingLen : 0));
                    isCriticalRecord.Add(false);
                    return;
                }
            }

            bool isLast = (endAbs >= payloadEnd);
            records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, startAbs, spanLen,
                (isLast && trailingLen > 0) ? buf : null, trailingOff, isLast ? trailingLen : 0));
            isCriticalRecord.Add(false);
        }

        private static string SendIntactTlsRecordTcpMicroChunks(Socket socket, byte[] buf, int len, bool singleByteCrit = false)
        {
            string detectedSni = ExtractSniHostname(buf, len);
            int recPayloadLen = (len >= 11) ? (((buf[3] & 0xFF) << 8) | (buf[4] & 0xFF)) : (len - 5);
            int recEnd = (recPayloadLen >= 40 && 5 + recPayloadLen <= len) ? (5 + recPayloadLen) : len;

            int[] sniSpan = FindTlsSniSpan(buf, 0, recEnd);
            int sldMid = (sniSpan != null && sniSpan[1] > sniSpan[0] + 1)
                ? FindSldMidpoint(buf, sniSpan[0], sniSpan[1])
                : -1;

            int sniExtStart, sniExtEnd;
            if (!TryFindSniExtensionBounds(buf, 0, recEnd, out sniExtStart, out sniExtEnd))
            {
                if (sniSpan != null)
                {
                    sniExtStart = Math.Max(6, sniSpan[0] - 9);
                    sniExtEnd = Math.Min(recEnd, sniSpan[1]);
                }
                else
                {
                    sniExtStart = -1;
                    sniExtEnd = -1;
                }
            }

            // Tcp_1_{1|2}_32: intact single TLS record sent back-to-back with TCP_NODELAY (v6.2 zero-spin)
            int pos = 0;
            int[] prefixLens = { 1, Math.Min(5, Math.Max(0, len - 1)) };
            for (int p = 0; p < prefixLens.Length && pos < len; p++)
            {
                int plen = Math.Min(prefixLens[p], len - pos);
                if (plen <= 0) break;
                SendAllSocket(socket, buf, pos, plen);
                pos += plen;
            }

            int critStep = singleByteCrit ? 1 : 2;
            int headerFineEnd = Math.Min(len, 5 + 64);
            while (pos < len)
            {
                bool inHeaderFine = pos < headerFineEnd;
                bool inSniFine = sniExtStart >= 0 && pos >= sniExtStart && pos < sniExtEnd;
                bool isCritical = inHeaderFine || inSniFine;
                int take = Math.Min(isCritical ? critStep : 32, len - pos);

                if (inHeaderFine && pos + take > headerFineEnd) take = headerFineEnd - pos;
                if (sniExtStart > pos && pos + take > sniExtStart) take = sniExtStart - pos;
                if (sldMid > pos && pos + take > sldMid) take = sldMid - pos;
                if (inSniFine && sniExtEnd > pos && pos + take > sniExtEnd) take = sniExtEnd - pos;

                SendAllSocket(socket, buf, pos, take);
                pos += take;
            }

            return detectedSni;
        }

        public const int Compact4Tcp16ChunkBytes = 16;
        public const int Compact4Tcp16FlushUs = 100;
        public const int Compact4Tcp16BulkChunkBytes = 256;
        public const int Compact4Tcp16HeaderFineBytes = 64;

        internal struct Compact4Tcp16Chunk
        {
            public readonly int Offset;
            public readonly int Length;
            public readonly bool FlushAfter;

            public Compact4Tcp16Chunk(int offset, int length, bool flushAfter)
            {
                Offset = offset;
                Length = length;
                FlushAfter = flushAfter;
            }
        }

        internal static bool BuildCompact4Tcp16WireAndPlan(
            byte[] buf, int len,
            out string detectedSni,
            out byte[] wire,
            out List<Compact4Tcp16Chunk> chunks)
        {
            detectedSni = null;
            wire = null;
            chunks = null;
            if (buf == null || len <= 0) return false;

            List<byte[]> recs = BuildCompact4Records(buf, 0, len, out detectedSni);
            if (recs.Count == 0) return false;

            int totalLen = 0;
            for (int i = 0; i < recs.Count; i++)
            {
                totalLen += recs[i].Length;
            }
            if (totalLen <= 0) return false;

            wire = new byte[totalLen];
            int writePos = 0;
            for (int i = 0; i < recs.Count; i++)
            {
                byte[] r = recs[i];
                Buffer.BlockCopy(r, 0, wire, writePos, r.Length);
                writePos += r.Length;
            }

            // Locate exact SNI wire span inside concatenated records so 16B micro-chunking + WaitMicroFlush(100)
            // runs strictly on TLS header [0..64) + SNI window [sniWireStart-16 .. sniWireEnd+32), while non-SNI
            // bulk (e.g. 1200B ML-KEM768 key_share) streams in 256B chunks with 0us spin (-90% CPU spin!).
            int sniWireStart = -1;
            int sniWireEnd = -1;
            if (LooksLikeClientHello(buf, len))
            {
                int recPayloadLen = ((buf[3] & 0xFF) << 8) | (buf[4] & 0xFF);
                int recEnd = 5 + recPayloadLen;
                if (recPayloadLen >= 40 && recPayloadLen <= 16384 && len >= recEnd)
                {
                    int targetStartPayload = -1;
                    int targetEndPayload = -1;
                    int sniExtStart, sniExtEnd;
                    if (TryFindSniExtensionBounds(buf, 0, recEnd, out sniExtStart, out sniExtEnd))
                    {
                        targetStartPayload = Math.Max(0, sniExtStart - 5);
                        targetEndPayload = Math.Max(targetStartPayload + 1, sniExtEnd - 5);
                    }
                    else
                    {
                        int[] sniSpan = FindTlsSniSpan(buf, 0, recEnd);
                        if (sniSpan != null && sniSpan[1] > sniSpan[0])
                        {
                            targetStartPayload = Math.Max(0, sniSpan[0] - 9 - 5);
                            targetEndPayload = Math.Max(targetStartPayload + 1, sniSpan[1] - 5);
                        }
                    }

                    if (targetStartPayload >= 0 && targetEndPayload > targetStartPayload)
                    {
                        int payloadCursor = 0;
                        int wireCursor = 0;
                        for (int i = 0; i < recs.Count; i++)
                        {
                            byte[] r = recs[i];
                            bool isTlsRec = r.Length >= 5 && r[0] == 0x16 && r[1] == 0x03;
                            int rPayload = isTlsRec
                                ? (((r[3] & 0xFF) << 8) | (r[4] & 0xFF))
                                : r.Length;
                            int rPayloadWireStart = isTlsRec ? (wireCursor + 5) : wireCursor;
                            if (sniWireStart < 0 && payloadCursor + rPayload > targetStartPayload)
                            {
                                sniWireStart = rPayloadWireStart + Math.Max(0, targetStartPayload - payloadCursor);
                            }
                            if (payloadCursor < targetEndPayload && payloadCursor + rPayload >= targetEndPayload)
                            {
                                sniWireEnd = rPayloadWireStart + Math.Min(rPayload, targetEndPayload - payloadCursor);
                                break;
                            }
                            payloadCursor += rPayload;
                            wireCursor += r.Length;
                        }
                        if (sniWireStart >= 0 && sniWireEnd < 0)
                        {
                            sniWireEnd = totalLen;
                        }
                    }
                }
            }

            int headerFineEnd = Math.Min(totalLen, Compact4Tcp16HeaderFineBytes);
            int critSniStart;
            int critSniEnd;
            if (sniWireStart >= 0 && sniWireEnd > sniWireStart)
            {
                critSniStart = Math.Max(0, sniWireStart - 16);
                critSniEnd = Math.Min(totalLen, sniWireEnd + 32);
            }
            else
            {
                critSniStart = 0;
                critSniEnd = Math.Min(totalLen, 192);
            }

            chunks = new List<Compact4Tcp16Chunk>(32);
            int pos = 0;
            while (pos < totalLen)
            {
                if (pos < headerFineEnd)
                {
                    int take = Math.Min(Compact4Tcp16ChunkBytes, headerFineEnd - pos);
                    int nextPos = pos + take;
                    chunks.Add(new Compact4Tcp16Chunk(pos, take, nextPos < totalLen));
                    pos = nextPos;
                }
                else if (pos >= critSniStart && pos < critSniEnd)
                {
                    int take = Math.Min(Compact4Tcp16ChunkBytes, critSniEnd - pos);
                    int nextPos = pos + take;
                    chunks.Add(new Compact4Tcp16Chunk(pos, take, nextPos < totalLen));
                    pos = nextPos;
                }
                else
                {
                    int endLimit = (critSniStart > pos) ? critSniStart : totalLen;
                    int take = Math.Min(Compact4Tcp16BulkChunkBytes, endLimit - pos);
                    int nextPos = pos + take;
                    bool flushBeforeSni = (critSniStart > 0 && nextPos == critSniStart && nextPos < totalLen);
                    chunks.Add(new Compact4Tcp16Chunk(pos, take, flushBeforeSni));
                    pos = nextPos;
                }
            }
            return true;
        }

        /// <summary>
        /// Live-proven zero-OOB, zero-fake 4-record + targeted 16-byte TCP micro-chunking (rec_hdr5_tcp16):
        /// Splits the TLS ClientHello into MSS-safe (&lt;=512B) RFC-legal records at [2, sni_pos, sld_mid] via
        /// BuildCompact4Records, concatenates the record wire bytes, and transmits TLS header [0..64) + SNI
        /// wire window [sniWireStart-16..sniWireEnd+32) in 16B chunks with WaitMicroFlush(100), while sending
        /// non-SNI ML-KEM key_share / padding bulk in 256B chunks with 0us spin (~1.2ms vs 11.7ms CPU spin).
        /// </summary>
        public static string SendCompact4Tcp16(Socket socket, byte[] buf, int len)
        {
            if (buf == null || len <= 0) return null;
            try { if (socket != null) socket.NoDelay = true; } catch { }

            string detectedSni;
            byte[] wire;
            List<Compact4Tcp16Chunk> chunks;
            if (!BuildCompact4Tcp16WireAndPlan(buf, len, out detectedSni, out wire, out chunks) || socket == null)
                return detectedSni;

            for (int i = 0; i < chunks.Count; i++)
            {
                Compact4Tcp16Chunk c = chunks[i];
                SendAllSocket(socket, wire, c.Offset, c.Length);
                if (c.FlushAfter)
                {
                    WaitMicroFlush(Compact4Tcp16FlushUs);
                }
            }
            return detectedSni;
        }

        /// <summary>
        /// Sends an initial TLS/HTTP packet over a connected userspace Socket using the v2.1.2 TSPU bypass ladder:
        /// - Compact4Record: compact &lt;= 512B TLS records (MSS-safe for 1850B PQ ClientHellos)
        /// - Compact4Tcp16: 4 compact &lt;= 512B TLS records sent in 16B TCP micro-chunks with 100us flush (0 OOB, 0 fake)
        /// - Hdr2Sni2Bulk: 1B + hdr@2B + bulk mid + SNI@2B + bulk tail (~42-60 recs, 125 Mbps GGC)
        /// - Micro6SldFlush: bounded &lt;=128 recs (1B + hdr@2B + mid@24..32B + SNI@2B + tail@32B)
        /// - Micro4FullFlush: offset-2 grid TLS micro-records (non-SNI @24B)
        /// - SldRecord3Tcp1BFlush: Pure TCP intact-record segmentation
        /// - OobSniSplit: 2-record SLD split with randomized non-zero TCP OutOfBand (URG) marker at SLD midpoint
        /// </summary>
        public static string SendFirstPacketUserspaceV4(
            Socket socket, byte[] buf, int len, UserspaceDesyncStrategy strategy, string targetHostHint)
        {
            return SendFirstPacketUserspaceV4(socket, buf, len, strategy, targetHostHint, 0);
        }

        public static string SendFirstPacketUserspaceV4(
            Socket socket, byte[] buf, int len, UserspaceDesyncStrategy strategy, string targetHostHint, int retryAttempt)
        {
            if (buf == null || len <= 0) return null;
            try { if (socket != null) socket.NoDelay = true; } catch { }

            if (!LooksLikeClientHello(buf, len))
            {
                string dummySni;
                List<byte[]> segs = BuildMultiSplitSegments(buf, len, BypassProfile.AggressiveDpiWss, out dummySni);
                for (int i = 0; i < segs.Count; i++)
                {
                    SendAllSocket(socket, segs[i], 0, segs[i].Length);
                }
                return dummySni;
            }

            string detectedSni = ExtractSniHostname(buf, len);
            if (strategy == UserspaceDesyncStrategy.Compact4Tcp16 && len >= 64)
            {
                return SendCompact4Tcp16(socket, buf, len);
            }

            if (strategy == UserspaceDesyncStrategy.Compact4Record && len >= 64)
            {
                List<byte[]> compactRecs = BuildCompact4Records(buf, 0, len, out detectedSni);
                for (int i = 0; i < compactRecs.Count; i++)
                {
                    SendAllSocket(socket, compactRecs[i], 0, compactRecs[i].Length);
                    if (i < compactRecs.Count - 1)
                    {
                        WaitMicroFlush(100);
                    }
                }
                return detectedSni;
            }

            if (strategy == UserspaceDesyncStrategy.Hdr2Sni2Bulk)
            {
                List<bool> critFlags;
                List<byte[]> bulkRecs = BuildHdr2Sni2BulkRecords(buf, 0, len, out detectedSni, out critFlags);
                for (int i = 0; i < bulkRecs.Count; i++)
                {
                    SendAllSocket(socket, bulkRecs[i], 0, bulkRecs[i].Length);
                }
                return detectedSni;
            }

            if (strategy == UserspaceDesyncStrategy.OobSniSplit && socket != null)
            {
                string effectiveOobHost = !string.IsNullOrEmpty(detectedSni) ? detectedSni : targetHostHint;
                if (!string.IsNullOrEmpty(effectiveOobHost) &&
                    PacketDesyncCodec.IsOobHostileOrCloudFrontHost(effectiveOobHost))
                {
                    return SendCompact4Tcp16(socket, buf, len);
                }
                byte[][] rec2 = SplitTlsRecordAtSni(buf, len, 2);
                if (rec2 != null && rec2.Length == 2)
                {
                    string effectiveHost = effectiveOobHost;
                    bool usePreHeaderOob = retryAttempt == 0 &&
                        (string.IsNullOrEmpty(effectiveHost) ||
                         (!PacketDesyncCodec.IsPureDomesticDomain(effectiveHost) &&
                          !PacketDesyncCodec.IsAntiCheatDomain(effectiveHost) &&
                          !PacketDesyncCodec.IsOobHostileOrCloudFrontHost(effectiveHost)));
                    if (usePreHeaderOob)
                    {
                        byte preOobByte = PolymorphicStealthCodec.NextNonZeroOobByte();
                        socket.Send(new byte[] { preOobByte }, 0, 1, SocketFlags.OutOfBand);
                        WaitMicroFlush(250);
                        SendTlsRecordChunked512(socket, rec2[0], false);
                        SendTlsRecordChunked512(socket, rec2[1], false);
                        return detectedSni;
                    }
                    SendTlsRecordChunked512(socket, rec2[0], true);
                    byte oobByte = PolymorphicStealthCodec.NextNonZeroOobByte();
                    socket.Send(new byte[] { oobByte }, 0, 1, SocketFlags.OutOfBand);
                    SendTlsRecordChunked512(socket, rec2[1], false);
                    return detectedSni;
                }
            }

            if (strategy == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush)
            {
                return SendIntactTlsRecordTcpMicroChunks(socket, buf, len, retryAttempt >= 1);
            }

            bool offset2Grid = (strategy == UserspaceDesyncStrategy.Micro4FullFlush);
            int nonSniBytes = offset2Grid
                ? PolymorphicStealthCodec.JitterSplitOffset(24, 22, 28)
                : PolymorphicStealthCodec.JitterSplitOffset(28, 24, 32);
            List<byte[]> records = BuildUserspaceMicroRecords(buf, 0, len, 2, nonSniBytes, offset2Grid, out detectedSni);

            int totalRecs = records.Count;
            for (int i = 0; i < totalRecs; i++)
            {
                byte[] rec = records[i];
                SendAllSocket(socket, rec, 0, rec.Length);
            }
            return detectedSni;
        }

        /// <summary>
        /// Splits a complete TLS ClientHello record into 2 or 3 RFC-valid 0x16 TLS records.
        /// For 2-record mode (default MODE_MULTI_SPLIT_SNI), splits inside the SLD midpoint (which equals
        /// SNI midpoint on short hosts and cuts inside the registered root domain on long CDN hostnames).
        /// Preserves any trailing bytes.
        /// </summary>
        public static byte[][] SplitTlsRecordAtSni(byte[] data, int len, int parts)
        {
            if (data == null || len <= 0) return null;
            int recEnd = ExpectedClientHelloLength(data, len);
            if (recEnd < 0 || len < recEnd) return null;

            int[] sni = FindTlsSniSpan(data, recEnd);
            if (sni == null) return null;

            int sniStart = sni[0];
            int sniEnd = sni[1];
            int sniLen = sniEnd - sniStart;
            if (sniLen < 2) return null;

            int sniMid = sniStart + Math.Max(1, sniLen / 2);
            int sldMid = FindSldMidpoint(data, sniStart, sniEnd);
            int bestSplit2 = (sldMid > sniMid && sldMid < recEnd - 1) ? sldMid : sniMid;
            int trailingLen = len - recEnd;

            if (parts >= 3 && sniLen >= 4)
            {
                int cut1 = sniStart + 1;
                int mid3 = (sldMid > sniMid + 2 && sldMid < recEnd - 1)
                    ? sniMid
                    : (sniStart + Math.Max(2, sniLen / 2));
                int cut2 = (sldMid > mid3 + 2 && sldMid < recEnd - 1) ? sldMid : mid3;
                int firstCut = (cut2 != mid3) ? mid3 : cut1;
                if (firstCut > 6 && cut2 > firstCut && cut2 < recEnd - 1)
                {
                    byte[] r1 = BuildTlsRecord(data[0], data[1], data[2], data, 5, firstCut - 5, null, 0, 0);
                    byte[] r2 = BuildTlsRecord(data[0], data[1], data[2], data, firstCut, cut2 - firstCut, null, 0, 0);
                    byte[] r3 = BuildTlsRecord(data[0], data[1], data[2], data, cut2, recEnd - cut2,
                        trailingLen > 0 ? data : null, recEnd, trailingLen);
                    return new byte[][] { r1, r2, r3 };
                }
            }

            if (bestSplit2 <= 6 || bestSplit2 >= recEnd - 1) return null;
            byte[] rec1 = BuildTlsRecord(data[0], data[1], data[2], data, 5, bestSplit2 - 5, null, 0, 0);
            byte[] rec2 = BuildTlsRecord(data[0], data[1], data[2], data, bestSplit2, recEnd - bestSplit2,
                trailingLen > 0 ? data : null, recEnd, trailingLen);
            return new byte[][] { rec1, rec2 };
        }

        private static byte[] BuildTlsRecord(byte type, byte maj, byte min,
            byte[] payload, int off, int len,
            byte[] trailing, int trailingOff, int trailingLen)
        {
            byte[] outBuf = new byte[5 + len + trailingLen];
            outBuf[0] = type;
            outBuf[1] = maj;
            outBuf[2] = min;
            outBuf[3] = (byte)((len >> 8) & 0xFF);
            outBuf[4] = (byte)(len & 0xFF);
            Buffer.BlockCopy(payload, off, outBuf, 5, len);
            if (trailing != null && trailingLen > 0)
            {
                Buffer.BlockCopy(trailing, trailingOff, outBuf, 5 + len, trailingLen);
            }
            return outBuf;
        }

        /// <summary>
        /// Produces the TCP segment sequence for MODE_MULTI_SPLIT_SNI:
        /// - Default SmartMultiSplit: clean 2-record split right at the middle of the SNI hostname (sniStart + sniLen / 2).
        /// - AggressiveDpiWss: 3-record split + optional 1-byte prefix segment.
        /// </summary>
        public static List<byte[]> BuildMultiSplitSegments(byte[] buf, int len, BypassProfile profile, out string detectedSni)
        {
            detectedSni = null;
            var segments = new List<byte[]>();
            if (buf == null || len <= 0) return segments;

            if (LooksLikeClientHello(buf, len))
            {
                detectedSni = ExtractSniHostname(buf, len);
                if (profile != BypassProfile.AggressiveDpiWss)
                {
                    // Clean 2-record split right at the middle of the SNI hostname
                    byte[][] records2 = SplitTlsRecordAtSni(buf, len, 2);
                    if (records2 != null && records2.Length == 2)
                    {
                        segments.Add(records2[0]);
                        segments.Add(records2[1]);
                        return segments;
                    }

                    // Fallback raw 2-segment TCP split right at SLD/SNI midpoint if ClientHello spans multiple reads
                    int[] sniSpan = FindTlsSniSpan(buf, len);
                    if (sniSpan != null)
                    {
                        int sniMid = sniSpan[0] + Math.Max(1, (sniSpan[1] - sniSpan[0]) / 2);
                        int sldMid = FindSldMidpoint(buf, sniSpan[0], sniSpan[1]);
                        int splitPos = (sldMid > sniMid && sldMid < len) ? sldMid : sniMid;
                        if (splitPos > 1 && splitPos < len)
                        {
                            segments.Add(Slice(buf, 0, splitPos));
                            segments.Add(Slice(buf, splitPos, len - splitPos));
                            return segments;
                        }
                    }
                }
                else
                {
                    // Aggressive 3-record + 1B prefix split (applies uniformly including Discord/Cloudflare on in-order TCP sockets)
                    byte[][] records = SplitTlsRecordAtSni(buf, len, 3);
                    if (records != null && records.Length >= 2)
                    {
                        byte[] r0 = records[0];
                        if (r0.Length > 1)
                        {
                            byte[] head = new byte[1];
                            head[0] = r0[0];
                            segments.Add(head);

                            byte[] rest0 = new byte[r0.Length - 1];
                            Buffer.BlockCopy(r0, 1, rest0, 0, rest0.Length);
                            segments.Add(rest0);
                        }
                        else
                        {
                            segments.Add(r0);
                        }

                        for (int i = 1; i < records.Length; i++)
                        {
                            segments.Add(records[i]);
                        }
                        return segments;
                    }

                    int[] sni = FindTlsSniSpan(buf, len);
                    if (sni != null)
                    {
                        int sniStart = sni[0];
                        int sniMid = sniStart + Math.Max(1, (sni[1] - sniStart) / 2);
                        int sldMid = FindSldMidpoint(buf, sniStart, sni[1]);
                        int cut1 = Math.Min(sniStart + 2, sniMid - 1);

                        segments.Add(Slice(buf, 0, 1));
                        if (cut1 > 1)
                        {
                            segments.Add(Slice(buf, 1, cut1 - 1));
                            segments.Add(Slice(buf, cut1, sniMid - cut1));
                        }
                        else
                        {
                            segments.Add(Slice(buf, 1, sniMid - 1));
                        }
                        if (sldMid > sniMid + 1 && sldMid < len)
                        {
                            segments.Add(Slice(buf, sniMid, sldMid - sniMid));
                            segments.Add(Slice(buf, sldMid, len - sldMid));
                        }
                        else
                        {
                            segments.Add(Slice(buf, sniMid, len - sniMid));
                        }
                        return segments;
                    }

                    // Partial PQ ClientHello where SNI is in Packet 2: still split TLS record header before sending
                    if (len > 4)
                    {
                        segments.Add(Slice(buf, 0, 1));
                        segments.Add(Slice(buf, 1, 1));
                        segments.Add(Slice(buf, 2, len - 2));
                        return segments;
                    }
                }
            }

            // Plain HTTP Desync: split verb + case-mix Host: -> hOsT: + split inside Host value
            int httpSplit = FindHttpHostSplit(buf, len);
            if (httpSplit > 2 && httpSplit < len)
            {
                byte[] mangled = MangleHttpHostHeader(buf, len);
                int verbSplit = Math.Min(3, httpSplit - 1);
                segments.Add(Slice(mangled, 0, verbSplit));
                segments.Add(Slice(mangled, verbSplit, httpSplit - verbSplit));
                segments.Add(Slice(mangled, httpSplit, len - httpSplit));
                return segments;
            }

            // Generic non-TLS / non-HTTP protocol: 2-byte prefix split
            if (len > 4)
            {
                segments.Add(Slice(buf, 0, 2));
                segments.Add(Slice(buf, 2, len - 2));
            }
            else
            {
                segments.Add(Slice(buf, 0, len));
            }
            return segments;
        }

        public static bool IsGoogleOrYouTubeDomain(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            return h == "youtube.com" || h.EndsWith(".youtube.com", StringComparison.Ordinal) ||
                   h == "youtube-nocookie.com" || h.EndsWith(".youtube-nocookie.com", StringComparison.Ordinal) ||
                   h == "googlevideo.com" || h.EndsWith(".googlevideo.com", StringComparison.Ordinal) ||
                   h == "ytimg.com" || h.EndsWith(".ytimg.com", StringComparison.Ordinal) ||
                   h == "ggpht.com" || h.EndsWith(".ggpht.com", StringComparison.Ordinal) ||
                   h == "youtu.be" || h.EndsWith(".youtu.be", StringComparison.Ordinal) ||
                   h == "googleapis.com" || h.EndsWith(".googleapis.com", StringComparison.Ordinal) ||
                   h == "googleusercontent.com" || h.EndsWith(".googleusercontent.com", StringComparison.Ordinal) ||
                   h == "suggestqueries.google.com" || h.EndsWith(".suggestqueries.google.com", StringComparison.Ordinal);
        }

        /// <summary>
        /// Splits a complete TLS ClientHello (0x16 0x03 .. 0x01) into RFC-valid micro-records with a 2-byte first
        /// record (never 1 byte) while preserving the original TLS record version and any trailing bytes.
        /// Google/YouTube domains use <=51 records with 1ms micro-delay; all other hosts (Discord/Cloudflare/Meta/X)
        /// stay capped at <=27 records (BoringSSL-safe) with 0ms delay.
        /// </summary>
        public static List<byte[]> SplitClientHelloIntoMicroRecords(
            byte[] buf, int offset, int len, string targetHostHint, out string detectedSni, out bool needsMicroDelay)
        {
            detectedSni = null;
            needsMicroDelay = false;
            var records = new List<byte[]>(28);
            if (buf == null || offset < 0 || len <= 0 || offset + len > buf.Length)
                return records;

            bool isClientHello = len >= 11 && buf[offset] == 0x16 && buf[offset + 1] == 0x03 && buf[offset + 5] == 0x01;
            if (!isClientHello)
            {
                records.Add(Slice(buf, offset, len));
                return records;
            }

            int recPayloadLen = ((buf[offset + 3] & 0xFF) << 8) | (buf[offset + 4] & 0xFF);
            int recEnd = 5 + recPayloadLen;
            if (recPayloadLen < 40 || recPayloadLen > 16384 || len < recEnd)
            {
                detectedSni = ExtractSniHostname(buf, offset, len);
                records.Add(Slice(buf, offset, len));
                return records;
            }

            detectedSni = ExtractSniHostname(buf, offset, recEnd);
            bool isGoogleFamily = IsGoogleOrYouTubeDomain(detectedSni) || IsGoogleOrYouTubeDomain(targetHostHint);
            needsMicroDelay = isGoogleFamily;

            byte verMaj = buf[offset + 1];
            byte verMin = buf[offset + 2];
            int firstLen = Math.Min(2, recPayloadLen);
            int remPayload = Math.Max(0, recPayloadLen - firstLen);
            int chunkSize = isGoogleFamily
                ? Math.Max(12, (remPayload + 47) / 48)
                : Math.Max(24, (remPayload + 23) / 24);

            int pos = offset + 5;
            int payloadEnd = offset + recEnd;
            int trailingLen = len - recEnd;
            int trailingOff = offset + recEnd;

            int sldMidAbs = -1;
            int[] sniSpan = FindTlsSniSpan(buf, offset, recEnd);
            if (sniSpan != null && sniSpan[1] > sniSpan[0] + 1)
            {
                sldMidAbs = FindSldMidpoint(buf, sniSpan[0], sniSpan[1]);
            }

            bool firstIsLast = (pos + firstLen >= payloadEnd);
            records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, pos, firstLen,
                (firstIsLast && trailingLen > 0) ? buf : null, trailingOff, firstIsLast ? trailingLen : 0));
            pos += firstLen;

            while (pos < payloadEnd)
            {
                int take = Math.Min(chunkSize, payloadEnd - pos);
                if (sldMidAbs > pos && pos + take > sldMidAbs)
                {
                    take = sldMidAbs - pos;
                }
                bool isLast = (pos + take >= payloadEnd);
                records.Add(BuildTlsRecord(0x16, verMaj, verMin, buf, pos, take,
                    (isLast && trailingLen > 0) ? buf : null, trailingOff, isLast ? trailingLen : 0));
                pos += take;
            }

            return records;
        }

        /// <summary>
        /// Builds ClientHello TCP/TLS segments for a specific Adaptive Host Strategy:
        /// - SldHeaderMicroSplit: micro-record TLS split (2B header + SLD midpoint, BoringSSL/Google-safe)
        /// - MultiRecordSni3: 3-record TLS split across SNI + SLD midpoint (0ms delay)
        /// - Hybrid1BRecordSplit: 1-byte TCP prefix + 3-record SLD-split ClientHello (0ms delay)
        /// - ReverseSldSplit: 2-byte header prefix + SLD-split records with extension/tail segmentation (0ms delay)
        /// </summary>
        public static List<byte[]> BuildStrategyClientHelloSegments(
            byte[] buf, int offset, int len, HostDesyncStrategy strategy, string targetHostHint,
            out string detectedSni, out bool needsMicroDelay)
        {
            detectedSni = null;
            needsMicroDelay = false;
            if (buf == null || offset < 0 || len <= 0 || offset + len > buf.Length)
                return new List<byte[]>();

            if (strategy == HostDesyncStrategy.SldHeaderMicroSplit)
            {
                return SplitClientHelloIntoMicroRecords(buf, offset, len, targetHostHint, out detectedSni, out needsMicroDelay);
            }

            byte[] slice = (offset == 0 && len == buf.Length) ? buf : Slice(buf, offset, len);
            if (!LooksLikeClientHello(slice, len))
            {
                return new List<byte[]> { slice };
            }

            detectedSni = ExtractSniHostname(slice, len);
            byte[][] records = SplitTlsRecordAtSni(slice, len, 3);
            if (records == null || records.Length < 2)
            {
                return SplitClientHelloIntoMicroRecords(slice, 0, len, targetHostHint, out detectedSni, out needsMicroDelay);
            }

            var segs = new List<byte[]>(records.Length + 3);
            if (strategy == HostDesyncStrategy.MultiRecordSni3)
            {
                for (int i = 0; i < records.Length; i++) segs.Add(records[i]);
                return segs;
            }

            if (strategy == HostDesyncStrategy.Hybrid1BRecordSplit)
            {
                byte[] r0 = records[0];
                if (r0.Length > 1)
                {
                    segs.Add(new byte[] { r0[0] });
                    segs.Add(Slice(r0, 1, r0.Length - 1));
                }
                else
                {
                    segs.Add(r0);
                }
                for (int i = 1; i < records.Length; i++) segs.Add(records[i]);
                return segs;
            }

            // ReverseSldSplit: split header at 2B + split across extension/tail boundary
            byte[] firstRec = records[0];
            if (firstRec.Length > 2)
            {
                segs.Add(Slice(firstRec, 0, 2));
                segs.Add(Slice(firstRec, 2, firstRec.Length - 2));
            }
            else
            {
                segs.Add(firstRec);
            }
            for (int i = 1; i < records.Length - 1; i++) segs.Add(records[i]);
            byte[] lastRec = records[records.Length - 1];
            if (lastRec.Length > 12)
            {
                int cut = lastRec.Length / 2;
                segs.Add(Slice(lastRec, 0, cut));
                segs.Add(Slice(lastRec, cut, lastRec.Length - cut));
            }
            else
            {
                segs.Add(lastRec);
            }
            return segs;
        }

        /// <summary>
        /// Sends the first outbound packet directly over a socket with TCP_NODELAY using either
        /// the default strategy or an explicit Adaptive Host Strategy.
        /// </summary>
        public static string SendFirstPacketDesynced(Socket socket, Stream stream, byte[] buf, int len,
            BypassProfile profile, int pauseMs = DefaultMicroPauseMs)
        {
            return SendFirstPacketDesynced(socket, stream, buf, len, profile, pauseMs, null, HostDesyncStrategy.SldHeaderMicroSplit);
        }

        public static string SendFirstPacketDesynced(Socket socket, Stream stream, byte[] buf, int len,
            BypassProfile profile, int pauseMs, string targetHostHint)
        {
            return SendFirstPacketDesynced(socket, stream, buf, len, profile, pauseMs, targetHostHint, HostDesyncStrategy.SldHeaderMicroSplit);
        }

        public static string SendFirstPacketDesynced(Socket socket, Stream stream, byte[] buf, int len,
            BypassProfile profile, int pauseMs, string targetHostHint, HostDesyncStrategy strategy)
        {
            if (buf == null || len <= 0) return null;
            try
            {
                if (socket != null) socket.NoDelay = true;
            }
            catch { }

            string detectedSni;
            List<byte[]> segments;
            int effectivePause = pauseMs;

            if (LooksLikeClientHello(buf, len))
            {
                bool needsMicroDelay;
                segments = BuildStrategyClientHelloSegments(buf, 0, len, strategy, targetHostHint, out detectedSni, out needsMicroDelay);
                if (needsMicroDelay && effectivePause < 1)
                {
                    effectivePause = 1;
                }
            }
            else
            {
                segments = BuildMultiSplitSegments(buf, len, profile, out detectedSni);
            }

            bool useRawSocket = socket != null && !(stream is MemoryStream);

            for (int i = 0; i < segments.Count; i++)
            {
                byte[] seg = segments[i];
                if (useRawSocket)
                {
                    SendAllSocket(socket, seg, 0, seg.Length);
                }
                else if (stream != null)
                {
                    stream.Write(seg, 0, seg.Length);
                    stream.Flush();
                }
            }
            return detectedSni;
        }

        private static void SendTlsRecordChunked512(Socket socket, byte[] rec, bool splitFirst2Bytes)
        {
            if (rec == null || rec.Length == 0) return;
            if (rec.Length <= 5 || rec[0] != 0x16 || rec[1] != 0x03)
            {
                if (splitFirst2Bytes && rec.Length > 2)
                {
                    SendAllSocket(socket, rec, 0, 2);
                    SendAllSocket(socket, rec, 2, rec.Length - 2);
                }
                else
                {
                    SendAllSocket(socket, rec, 0, rec.Length);
                }
                return;
            }

            int payloadLen = ((rec[3] & 0xFF) << 8) | (rec[4] & 0xFF);
            int recEnd = 5 + payloadLen;
            if (payloadLen <= 0 || recEnd > rec.Length)
            {
                if (splitFirst2Bytes && rec.Length > 2)
                {
                    SendAllSocket(socket, rec, 0, 2);
                    SendAllSocket(socket, rec, 2, rec.Length - 2);
                }
                else
                {
                    SendAllSocket(socket, rec, 0, rec.Length);
                }
                return;
            }

            if (payloadLen <= MaxCompactRecordPayloadBytes)
            {
                if (splitFirst2Bytes && rec.Length > 2)
                {
                    SendAllSocket(socket, rec, 0, 2);
                    SendAllSocket(socket, rec, 2, rec.Length - 2);
                }
                else
                {
                    SendAllSocket(socket, rec, 0, rec.Length);
                }
                return;
            }

            byte verMaj = rec[1];
            byte verMin = rec[2];
            int trailingLen = rec.Length - recEnd;
            var subRecs = new List<byte[]>((payloadLen / MaxCompactRecordPayloadBytes) + 2);
            AddMssSafeChunkedTlsRecords(
                subRecs, verMaj, verMin, rec, 5, payloadLen,
                trailingLen > 0 ? rec : null, recEnd, trailingLen);

            for (int i = 0; i < subRecs.Count; i++)
            {
                byte[] sr = subRecs[i];
                if (i == 0 && splitFirst2Bytes && sr.Length > 2)
                {
                    SendAllSocket(socket, sr, 0, 2);
                    SendAllSocket(socket, sr, 2, sr.Length - 2);
                }
                else
                {
                    SendAllSocket(socket, sr, 0, sr.Length);
                }
            }
        }

        public static void SendAllSocket(Socket socket, byte[] buf, int offset, int count)
        {
            int sent = 0;
            while (sent < count)
            {
                int n = socket.Send(buf, offset + sent, count - sent, SocketFlags.None);
                if (n <= 0) throw new SocketException((int)SocketError.ConnectionReset);
                sent += n;
            }
        }

        /// <summary>
        /// Locates a split offset right inside the HTTP/1.x Host: header value, or -1 if not HTTP.
        /// </summary>
        public static int FindHttpHostSplit(byte[] buf, int len)
        {
            if (buf == null || len < 16) return -1;
            byte b0 = buf[0];
            if (b0 != (byte)'G' && b0 != (byte)'P' && b0 != (byte)'H' &&
                b0 != (byte)'C' && b0 != (byte)'O' && b0 != (byte)'D')
                return -1;

            for (int i = 0; i < len - 8; i++)
            {
                if (buf[i] == (byte)'\n'
                    && (buf[i + 1] == (byte)'H' || buf[i + 1] == (byte)'h')
                    && (buf[i + 2] == (byte)'o' || buf[i + 2] == (byte)'O')
                    && (buf[i + 3] == (byte)'s' || buf[i + 3] == (byte)'S')
                    && (buf[i + 4] == (byte)'t' || buf[i + 4] == (byte)'T')
                    && buf[i + 5] == (byte)':')
                {
                    int valStart = i + 6;
                    while (valStart < len && buf[valStart] == (byte)' ') valStart++;
                    int valEnd = valStart;
                    while (valEnd < len && buf[valEnd] != (byte)'\r' && buf[valEnd] != (byte)'\n') valEnd++;
                    int mid = valStart + Math.Max(1, (valEnd - valStart) / 2);
                    return Math.Min(len - 1, mid);
                }
            }
            return -1;
        }

        /// <summary>
        /// Applies randomized RFC 9110 case-mixing on the HTTP Host: header without mutating caller's buffer.
        /// </summary>
        public static byte[] MangleHttpHostHeader(byte[] buf, int len)
        {
            if (buf == null || len < 16 || len > buf.Length) return buf;
            byte b0 = buf[0];
            if (b0 != (byte)'G' && b0 != (byte)'P' && b0 != (byte)'H' &&
                b0 != (byte)'C' && b0 != (byte)'O' && b0 != (byte)'D')
                return buf;

            int headerLimit = len - 6;
            for (int i = 0; i < len - 3; i++)
            {
                if (buf[i] == (byte)'\r' && buf[i + 1] == (byte)'\n' &&
                    buf[i + 2] == (byte)'\r' && buf[i + 3] == (byte)'\n')
                {
                    headerLimit = Math.Min(headerLimit, i);
                    break;
                }
            }

            for (int i = 0; i < headerLimit; i++)
            {
                if (buf[i] == (byte)'\n'
                    && (buf[i + 1] == (byte)'H' || buf[i + 1] == (byte)'h')
                    && (buf[i + 2] == (byte)'o' || buf[i + 2] == (byte)'O')
                    && (buf[i + 3] == (byte)'s' || buf[i + 3] == (byte)'S')
                    && (buf[i + 4] == (byte)'t' || buf[i + 4] == (byte)'T')
                    && buf[i + 5] == (byte)':')
                {
                    byte[] copy = new byte[len];
                    Buffer.BlockCopy(buf, 0, copy, 0, len);
                    PolymorphicStealthCodec.RandomizeHttpHostHeaderCase(copy, i + 1);
                    return copy;
                }
            }
            return buf;
        }

        public static bool LooksLikeFatalTlsAlert(byte[] data, int len)
        {
            return data != null && len >= 7
                && data[0] == 0x15
                && data[1] == 0x03
                && data[5] == 0x02;
        }

        /// <summary>
        /// Detects a client-sent TLS fatal certificate-rejection alert (record 0x15 0x03 .. len=2, level=0x02 fatal,
        /// desc=bad_certificate(0x2a) | unsupported_certificate(0x2b) | certificate_revoked(0x2c) |
        /// certificate_expired(0x2d) | certificate_unknown(0x2e) | unknown_ca(0x30) | unrecognized_name(0x70)).
        /// Scans up to the first 3 TLS records in the buffer because clients sometimes coalesce ChangeCipherSpec
        /// or handshake messages immediately before a fatal alert on TLS 1.2/1.3.
        /// </summary>
        public static bool LooksLikeClientCertRejectTlsAlert(byte[] data, int offset, int len)
        {
            if (data == null || offset < 0 || len < 7 || offset + len > data.Length) return false;
            int pos = offset;
            int end = offset + len;
            for (int rec = 0; rec < 3 && pos + 5 <= end; rec++)
            {
                byte contentType = data[pos];
                byte verMaj = data[pos + 1];
                int recLen = ((data[pos + 3] & 0xFF) << 8) | (data[pos + 4] & 0xFF);
                if (verMaj != 0x03 || recLen <= 0 || pos + 5 + recLen > end)
                    break;

                if (contentType == 0x15 && recLen == 2 && data[pos + 5] == 0x02)
                {
                    byte desc = data[pos + 6];
                    if (desc == 0x2A || // bad_certificate (42)
                        desc == 0x2B || // unsupported_certificate (43)
                        desc == 0x2C || // certificate_revoked (44)
                        desc == 0x2D || // certificate_expired (45)
                        desc == 0x2E || // certificate_unknown (46)
                        desc == 0x30 || // unknown_ca (48)
                        desc == 0x70)   // unrecognized_name (112)
                    {
                        return true;
                    }
                }
                pos += 5 + recLen;
            }
            return false;
        }

        public static bool LooksLikeIspBlockRedirect(byte[] data, int len)
        {
            if (data == null || len < 16) return false;
            if (data[0] != (byte)'H' || data[1] != (byte)'T' || data[2] != (byte)'T' || data[3] != (byte)'P')
                return false;
            int checkLen = Math.Min(len, 512);
            string head = Encoding.ASCII.GetString(data, 0, checkLen).ToLowerInvariant();
            if (!head.StartsWith("http/1.") ||
                !(head.Contains(" 301 ") || head.Contains(" 302 ") || head.Contains(" 307 ") ||
                  head.Contains(" 403 ") || head.Contains(" 451 ")))
            {
                return false;
            }
            return head.Contains("warning.rt.ru")
                || head.Contains("eais.rkn.gov.ru")
                || head.Contains("blocklist.rkn.gov.ru")
                || head.Contains("lawfilter")
                || head.Contains("fz139")
                || head.Contains("blocked.mts.ru")
                || head.Contains("megafon.ru/block")
                || head.Contains("beeline.ru/block")
                || head.Contains("tele2.ru/block");
        }

        private static byte[] Slice(byte[] src, int offset, int count)
        {
            byte[] dst = new byte[count];
            Buffer.BlockCopy(src, offset, dst, 0, count);
            return dst;
        }
    }

    /// <summary>
    /// Stream wrapper that intercepts the very first outbound TLS ClientHello write from SslStream
    /// and applies MODE_MULTI_SPLIT_SNI (splitting across the SNI extension with TCP_NODELAY + micro-pause).
    /// All subsequent writes pass through directly at full speed.
    /// </summary>
    public sealed class DesyncStream : Stream
    {
        private readonly Socket _socket;
        private readonly Stream _inner;
        private readonly BypassProfile _profile;
        private readonly int _pauseMs;
        private readonly string _targetHostHint;
        private bool _firstWriteDone;

        public DesyncStream(Socket socket, Stream inner, BypassProfile profile = BypassProfile.SmartMultiSplit, int pauseMs = TlsDpiSplitter.DefaultMicroPauseMs)
            : this(socket, inner, profile, pauseMs, null)
        {
        }

        public DesyncStream(Socket socket, Stream inner, BypassProfile profile, int pauseMs, string targetHostHint)
        {
            _socket = socket;
            _inner = inner;
            _profile = profile;
            _pauseMs = pauseMs;
            _targetHostHint = targetHostHint;
        }

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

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
                    TlsDpiSplitter.SendFirstPacketDesynced(_socket, _inner, slice, slice.Length, _profile, _pauseMs, _targetHostHint);
                    return;
                }
            }
            _inner.Write(buffer, offset, count);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
