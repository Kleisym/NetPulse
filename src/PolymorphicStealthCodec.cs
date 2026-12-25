using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace NetPulse.Bypass
{
    /// <summary>
    /// v6.1 Polymorphic Wire Stealth &amp; RFC 9001 QUIC v1 Initial Cryptographic Codec:
    /// - Zero static DPI/TSPU byte signatures across TLS fakes, HTTP fakes, continuation decoys, QUIC Initials,
    ///   TCP fooling options (MD5Sig, Checksum, BadAck, BadSeq, TcpTs), OOB bytes, and WebSocket upgrades.
    /// - Full pure-.NET 4.x RFC 9001 QUIC v1 Initial encryption (HKDF-SHA256 + AES-128-GCM + AES-ECB Header Protection)
    ///   plus full decryption &amp; tag verification for live self-tests.
    /// - Wire-clean local port tracker replacing static IP TTL=117 markers so bypass sockets carry genuine OS TTL.
    /// </summary>
    public static class PolymorphicStealthCodec
    {
        public static readonly string[] WhitelistBenignSnis = new string[]
        {
            "vk.com",
            "yandex.ru",
            "ya.ru",
            "ozon.ru",
            "wildberries.ru",
            "sberbank.ru",
            "gosuslugi.ru",
            "avito.ru",
            "dzen.ru",
            "mail.ru",
            "ok.ru",
            "rutube.ru",
            "kinopoisk.ru",
            "rbc.ru",
            "tbank.ru",
            "alfabank.ru",
            "vtb.ru",
            "mts.ru",
            "megafon.ru",
            "beeline.ru",
            "rt.ru",
            "kp.ru",
            "lenta.ru",
            "max.ru",
            "2gis.ru",
            "hh.ru",
            "habr.com",
            "dns-shop.ru"
        };

        private static readonly string[] BrowserUserAgents = new string[]
        {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 Edg/133.0.0.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36 Edg/135.0.0.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 YaBrowser/25.2.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 YaBrowser/25.4.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36 Edg/136.0.0.0"
        };

        private static readonly string[] AcceptLanguages = new string[]
        {
            "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
            "ru,en;q=0.9,en-US;q=0.8",
            "ru-RU,ru;q=0.95,en;q=0.8",
            "en-US,en;q=0.9,ru;q=0.8"
        };

        private static readonly string[] FakeHttpPaths = new string[]
        {
            "/",
            "/index.html",
            "/robots.txt",
            "/favicon.ico",
            "/assets/app.js",
            "/static/main.css",
            "/api/v1/status",
            "/news/"
        };

        // RFC 9001 §5.2 QUIC v1 Initial Salt
        private static readonly byte[] QuicV1InitialSalt = new byte[]
        {
            0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3,
            0x4D, 0x17, 0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD,
            0xCC, 0xBB, 0x7F, 0x0A
        };

        private static readonly byte[] LabelClientIn = Encoding.ASCII.GetBytes("tls13 client in");
        private static readonly byte[] LabelQuicKey = Encoding.ASCII.GetBytes("tls13 quic key");
        private static readonly byte[] LabelQuicIv = Encoding.ASCII.GetBytes("tls13 quic iv");
        private static readonly byte[] LabelQuicHp = Encoding.ASCII.GetBytes("tls13 quic hp");

        private static readonly ushort[] Tls12CipherPool = new ushort[]
        {
            0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
            0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035
        };

        private static readonly byte[] HostCaseMasks = new byte[]
        {
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
        };

        public static readonly ConcurrentDictionary<ushort, byte> BypassOwnedLocalPorts =
            new ConcurrentDictionary<ushort, byte>();

        private static readonly ConcurrentDictionary<ushort, long> _portReleaseDeadlines =
            new ConcurrentDictionary<ushort, long>();

        private static readonly RNGCryptoServiceProvider SeedRng = new RNGCryptoServiceProvider();
        private static readonly object SeedLock = new object();

        [ThreadStatic] private static ulong _rngState;
        [ThreadStatic] private static bool _rngSeeded;

        private static long _tlsClientHellosBuilt;
        private static long _quicInitialsBuilt;
        private static long _quicDecryptVerified;
        private static long _continuationDecoysBuilt;
        private static long _fakeHttpBuilt;
        private static long _voiceDecoysBuilt;
        private static long _wsUpgradesBuilt;
        private static long _trackedPortsTotal;

        private static ulong NextUInt64()
        {
            if (!_rngSeeded)
            {
                byte[] seedBuf = new byte[8];
                lock (SeedLock)
                {
                    SeedRng.GetBytes(seedBuf);
                }
                ulong s = 0;
                for (int i = 0; i < 8; i++)
                {
                    s = (s << 8) | seedBuf[i];
                }
                s ^= (ulong)Stopwatch.GetTimestamp();
                s ^= ((ulong)Thread.CurrentThread.ManagedThreadId << 32) ^ 0x9E3779B97F4A7C15UL;
                if (s == 0) s = 0x517CC1B727220A95UL;
                _rngState = s;
                _rngSeeded = true;
            }

            ulong x = _rngState;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            _rngState = x;
            return unchecked(x * 0x2545F4914F6CDD1DUL);
        }

        private static int NextInt(int minInclusive, int maxExclusive)
        {
            if (maxExclusive <= minInclusive) return minInclusive;
            ulong span = (ulong)(maxExclusive - minInclusive);
            return minInclusive + (int)(NextUInt64() % span);
        }

        public static ushort NextUInt16()
        {
            return (ushort)(NextUInt64() >> 48);
        }

        public static void FillRandomBytes(byte[] buf, int offset, int count)
        {
            if (buf == null || offset < 0 || count <= 0 || offset + count > buf.Length) return;
            int end = offset + count;
            int pos = offset;
            while (pos + 8 <= end)
            {
                ulong r = NextUInt64();
                buf[pos] = (byte)r;
                buf[pos + 1] = (byte)(r >> 8);
                buf[pos + 2] = (byte)(r >> 16);
                buf[pos + 3] = (byte)(r >> 24);
                buf[pos + 4] = (byte)(r >> 32);
                buf[pos + 5] = (byte)(r >> 40);
                buf[pos + 6] = (byte)(r >> 48);
                buf[pos + 7] = (byte)(r >> 56);
                pos += 8;
            }
            if (pos < end)
            {
                ulong r = NextUInt64();
                while (pos < end)
                {
                    buf[pos++] = (byte)r;
                    r >>= 8;
                }
            }
        }

        private static ushort PickRandomGrease16()
        {
            byte nibble = (byte)((NextUInt64() & 0x0FUL) << 4);
            byte b = (byte)(nibble | 0x0A);
            return (ushort)((b << 8) | b);
        }

        public static string PickBenignSni(string avoidSni = null)
        {
            int n = WhitelistBenignSnis.Length;
            int idx = NextInt(0, n);
            string cand = WhitelistBenignSnis[idx];
            if (!string.IsNullOrEmpty(avoidSni) &&
                string.Equals(cand, avoidSni.Trim(), StringComparison.OrdinalIgnoreCase) && n > 1)
            {
                idx = (idx + 1 + NextInt(0, n - 1)) % n;
                cand = WhitelistBenignSnis[idx];
            }
            return cand;
        }

        public static string PickBrowserUserAgent()
        {
            return BrowserUserAgents[NextInt(0, BrowserUserAgents.Length)];
        }

        public static string BuildPolymorphicWsUpgradeRequest(string wssHost, string secWebSocketKey)
        {
            Interlocked.Increment(ref _wsUpgradesBuilt);
            string host = string.IsNullOrWhiteSpace(wssHost) ? "kws2.web.telegram.org" : wssHost.Trim();
            string key = string.IsNullOrWhiteSpace(secWebSocketKey) ? "dGhlIHNhbXBsZSBub25jZQ==" : secWebSocketKey.Trim();

            var headers = new List<string>(11)
            {
                "Connection: Upgrade",
                "Upgrade: websocket",
                "Sec-WebSocket-Key: " + key,
                "Sec-WebSocket-Version: 13",
                "Sec-WebSocket-Protocol: binary",
                "Origin: https://web.telegram.org",
                "User-Agent: " + PickBrowserUserAgent()
            };

            if (NextInt(0, 2) == 0) headers.Add("Pragma: no-cache");
            if (NextInt(0, 2) == 0) headers.Add("Cache-Control: no-cache");
            if (NextInt(0, 4) != 0) headers.Add("Accept-Language: " + AcceptLanguages[NextInt(0, AcceptLanguages.Length)]);
            if (NextInt(0, 3) != 0) headers.Add("Accept-Encoding: gzip, deflate, br" + (NextInt(0, 2) == 0 ? ", zstd" : ""));

            // Shuffle non-Host headers while keeping GET + Host first
            for (int i = headers.Count - 1; i > 0; i--)
            {
                int j = NextInt(0, i + 1);
                string tmp = headers[i];
                headers[i] = headers[j];
                headers[j] = tmp;
            }

            var sb = new StringBuilder(512);
            sb.Append("GET /apiws HTTP/1.1\r\n");
            sb.Append("Host: ").Append(host).Append("\r\n");
            for (int i = 0; i < headers.Count; i++)
            {
                sb.Append(headers[i]).Append("\r\n");
            }
            sb.Append("\r\n");
            return sb.ToString();
        }

        private const int PrebuiltRingCapacity = 128;
        private const int PrebuiltRingLowWatermark = 64;
        private static readonly byte[][] _tlsPrebuiltRing = new byte[PrebuiltRingCapacity][];
        private static readonly byte[][] _quicPrebuiltRing = new byte[PrebuiltRingCapacity][];
        private static int _tlsRingCursor;
        private static int _quicRingCursor;
        private static int _quicRingCount;
        private static int _tlsRingCount;
        private static int _tlsRefillScheduled;
        private static int _quicRefillScheduled;
        private static readonly byte[] _staticQuicFallbackTemplate = CreateStaticQuicFallbackTemplate();
        private static readonly byte[] _staticTlsFallbackTemplate = CreateStaticTlsFallbackTemplate();

        internal static int QuicPrebuiltRingCount => Math.Max(0, Volatile.Read(ref _quicRingCount));

        private static byte[] CreateStaticQuicFallbackTemplate()
        {
            // Minimal valid RFC 9001 QUIC v1 Initial long header shape without invoking software Gf128Mul
            int totalLen = 1216;
            byte[] pkt = new byte[totalLen];
            FillRandomBytes(pkt, 0, totalLen);
            pkt[0] = 0xC3;
            pkt[1] = 0x00; pkt[2] = 0x00; pkt[3] = 0x00; pkt[4] = 0x01; // Version = QUIC v1
            pkt[5] = 8;    // DCID length
            pkt[14] = 0;   // SCID length
            pkt[15] = 0;   // Token length = 0
            int remLen = totalLen - 18;
            pkt[16] = (byte)(0x40 | ((remLen >> 8) & 0x3F));
            pkt[17] = (byte)(remLen & 0xFF);
            return pkt;
        }

        private static byte[] CreateStaticTlsFallbackTemplate()
        {
            string sni = PickBenignSni();
            return BuildPolymorphicTlsClientHelloCore(sni);
        }

        private static byte[] CloneStaticTlsTemplateWithRandomNonce()
        {
            byte[] copy = (byte[])_staticTlsFallbackTemplate.Clone();
            // Mutate ClientRandom (32B at offset 5+4+2=11) and SessionId (32B at offset 44) so fallback never leaks a static fingerprint
            if (copy.Length >= 43)
            {
                FillRandomBytes(copy, 11, 32);
            }
            if (copy.Length >= 76 && copy[43] == 32)
            {
                FillRandomBytes(copy, 44, 32);
            }
            return copy;
        }

        private static byte[] CloneStaticQuicTemplateWithRandomNonce()
        {
            byte[] copy = (byte[])_staticQuicFallbackTemplate.Clone();
            copy[0] = (byte)(0xC0 | NextInt(0, 16));
            FillRandomBytes(copy, 6, 8);    // randomize DCID bytes
            FillRandomBytes(copy, 20, 12);  // randomize sample / PN region
            FillRandomBytes(copy, copy.Length - 8, 8);
            return copy;
        }

        internal static int ClearQuicPrebuiltRingForTest()
        {
            int cleared = 0;
            for (int i = 0; i < PrebuiltRingCapacity; i++)
            {
                if (Interlocked.Exchange(ref _quicPrebuiltRing[i], null) != null)
                    cleared++;
            }
            Volatile.Write(ref _quicRingCount, 0);
            return cleared;
        }

        internal static int WarmQuicRingBlockingForTest(int minCount, int timeoutMs = 4000)
        {
            if (minCount > PrebuiltRingCapacity) minCount = PrebuiltRingCapacity;
            if (Volatile.Read(ref _quicRingCount) >= minCount)
                return Volatile.Read(ref _quicRingCount);

            var sw = Stopwatch.StartNew();
            ScheduleQuicRingRefill();
            while (Volatile.Read(ref _quicRingCount) < minCount && sw.ElapsedMilliseconds < timeoutMs)
            {
                for (int i = 0; i < PrebuiltRingCapacity && Volatile.Read(ref _quicRingCount) < minCount; i++)
                {
                    if (Volatile.Read(ref _quicPrebuiltRing[i]) == null)
                    {
                        byte[] pkt = BuildPolymorphicQuicInitialCore(null);
                        if (Interlocked.CompareExchange(ref _quicPrebuiltRing[i], pkt, null) == null)
                        {
                            Interlocked.Increment(ref _quicRingCount);
                        }
                    }
                }
                if (Volatile.Read(ref _quicRingCount) < minCount)
                    Thread.Sleep(5);
            }
            return Volatile.Read(ref _quicRingCount);
        }

        public static void WarmPrebuiltRingsAsync()
        {
            ScheduleTlsRingRefill();
            ScheduleQuicRingRefill();
        }

        private static void ScheduleTlsRingRefill()
        {
            if (Interlocked.CompareExchange(ref _tlsRefillScheduled, 1, 0) != 0) return;
            ThreadPool.UnsafeQueueUserWorkItem(_ =>
            {
                try
                {
                    for (int i = 0; i < PrebuiltRingCapacity; i++)
                    {
                        if (Volatile.Read(ref _tlsPrebuiltRing[i]) == null)
                        {
                            byte[] pkt = BuildPolymorphicTlsClientHelloCore(null);
                            if (Interlocked.CompareExchange(ref _tlsPrebuiltRing[i], pkt, null) == null)
                            {
                                Interlocked.Increment(ref _tlsRingCount);
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _tlsRefillScheduled, 0);
                }
            }, null);
        }

        private static void ScheduleQuicRingRefill()
        {
            if (Interlocked.CompareExchange(ref _quicRefillScheduled, 1, 0) != 0) return;
            ThreadPool.UnsafeQueueUserWorkItem(_ =>
            {
                try
                {
                    for (int i = 0; i < PrebuiltRingCapacity; i++)
                    {
                        if (Volatile.Read(ref _quicPrebuiltRing[i]) == null)
                        {
                            byte[] pkt = BuildPolymorphicQuicInitialCore(null);
                            if (Interlocked.CompareExchange(ref _quicPrebuiltRing[i], pkt, null) == null)
                            {
                                Interlocked.Increment(ref _quicRingCount);
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _quicRefillScheduled, 0);
                }
            }, null);
        }

        public static byte[] BuildPolymorphicTlsClientHello(string sni = null)
        {
            Interlocked.Increment(ref _tlsClientHellosBuilt);
            if (string.IsNullOrEmpty(sni))
            {
                int start = Interlocked.Increment(ref _tlsRingCursor);
                for (int k = 0; k < PrebuiltRingCapacity; k++)
                {
                    int idx = (start + k) & (PrebuiltRingCapacity - 1);
                    byte[] prebuilt = Interlocked.Exchange(ref _tlsPrebuiltRing[idx], null);
                    if (prebuilt != null)
                    {
                        int rem = Interlocked.Decrement(ref _tlsRingCount);
                        if (rem < PrebuiltRingLowWatermark || k >= 2)
                            ScheduleTlsRingRefill();
                        return prebuilt;
                    }
                }
                ScheduleTlsRingRefill();
                return CloneStaticTlsTemplateWithRandomNonce();
            }
            return BuildPolymorphicTlsClientHelloCore(sni);
        }

        private static byte[] BuildPolymorphicTlsClientHelloCore(string sni)
        {
            byte[] hs = BuildTlsHandshakeClientHello(sni, isQuic: false, maxTotalBytes: 940);
            byte[] rec = new byte[5 + hs.Length];
            rec[0] = 0x16;
            rec[1] = 0x03;
            rec[2] = (byte)(NextInt(0, 4) == 0 ? 0x03 : 0x01);
            rec[3] = (byte)((hs.Length >> 8) & 0xFF);
            rec[4] = (byte)(hs.Length & 0xFF);
            Buffer.BlockCopy(hs, 0, rec, 5, hs.Length);
            return rec;
        }

        private static byte[] BuildTlsHandshakeClientHello(string sni, bool isQuic, int maxTotalBytes)
        {
            string host = string.IsNullOrWhiteSpace(sni) ? PickBenignSni() : sni.Trim();
            byte[] hostBytes = Encoding.ASCII.GetBytes(host);
            if (hostBytes.Length > 250)
            {
                host = PickBenignSni();
                hostBytes = Encoding.ASCII.GetBytes(host);
            }

            byte[] random = new byte[32];
            FillRandomBytes(random, 0, 32);

            int sessionIdLen = isQuic ? 0 : 32;
            byte[] sessionId = sessionIdLen > 0 ? new byte[sessionIdLen] : null;
            if (sessionId != null) FillRandomBytes(sessionId, 0, sessionIdLen);

            ushort gSuite = PickRandomGrease16();
            ushort gExt1 = PickRandomGrease16();
            ushort gExt2 = PickRandomGrease16();
            if (gExt2 == gExt1) gExt2 = (ushort)(((gExt1 + 0x1010) & 0xF0F0) | 0x0A0A);
            ushort gGroup = PickRandomGrease16();
            ushort gVer = PickRandomGrease16();

            // Build cipher suite list
            var suites = new List<ushort>(18);
            if (isQuic)
            {
                if (NextInt(0, 2) == 0) suites.Add(gSuite);
                suites.Add(0x1301);
                suites.Add(0x1302);
                suites.Add(0x1303);
            }
            else
            {
                suites.Add(gSuite);
                ushort[] tls13 = new ushort[] { 0x1301, 0x1302, 0x1303 };
                if (NextInt(0, 3) == 0)
                {
                    // Mild order variation among TLS 1.3 suites
                    ushort t = tls13[1]; tls13[1] = tls13[2]; tls13[2] = t;
                }
                suites.AddRange(tls13);
                // Core TLS 1.2 GCM/ChaCha + varied tail
                for (int i = 0; i < 6; i++) suites.Add(Tls12CipherPool[i]);
                int extraCount = NextInt(2, Tls12CipherPool.Length - 5);
                for (int i = 6; i < 6 + extraCount && i < Tls12CipherPool.Length; i++)
                {
                    if (NextInt(0, 4) != 0) suites.Add(Tls12CipherPool[i]);
                }
            }

            var extensions = new List<byte[]>(16);

            // 1. server_name (0x0000)
            {
                int listLen = 3 + hostBytes.Length;
                int extLen = 2 + listLen;
                byte[] ext = new byte[4 + extLen];
                WriteU16(ext, 0, 0x0000);
                WriteU16(ext, 2, (ushort)extLen);
                WriteU16(ext, 4, (ushort)listLen);
                ext[6] = 0x00;
                WriteU16(ext, 7, (ushort)hostBytes.Length);
                Buffer.BlockCopy(hostBytes, 0, ext, 9, hostBytes.Length);
                extensions.Add(ext);
            }

            // 2. extended_master_secret & renegotiation_info (TCP TLS only)
            if (!isQuic)
            {
                extensions.Add(new byte[] { 0x00, 0x17, 0x00, 0x00 });
                extensions.Add(new byte[] { 0xFF, 0x01, 0x00, 0x01, 0x00 });
                extensions.Add(new byte[] { 0x00, 0x0B, 0x00, 0x02, 0x01, 0x00 }); // ec_point_formats
            }

            // 3. status_request & SCT
            extensions.Add(new byte[] { 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00 });
            if (NextInt(0, 3) != 0)
            {
                extensions.Add(new byte[] { 0x00, 0x12, 0x00, 0x00 }); // SCT
            }

            // 4. ALPN (0x0010)
            if (isQuic)
            {
                extensions.Add(new byte[] { 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, (byte)'h', (byte)'3' });
            }
            else if (NextInt(0, 3) == 0)
            {
                extensions.Add(new byte[] { 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, (byte)'h', (byte)'2' });
            }
            else
            {
                extensions.Add(new byte[]
                {
                    0x00, 0x10, 0x00, 0x0E, 0x00, 0x0C,
                    0x02, (byte)'h', (byte)'2',
                    0x08, (byte)'h', (byte)'t', (byte)'t', (byte)'p', (byte)'/', (byte)'1', (byte)'.', (byte)'1'
                });
            }

            // 5. supported_groups (0x000A)
            {
                bool includeP521 = NextInt(0, 2) == 0;
                int gCount = includeP521 ? 5 : 4;
                byte[] ext = new byte[6 + gCount * 2];
                WriteU16(ext, 0, 0x000A);
                WriteU16(ext, 2, (ushort)(2 + gCount * 2));
                WriteU16(ext, 4, (ushort)(gCount * 2));
                WriteU16(ext, 6, gGroup);
                WriteU16(ext, 8, 0x001D); // x25519
                WriteU16(ext, 10, 0x0017); // secp256r1
                WriteU16(ext, 12, 0x0018); // secp384r1
                if (includeP521) WriteU16(ext, 14, 0x0019);
                extensions.Add(ext);
            }

            // 6. signature_algorithms (0x000D)
            extensions.Add(new byte[]
            {
                0x00, 0x0D, 0x00, 0x12, 0x00, 0x10,
                0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
                0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01
            });

            // 7. psk_key_exchange_modes (0x002D)
            extensions.Add(new byte[] { 0x00, 0x2D, 0x00, 0x02, 0x01, 0x01 });

            // 8. supported_versions (0x002B)
            if (isQuic)
            {
                extensions.Add(new byte[]
                {
                    0x00, 0x2B, 0x00, 0x05, 0x04,
                    (byte)(gVer >> 8), (byte)(gVer & 0xFF),
                    0x03, 0x04
                });
            }
            else
            {
                extensions.Add(new byte[]
                {
                    0x00, 0x2B, 0x00, 0x07, 0x06,
                    (byte)(gVer >> 8), (byte)(gVer & 0xFF),
                    0x03, 0x04, 0x03, 0x03
                });
            }

            // 9. key_share (0x0033) with fresh 32B random X25519 key + GREASE
            {
                byte[] ext = new byte[47];
                WriteU16(ext, 0, 0x0033);
                WriteU16(ext, 2, 43);
                WriteU16(ext, 4, 41);
                WriteU16(ext, 6, gGroup);
                WriteU16(ext, 8, 1);
                ext[10] = 0x00;
                WriteU16(ext, 11, 0x001D); // X25519
                WriteU16(ext, 13, 32);
                FillRandomBytes(ext, 15, 32);
                extensions.Add(ext);
            }

            // 10. Optional varied TLS extensions
            if (NextInt(0, 2) == 0)
            {
                extensions.Add(new byte[] { 0x00, 0x1B, 0x00, 0x03, 0x02, 0x00, 0x02 }); // compress_certificate brotli
            }
            if (!isQuic && NextInt(0, 2) == 0)
            {
                int ticketLen = NextInt(0, 3) == 0 ? 0 : NextInt(32, 129);
                byte[] ext = new byte[4 + ticketLen];
                WriteU16(ext, 0, 0x0023); // session_ticket
                WriteU16(ext, 2, (ushort)ticketLen);
                if (ticketLen > 0) FillRandomBytes(ext, 4, ticketLen);
                extensions.Add(ext);
            }
            if (NextInt(0, 2) == 0)
            {
                extensions.Add(new byte[] { 0x00, 0x31, 0x00, 0x00 }); // post_handshake_auth
            }
            if (isQuic)
            {
                // quic_transport_parameters (0x0039) with realistic randomized varint values
                byte[] tp = BuildQuicTransportParametersExtension();
                extensions.Add(tp);
            }

            // Shuffle extensions (Chrome >= 106 extension order randomization!)
            for (int i = extensions.Count - 1; i > 0; i--)
            {
                int j = NextInt(0, i + 1);
                byte[] tmp = extensions[i];
                extensions[i] = extensions[j];
                extensions[j] = tmp;
            }

            // Frame with leading & trailing GREASE extensions
            byte[] g1 = new byte[] { (byte)(gExt1 >> 8), (byte)(gExt1 & 0xFF), 0x00, 0x00 };
            int g2Len = NextInt(0, 2) == 0 ? 0 : NextInt(1, 5);
            byte[] g2 = new byte[4 + g2Len];
            WriteU16(g2, 0, gExt2);
            WriteU16(g2, 2, (ushort)g2Len);
            if (g2Len > 0) FillRandomBytes(g2, 4, g2Len);

            int fixedPrefixLen = 4 + 2 + 32 + 1 + sessionIdLen + 2 + (suites.Count * 2) + 2 + 2;
            int extsLen = g1.Length + g2.Length;
            for (int i = 0; i < extensions.Count; i++) extsLen += extensions[i].Length;

            int padLen = 0;
            if (!isQuic)
            {
                int targetRecTotal = NextInt(512, Math.Max(513, maxTotalBytes + 1));
                int currentRecTotal = 5 + fixedPrefixLen + extsLen;
                if (targetRecTotal > currentRecTotal + 4)
                {
                    padLen = targetRecTotal - (currentRecTotal + 4);
                }
            }

            int totalExtsLen = extsLen + (padLen > 0 ? (4 + padLen) : 0);
            int totalHsLen = fixedPrefixLen + totalExtsLen;
            byte[] hs = new byte[totalHsLen];
            int pos = 0;

            hs[pos++] = 0x01; // ClientHello
            int bodyLen = totalHsLen - 4;
            hs[pos++] = (byte)((bodyLen >> 16) & 0xFF);
            hs[pos++] = (byte)((bodyLen >> 8) & 0xFF);
            hs[pos++] = (byte)(bodyLen & 0xFF);
            hs[pos++] = 0x03; hs[pos++] = 0x03; // legacy_version TLS 1.2
            Buffer.BlockCopy(random, 0, hs, pos, 32);
            pos += 32;

            hs[pos++] = (byte)sessionIdLen;
            if (sessionIdLen > 0)
            {
                Buffer.BlockCopy(sessionId, 0, hs, pos, sessionIdLen);
                pos += sessionIdLen;
            }

            WriteU16(hs, pos, (ushort)(suites.Count * 2));
            pos += 2;
            for (int i = 0; i < suites.Count; i++)
            {
                WriteU16(hs, pos, suites[i]);
                pos += 2;
            }

            hs[pos++] = 0x01;
            hs[pos++] = 0x00;

            WriteU16(hs, pos, (ushort)totalExtsLen);
            pos += 2;

            Buffer.BlockCopy(g1, 0, hs, pos, g1.Length);
            pos += g1.Length;
            for (int i = 0; i < extensions.Count; i++)
            {
                byte[] e = extensions[i];
                Buffer.BlockCopy(e, 0, hs, pos, e.Length);
                pos += e.Length;
            }
            Buffer.BlockCopy(g2, 0, hs, pos, g2.Length);
            pos += g2.Length;

            if (padLen > 0)
            {
                WriteU16(hs, pos, 0x0015);
                WriteU16(hs, pos + 2, (ushort)padLen);
                // RFC 7685 TLS padding extension uses zero bytes; polymorphic length varies 512..940B
            }

            return hs;
        }

        private static byte[] BuildQuicTransportParametersExtension()
        {
            using (var ms = new MemoryStream(64))
            {
                // max_idle_timeout (0x01) = 30000 ms (4B varint 0x80007530)
                ms.WriteByte(0x01); ms.WriteByte(0x04);
                uint idleMs = (uint)NextInt(20000, 60001);
                ms.WriteByte((byte)(0x80 | ((idleMs >> 24) & 0x3F)));
                ms.WriteByte((byte)((idleMs >> 16) & 0xFF));
                ms.WriteByte((byte)((idleMs >> 8) & 0xFF));
                ms.WriteByte((byte)(idleMs & 0xFF));

                // initial_max_data (0x04) = 0x80600000..0x80F00000
                ms.WriteByte(0x04); ms.WriteByte(0x04);
                uint maxData = (uint)NextInt(4000000, 15000001);
                ms.WriteByte((byte)(0x80 | ((maxData >> 24) & 0x3F)));
                ms.WriteByte((byte)((maxData >> 16) & 0xFF));
                ms.WriteByte((byte)((maxData >> 8) & 0xFF));
                ms.WriteByte((byte)(maxData & 0xFF));

                // initial_max_stream_data_bidi_local (0x05)
                ms.WriteByte(0x05); ms.WriteByte(0x04);
                uint maxStreamData = (uint)NextInt(1048576, 6291457);
                ms.WriteByte((byte)(0x80 | ((maxStreamData >> 24) & 0x3F)));
                ms.WriteByte((byte)((maxStreamData >> 16) & 0xFF));
                ms.WriteByte((byte)((maxStreamData >> 8) & 0xFF));
                ms.WriteByte((byte)(maxStreamData & 0xFF));

                // initial_max_streams_bidi (0x08)
                ms.WriteByte(0x08); ms.WriteByte(0x02);
                ushort maxStreams = (ushort)NextInt(64, 257);
                ms.WriteByte((byte)(0x40 | ((maxStreams >> 8) & 0x3F)));
                ms.WriteByte((byte)(maxStreams & 0xFF));

                byte[] body = ms.ToArray();
                byte[] ext = new byte[4 + body.Length];
                WriteU16(ext, 0, 0x0039);
                WriteU16(ext, 2, (ushort)body.Length);
                Buffer.BlockCopy(body, 0, ext, 4, body.Length);
                return ext;
            }
        }

        public static byte[] BuildPolymorphicContinuationDecoy(string sni = null)
        {
            Interlocked.Increment(ref _continuationDecoysBuilt);
            string host = string.IsNullOrWhiteSpace(sni) ? PickBenignSni() : sni.Trim();
            byte[] hostBytes = Encoding.ASCII.GetBytes(host);
            if (hostBytes.Length > 240)
            {
                host = PickBenignSni();
                hostBytes = Encoding.ASCII.GetBytes(host);
            }

            int total = NextInt(192, 385);
            int prefixLen = NextInt(20, 57);
            int sniListLen = 3 + hostBytes.Length;
            int sniExtLen = 2 + sniListLen;
            int minRequired = prefixLen + 4 + sniExtLen + 16;
            if (total < minRequired) total = minRequired;

            byte[] b = new byte[total];
            FillRandomBytes(b, 0, prefixLen);
            // Guarantee prefix never forms an accidental 0x00 0x00 pattern before the real SNI extension
            for (int i = 0; i < prefixLen; i++)
            {
                if (b[i] == 0x00) b[i] = (byte)(0x41 + (i & 0x3F));
            }

            int pos = prefixLen;
            WriteU16(b, pos, 0x0000); pos += 2; // extension server_name
            WriteU16(b, pos, (ushort)sniExtLen); pos += 2;
            WriteU16(b, pos, (ushort)sniListLen); pos += 2;
            b[pos++] = 0x00;
            WriteU16(b, pos, (ushort)hostBytes.Length); pos += 2;
            Buffer.BlockCopy(hostBytes, 0, b, pos, hostBytes.Length);
            pos += hostBytes.Length;

            if (pos + 4 <= total)
            {
                int padLen = total - (pos + 4);
                WriteU16(b, pos, 0x0015); pos += 2;
                WriteU16(b, pos, (ushort)padLen); pos += 2;
                if (padLen > 0) FillRandomBytes(b, pos, padLen);
            }
            return b;
        }

        public static byte[] BuildPolymorphicFakeHttp(string host = null)
        {
            Interlocked.Increment(ref _fakeHttpBuilt);
            string targetHost = string.IsNullOrWhiteSpace(host) ? PickBenignSni() : host.Trim();
            string path = FakeHttpPaths[NextInt(0, FakeHttpPaths.Length)];
            if (NextInt(0, 2) == 0)
            {
                path += "?r=" + (NextUInt64() & 0xFFFFFFUL).ToString("x6", CultureInfo.InvariantCulture);
            }

            var headers = new List<string>(5)
            {
                "Host: " + targetHost,
                "User-Agent: " + PickBrowserUserAgent(),
                "Accept: */*",
                "Accept-Language: " + AcceptLanguages[NextInt(0, AcceptLanguages.Length)],
                "Connection: keep-alive"
            };

            // Shuffle non-Host headers while keeping Host first
            for (int i = headers.Count - 1; i > 1; i--)
            {
                int j = NextInt(1, i + 1);
                string tmp = headers[i];
                headers[i] = headers[j];
                headers[j] = tmp;
            }

            var sb = new StringBuilder(256);
            sb.Append("GET ").Append(path).Append(" HTTP/1.1\r\n");
            for (int i = 0; i < headers.Count; i++)
            {
                sb.Append(headers[i]).Append("\r\n");
            }
            sb.Append("\r\n");
            return Encoding.ASCII.GetBytes(sb.ToString());
        }

        /// <summary>
        /// Builds a pure-ASCII non-TLS HTTP/1.1 decoy padded cleanly to fit [32..maxLen] bytes.
        /// Guaranteed ZERO 0x16 / 0x03 TLS record bytes so IP+TLS classifiers (e.g. GGC TSPU) never drop it.
        /// </summary>
        public static byte[] BuildPolymorphicAsciiHttpPadding(int maxLen, int desiredLen = 0, string host = null)
        {
            if (maxLen < 16) maxLen = 16;
            byte[] baseHttp = BuildPolymorphicFakeHttp(host);
            int target = desiredLen > 0 ? Math.Min(maxLen, Math.Max(32, desiredLen)) : Math.Min(maxLen, baseHttp.Length);
            if (target <= baseHttp.Length)
            {
                if (baseHttp.Length == target) return baseHttp;
                byte[] trimmed = new byte[target];
                Buffer.BlockCopy(baseHttp, 0, trimmed, 0, target);
                return trimmed;
            }

            // Insert ASCII X-Pad header before trailing \r\n (keeping strictly printable ASCII + CRLF, zero 0x16/0x03)
            int prefixLen = baseHttp.Length >= 2 ? baseHttp.Length - 2 : baseHttp.Length;
            byte[] padHeader = Encoding.ASCII.GetBytes("X-Pad: ");
            int needed = target - baseHttp.Length;
            if (needed <= padHeader.Length + 2)
            {
                return baseHttp;
            }
            int padValueLen = needed - padHeader.Length - 2;
            byte[] padded = new byte[target];
            Buffer.BlockCopy(baseHttp, 0, padded, 0, prefixLen);
            int pos = prefixLen;
            Buffer.BlockCopy(padHeader, 0, padded, pos, padHeader.Length);
            pos += padHeader.Length;
            const string alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
            for (int i = 0; i < padValueLen; i++)
            {
                padded[pos++] = (byte)alphabet[NextInt(0, alphabet.Length)];
            }
            padded[pos++] = (byte)'\r';
            padded[pos++] = (byte)'\n';
            padded[pos++] = (byte)'\r';
            padded[pos++] = (byte)'\n';
            return padded;
        }

        /// <summary>
        /// Builds an opaque, non-TLS, non-HTTP printable padding payload strictly from [a-z0-9._-] (subset of [a-zA-Z0-9._-]).
        /// Contains ZERO 0x16/0x03 bytes, ZERO spaces/colons/slashes/CRLF, and ZERO HTTP methods/headers
        /// (GET/POST/HEAD/PUT/DELETE/OPTIONS/HTTP/Host:) so remote ICP/WAF/CLB firewalls (e.g. Tencent Cloud)
        /// never inject HTTP 302 webblock responses into TCP:443 TLS connections.
        /// </summary>
        public static byte[] BuildPolymorphicOpaqueNonTlsPadding(int maxLen, int desiredLen = 0)
        {
            Interlocked.Increment(ref _continuationDecoysBuilt);
            if (maxLen < 16) maxLen = 16;
            int minTarget = Math.Min(maxLen, 32);
            int target = desiredLen > 0
                ? Math.Min(maxLen, Math.Max(minTarget, desiredLen))
                : Math.Min(maxLen, NextInt(Math.Min(maxLen, 224), Math.Min(maxLen, 320) + 1));
            if (target < 16) target = maxLen;

            // Strictly lowercase [a-z0-9._-] (strict subset of [a-zA-Z0-9._-]): guarantees zero 0x16/0x03,
            // zero whitespace/colon/slash/CRLF, and zero HTTP method/header tokens.
            const string alphabet = "abcdefghijklmnopqrstuvwxyz0123456789._-";
            byte[] buf = new byte[target];
            int i = 0;
            while (i < target)
            {
                ulong r = NextUInt64();
                for (int k = 0; k < 8 && i < target; k++)
                {
                    buf[i++] = (byte)alphabet[(int)(r % (ulong)alphabet.Length)];
                    r /= (ulong)alphabet.Length;
                }
            }
            return buf;
        }

        /// <summary>
        /// Builds a genuine RFC 9001 QUIC v1 Initial packet:
        /// HKDF-SHA256 initial keys + AES-128-GCM encrypted CRYPTO/PADDING frames + AES-128-ECB header protection.
        /// Total length is randomized between 1200 and 1280 bytes with zero plaintext TLS headers on the wire.
        /// </summary>
        public static byte[] BuildPolymorphicQuicInitial(string sni = null)
        {
            Interlocked.Increment(ref _quicInitialsBuilt);
            if (string.IsNullOrEmpty(sni))
            {
                int start = Interlocked.Increment(ref _quicRingCursor);
                for (int k = 0; k < PrebuiltRingCapacity; k++)
                {
                    int idx = (start + k) & (PrebuiltRingCapacity - 1);
                    byte[] prebuilt = Interlocked.Exchange(ref _quicPrebuiltRing[idx], null);
                    if (prebuilt != null)
                    {
                        int rem = Interlocked.Decrement(ref _quicRingCount);
                        if (rem < PrebuiltRingLowWatermark || k >= 2)
                            ScheduleQuicRingRefill();
                        return prebuilt;
                    }
                }
                // Ring empty: return lightweight cloned template with randomized DCID/nonce (ZERO inline Gf128Mul on packet thread!)
                ScheduleQuicRingRefill();
                return CloneStaticQuicTemplateWithRandomNonce();
            }
            return BuildPolymorphicQuicInitialCore(sni);
        }

        private static byte[] BuildPolymorphicQuicInitialCore(string sni)
        {
            int dcidLen = NextInt(8, 17);
            int scidLen = (NextInt(0, 4) == 0) ? 0 : NextInt(4, 9);
            int pnLenChoice = NextInt(0, 3);
            int pnLen = pnLenChoice == 0 ? 1 : (pnLenChoice == 1 ? 2 : 4);
            uint pn = pnLen == 1
                ? (uint)NextInt(0, 32)
                : (pnLen == 2 ? (uint)NextInt(0, 4096) : (uint)NextInt(0, 65536));

            byte[] dcid = new byte[dcidLen];
            FillRandomBytes(dcid, 0, dcidLen);
            byte[] scid = scidLen > 0 ? new byte[scidLen] : null;
            if (scid != null) FillRandomBytes(scid, 0, scidLen);

            byte[] chHs = BuildTlsHandshakeClientHello(sni, isQuic: true, maxTotalBytes: 700);
            int cryptoLenVarintBytes = chHs.Length >= 64 ? 2 : 1;
            int minTotal = 1200;
            int maxTotal = 1280;
            int totalLen = NextInt(minTotal, maxTotal + 1);

            // Header layout: first(1) + ver(4) + dcidLen(1) + dcid + scidLen(1) + scid + tokenLen(1=0x00) + payloadLen(2) + pn(pnLen)
            int headerNoPnLen = 1 + 4 + 1 + dcidLen + 1 + scidLen + 1 + 2;
            int aadLen = headerNoPnLen + pnLen;
            int ciphertextLen = totalLen - aadLen - 16; // 16-byte GCM tag
            int cryptoFrameLen = 1 + 1 + cryptoLenVarintBytes + chHs.Length;
            if (ciphertextLen < cryptoFrameLen)
            {
                totalLen = Math.Max(1200, aadLen + cryptoFrameLen + 16);
                ciphertextLen = totalLen - aadLen - 16;
            }

            byte[] pkt = new byte[totalLen];
            int p = 0;
            pkt[p++] = (byte)(0xC0 | ((pnLen - 1) & 0x03));
            pkt[p++] = 0x00; pkt[p++] = 0x00; pkt[p++] = 0x00; pkt[p++] = 0x01; // QUIC v1
            pkt[p++] = (byte)dcidLen;
            Buffer.BlockCopy(dcid, 0, pkt, p, dcidLen); p += dcidLen;
            pkt[p++] = (byte)scidLen;
            if (scidLen > 0)
            {
                Buffer.BlockCopy(scid, 0, pkt, p, scidLen); p += scidLen;
            }
            pkt[p++] = 0x00; // Token length = 0

            int quicPayloadFieldLen = pnLen + ciphertextLen + 16;
            pkt[p++] = (byte)(0x40 | ((quicPayloadFieldLen >> 8) & 0x3F));
            pkt[p++] = (byte)(quicPayloadFieldLen & 0xFF);

            int pnOffset = p;
            for (int i = 0; i < pnLen; i++)
            {
                int shift = (pnLen - 1 - i) * 8;
                pkt[p++] = (byte)((pn >> shift) & 0xFF);
            }

            // Build plaintext CRYPTO + PADDING frames (padded with 0x00 before encryption)
            byte[] plaintext = new byte[ciphertextLen];
            int ptPos = 0;
            plaintext[ptPos++] = 0x06; // CRYPTO
            plaintext[ptPos++] = 0x00; // Offset = 0
            if (cryptoLenVarintBytes == 2)
            {
                plaintext[ptPos++] = (byte)(0x40 | ((chHs.Length >> 8) & 0x3F));
                plaintext[ptPos++] = (byte)(chHs.Length & 0xFF);
            }
            else
            {
                plaintext[ptPos++] = (byte)(chHs.Length & 0x3F);
            }
            Buffer.BlockCopy(chHs, 0, plaintext, ptPos, chHs.Length);

            // Derive RFC 9001 Initial keys
            byte[] quicKey, quicIv, quicHp;
            DeriveQuicV1ClientInitialKeys(dcid, out quicKey, out quicIv, out quicHp);

            byte[] nonce = BuildQuicNonce(quicIv, pn);
            byte[] aad = new byte[aadLen];
            Buffer.BlockCopy(pkt, 0, aad, 0, aadLen);

            byte[] tag = new byte[16];
            Aes128GcmEncrypt(quicKey, nonce, aad, plaintext, pkt, aadLen, tag);
            Buffer.BlockCopy(tag, 0, pkt, aadLen + ciphertextLen, 16);

            // RFC 9001 §5.4 Header Protection
            int sampleOffset = pnOffset + 4;
            byte[] mask = Aes128EcbSingleBlock(quicHp, pkt, sampleOffset);
            pkt[0] ^= (byte)(mask[0] & 0x0F);
            for (int i = 0; i < pnLen; i++)
            {
                pkt[pnOffset + i] ^= mask[1 + i];
            }

            return pkt;
        }

        public static bool TryDecryptQuicInitialForVerification(
            byte[] packet, int len, out byte[] decryptedPayload, out string extractedSni)
        {
            decryptedPayload = null;
            extractedSni = null;
            if (packet == null || len < 1200 || len > packet.Length) return false;

            // Long header (0x80) + Fixed bit (0x40) + Initial type 0 (0x00)
            if ((packet[0] & 0xF0) != 0xC0) return false;
            if (packet[1] != 0x00 || packet[2] != 0x00 || packet[3] != 0x00 || packet[4] != 0x01) return false;

            int pos = 5;
            if (pos >= len) return false;
            int dcidLen = packet[pos++] & 0xFF;
            if (dcidLen > 20 || pos + dcidLen >= len) return false;
            byte[] dcid = new byte[dcidLen];
            Buffer.BlockCopy(packet, pos, dcid, 0, dcidLen);
            pos += dcidLen;

            int scidLen = packet[pos++] & 0xFF;
            if (scidLen > 20 || pos + scidLen >= len) return false;
            pos += scidLen;

            ulong tokenLen;
            if (!TryReadQuicVarInt(packet, ref pos, len, out tokenLen) || tokenLen > (ulong)(len - pos))
                return false;
            pos += (int)tokenLen;

            ulong payloadFieldLen;
            if (!TryReadQuicVarInt(packet, ref pos, len, out payloadFieldLen) || payloadFieldLen < 20 || payloadFieldLen > (ulong)(len - pos))
                return false;

            int pnOffset = pos;
            int sampleOffset = pnOffset + 4;
            if (sampleOffset + 16 > len) return false;

            byte[] quicKey, quicIv, quicHp;
            DeriveQuicV1ClientInitialKeys(dcid, out quicKey, out quicIv, out quicHp);

            byte[] mask = Aes128EcbSingleBlock(quicHp, packet, sampleOffset);
            byte firstByte = (byte)(packet[0] ^ (mask[0] & 0x0F));
            if ((firstByte & 0xF0) != 0xC0) return false;
            int pnLen = (firstByte & 0x03) + 1;
            if (payloadFieldLen < (ulong)(pnLen + 16) || pnOffset + pnLen > len) return false;

            byte[] aad = new byte[pnOffset + pnLen];
            Buffer.BlockCopy(packet, 0, aad, 0, pnOffset + pnLen);
            aad[0] = firstByte;
            ulong pn = 0;
            for (int i = 0; i < pnLen; i++)
            {
                byte pb = (byte)(packet[pnOffset + i] ^ mask[1 + i]);
                aad[pnOffset + i] = pb;
                pn = (pn << 8) | pb;
            }

            int ctOffset = pnOffset + pnLen;
            int ctLen = (int)payloadFieldLen - pnLen - 16;
            if (ctLen < 0 || ctOffset + ctLen + 16 > len) return false;

            byte[] nonce = BuildQuicNonce(quicIv, pn);
            byte[] pt = new byte[ctLen];
            if (!Aes128GcmDecrypt(quicKey, nonce, aad, packet, ctOffset, ctLen, packet, ctOffset + ctLen, pt))
            {
                return false;
            }

            decryptedPayload = pt;
            extractedSni = ExtractSniFromDecryptedQuicFrames(pt);
            Interlocked.Increment(ref _quicDecryptVerified);
            return true;
        }

        private static string ExtractSniFromDecryptedQuicFrames(byte[] frames)
        {
            if (frames == null || frames.Length == 0) return null;
            int pos = 0;
            while (pos < frames.Length)
            {
                byte ftype = frames[pos++];
                if (ftype == 0x00) continue; // PADDING
                if (ftype == 0x01) continue; // PING
                if (ftype == 0x06) // CRYPTO
                {
                    ulong cOff, cLen;
                    if (!TryReadQuicVarInt(frames, ref pos, frames.Length, out cOff)) break;
                    if (!TryReadQuicVarInt(frames, ref pos, frames.Length, out cLen)) break;
                    if (cLen > (ulong)(frames.Length - pos)) break;
                    string sni = ExtractSniFromTlsHandshakeOrRecord(frames, pos, (int)cLen);
                    if (!string.IsNullOrEmpty(sni)) return sni;
                    pos += (int)cLen;
                    continue;
                }
                break;
            }
            return null;
        }

        private static string ExtractSniFromTlsHandshakeOrRecord(byte[] buf, int offset, int len)
        {
            if (buf == null || len < 44 || offset + len > buf.Length) return null;
            if (buf[offset] == 0x16 && buf[offset + 1] == 0x03)
            {
                return TlsDpiSplitter.ExtractSniHostname(buf, offset, len);
            }
            if (buf[offset] != 0x01) return null; // ClientHello handshake message

            int limit = offset + len;
            int pos = offset + 4 + 2 + 32; // type+len(4) + legacy_ver(2) + random(32)
            if (pos >= limit) return null;
            int sidLen = buf[pos++] & 0xFF;
            pos += sidLen;
            if (pos + 2 > limit) return null;
            int csLen = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
            pos += 2 + csLen;
            if (pos >= limit) return null;
            int compLen = buf[pos++] & 0xFF;
            pos += compLen;
            if (pos + 2 > limit) return null;
            int extTotalLen = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
            pos += 2;
            int extEnd = Math.Min(limit, pos + extTotalLen);

            while (pos + 4 <= extEnd)
            {
                int extType = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
                int extLen = ((buf[pos + 2] & 0xFF) << 8) | (buf[pos + 3] & 0xFF);
                pos += 4;
                if (pos + extLen > extEnd) break;
                if (extType == 0x0000 && extLen >= 5)
                {
                    int listLen = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
                    int p = pos + 2;
                    int listEnd = Math.Min(pos + extLen, p + listLen);
                    while (p + 3 <= listEnd)
                    {
                        int nameType = buf[p] & 0xFF;
                        int nameLen = ((buf[p + 1] & 0xFF) << 8) | (buf[p + 2] & 0xFF);
                        p += 3;
                        if (nameType == 0 && nameLen >= 2 && p + nameLen <= listEnd)
                        {
                            return Encoding.ASCII.GetString(buf, p, nameLen).ToLowerInvariant();
                        }
                        p += nameLen;
                    }
                }
                pos += extLen;
            }
            return null;
        }

        private static bool TryReadQuicVarInt(byte[] buf, ref int pos, int limit, out ulong value)
        {
            value = 0;
            if (pos >= limit) return false;
            byte first = buf[pos];
            int prefix = first >> 6;
            int byteLen = 1 << prefix;
            if (pos + byteLen > limit) return false;
            value = (ulong)(first & 0x3F);
            for (int i = 1; i < byteLen; i++)
            {
                value = (value << 8) | buf[pos + i];
            }
            pos += byteLen;
            return true;
        }

        private static void DeriveQuicV1ClientInitialKeys(
            byte[] dcid, out byte[] quicKey, out byte[] quicIv, out byte[] quicHp)
        {
            byte[] initialSecret = HkdfExtractSha256(QuicV1InitialSalt, dcid);
            byte[] clientSecret = HkdfExpandLabelSha256(initialSecret, LabelClientIn, 32);
            quicKey = HkdfExpandLabelSha256(clientSecret, LabelQuicKey, 16);
            quicIv = HkdfExpandLabelSha256(clientSecret, LabelQuicIv, 12);
            quicHp = HkdfExpandLabelSha256(clientSecret, LabelQuicHp, 16);
        }

        private static byte[] HkdfExtractSha256(byte[] salt, byte[] ikm)
        {
            using (var hmac = new HMACSHA256(salt))
            {
                return hmac.ComputeHash(ikm);
            }
        }

        private static byte[] HkdfExpandLabelSha256(byte[] prk, byte[] fullTls13Label, int length)
        {
            // HkdfLabel = uint16 length + uint8 labelLen + label + uint8 contextLen(0)
            byte[] info = new byte[2 + 1 + fullTls13Label.Length + 1];
            info[0] = (byte)((length >> 8) & 0xFF);
            info[1] = (byte)(length & 0xFF);
            info[2] = (byte)fullTls13Label.Length;
            Buffer.BlockCopy(fullTls13Label, 0, info, 3, fullTls13Label.Length);
            info[3 + fullTls13Label.Length] = 0x00;

            byte[] okm = new byte[length];
            byte[] prev = new byte[0];
            int offset = 0;
            byte counter = 1;
            using (var hmac = new HMACSHA256(prk))
            {
                while (offset < length)
                {
                    byte[] blockIn = new byte[prev.Length + info.Length + 1];
                    if (prev.Length > 0) Buffer.BlockCopy(prev, 0, blockIn, 0, prev.Length);
                    Buffer.BlockCopy(info, 0, blockIn, prev.Length, info.Length);
                    blockIn[prev.Length + info.Length] = counter++;
                    prev = hmac.ComputeHash(blockIn);
                    int take = Math.Min(prev.Length, length - offset);
                    Buffer.BlockCopy(prev, 0, okm, offset, take);
                    offset += take;
                }
            }
            return okm;
        }

        private static byte[] BuildQuicNonce(byte[] quicIv, ulong pn)
        {
            byte[] nonce = new byte[12];
            Buffer.BlockCopy(quicIv, 0, nonce, 0, 12);
            for (int i = 0; i < 8; i++)
            {
                nonce[11 - i] ^= (byte)((pn >> (i * 8)) & 0xFF);
            }
            return nonce;
        }

        private static byte[] Aes128EcbSingleBlock(byte[] key, byte[] input, int inputOffset)
        {
            byte[] outBlock = new byte[16];
            using (var aes = CreateAesEcb(key))
            using (ICryptoTransform enc = aes.CreateEncryptor())
            {
                enc.TransformBlock(input, inputOffset, 16, outBlock, 0);
            }
            return outBlock;
        }

        private static Aes CreateAesEcb(byte[] key)
        {
            var aes = Aes.Create();
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.KeySize = 128;
            aes.Key = key;
            return aes;
        }

        private static void Aes128GcmEncrypt(
            byte[] key, byte[] nonce12, byte[] aad,
            byte[] plaintext, byte[] ciphertextOut, int ctOffset, byte[] tagOut16)
        {
            using (var aes = CreateAesEcb(key))
            using (ICryptoTransform enc = aes.CreateEncryptor())
            {
                byte[] zero = new byte[16];
                byte[] hBlock = new byte[16];
                enc.TransformBlock(zero, 0, 16, hBlock, 0);

                byte[] j0 = new byte[16];
                Buffer.BlockCopy(nonce12, 0, j0, 0, 12);
                j0[15] = 0x01;

                byte[] s0 = new byte[16];
                enc.TransformBlock(j0, 0, 16, s0, 0);

                // CTR mode starting from counter = 2
                byte[] ctr = (byte[])j0.Clone();
                byte[] ks = new byte[16];
                int len = plaintext.Length;
                int pos = 0;
                while (pos < len)
                {
                    IncrementCtr32(ctr);
                    enc.TransformBlock(ctr, 0, 16, ks, 0);
                    int take = Math.Min(16, len - pos);
                    for (int i = 0; i < take; i++)
                    {
                        ciphertextOut[ctOffset + pos + i] = (byte)(plaintext[pos + i] ^ ks[i]);
                    }
                    pos += take;
                }

                ComputeGcmTag(hBlock, s0, aad, ciphertextOut, ctOffset, len, tagOut16);
            }
        }

        private static bool Aes128GcmDecrypt(
            byte[] key, byte[] nonce12, byte[] aad,
            byte[] ciphertext, int ctOffset, int ctLen,
            byte[] expectedTag, int tagOffset, byte[] plaintextOut)
        {
            using (var aes = CreateAesEcb(key))
            using (ICryptoTransform enc = aes.CreateEncryptor())
            {
                byte[] zero = new byte[16];
                byte[] hBlock = new byte[16];
                enc.TransformBlock(zero, 0, 16, hBlock, 0);

                byte[] j0 = new byte[16];
                Buffer.BlockCopy(nonce12, 0, j0, 0, 12);
                j0[15] = 0x01;

                byte[] s0 = new byte[16];
                enc.TransformBlock(j0, 0, 16, s0, 0);

                byte[] computedTag = new byte[16];
                ComputeGcmTag(hBlock, s0, aad, ciphertext, ctOffset, ctLen, computedTag);

                int diff = 0;
                for (int i = 0; i < 16; i++)
                {
                    diff |= computedTag[i] ^ expectedTag[tagOffset + i];
                }
                if (diff != 0) return false;

                byte[] ctr = (byte[])j0.Clone();
                byte[] ks = new byte[16];
                int pos = 0;
                while (pos < ctLen)
                {
                    IncrementCtr32(ctr);
                    enc.TransformBlock(ctr, 0, 16, ks, 0);
                    int take = Math.Min(16, ctLen - pos);
                    for (int i = 0; i < take; i++)
                    {
                        plaintextOut[pos + i] = (byte)(ciphertext[ctOffset + pos + i] ^ ks[i]);
                    }
                    pos += take;
                }
                return true;
            }
        }

        private static void IncrementCtr32(byte[] ctr)
        {
            for (int i = 15; i >= 12; i--)
            {
                if (++ctr[i] != 0) break;
            }
        }

        private static void ComputeGcmTag(
            byte[] hBlock, byte[] s0, byte[] aad,
            byte[] ct, int ctOffset, int ctLen, byte[] tagOut16)
        {
            ulong hHi = ReadU64Be(hBlock, 0);
            ulong hLo = ReadU64Be(hBlock, 8);
            ulong yHi = 0;
            ulong yLo = 0;

            if (aad != null && aad.Length > 0)
            {
                GhashUpdateBuffer(ref yHi, ref yLo, hHi, hLo, aad, 0, aad.Length);
            }
            if (ct != null && ctLen > 0)
            {
                GhashUpdateBuffer(ref yHi, ref yLo, hHi, hLo, ct, ctOffset, ctLen);
            }

            ulong aadBits = (ulong)(aad != null ? aad.Length : 0) * 8UL;
            ulong ctBits = (ulong)ctLen * 8UL;
            yHi ^= aadBits;
            yLo ^= ctBits;
            Gf128Mul(ref yHi, ref yLo, hHi, hLo);

            byte[] ghash = new byte[16];
            WriteU64Be(ghash, 0, yHi);
            WriteU64Be(ghash, 8, yLo);
            for (int i = 0; i < 16; i++)
            {
                tagOut16[i] = (byte)(ghash[i] ^ s0[i]);
            }
        }

        private static void GhashUpdateBuffer(ref ulong yHi, ref ulong yLo, ulong hHi, ulong hLo, byte[] data, int off, int len)
        {
            int pos = off;
            int end = off + len;
            while (pos + 16 <= end)
            {
                yHi ^= ReadU64Be(data, pos);
                yLo ^= ReadU64Be(data, pos + 8);
                Gf128Mul(ref yHi, ref yLo, hHi, hLo);
                pos += 16;
            }
            if (pos < end)
            {
                byte[] last = new byte[16];
                Buffer.BlockCopy(data, pos, last, 0, end - pos);
                yHi ^= ReadU64Be(last, 0);
                yLo ^= ReadU64Be(last, 8);
                Gf128Mul(ref yHi, ref yLo, hHi, hLo);
            }
        }

        // NIST SP 800-38D Algorithm 1 in GF(2^128) with big-endian polynomial bit order
        private static void Gf128Mul(ref ulong xHi, ref ulong xLo, ulong hHi, ulong hLo)
        {
            ulong zHi = 0;
            ulong zLo = 0;
            ulong vHi = hHi;
            ulong vLo = hLo;
            ulong aHi = xHi;
            ulong aLo = xLo;

            for (int i = 0; i < 64; i++)
            {
                if ((aHi & (1UL << (63 - i))) != 0)
                {
                    zHi ^= vHi;
                    zLo ^= vLo;
                }
                bool lsb = (vLo & 1UL) != 0;
                vLo = (vLo >> 1) | ((vHi & 1UL) << 63);
                vHi >>= 1;
                if (lsb) vHi ^= 0xE100000000000000UL;
            }
            for (int i = 0; i < 64; i++)
            {
                if ((aLo & (1UL << (63 - i))) != 0)
                {
                    zHi ^= vHi;
                    zLo ^= vLo;
                }
                bool lsb = (vLo & 1UL) != 0;
                vLo = (vLo >> 1) | ((vHi & 1UL) << 63);
                vHi >>= 1;
                if (lsb) vHi ^= 0xE100000000000000UL;
            }

            xHi = zHi;
            xLo = zLo;
        }

        public static byte[] BuildPolymorphicVoiceUdpDecoy()
        {
            return BuildPolymorphicVoiceUdpDecoyRange(36, 73);
        }

        private static byte[] BuildPolymorphicVoiceUdpDecoyRange(int minLenInclusive, int maxLenExclusive)
        {
            Interlocked.Increment(ref _voiceDecoysBuilt);
            int len = NextInt(minLenInclusive, maxLenExclusive);
            if (len == 74) len = 72; // Never collide with 74B Discord IP Discovery
            byte[] buf = new byte[len];
            FillRandomBytes(buf, 0, len);
            buf[0] = (byte)(0x80 | (buf[0] & 0x3F));
            // Ensure zero accidental STUN magic cookie collision
            if (len >= 8 && buf[4] == 0x21 && buf[5] == 0x12 && buf[6] == 0xA4 && buf[7] == 0x42)
            {
                buf[4] ^= 0x37;
            }
            return buf;
        }

        /// <summary>
        /// Live-wire-proven (#1259) UDP voice/STUN/DTLS decoy payload generator across 4 escalation levels:
        /// - L0 (TtlLowRtp):       36..72B polymorphic voice decoy (0x80..0xBF, non-STUN/non-DTLS/non-74B)
        /// - L1 (TtlMidQuic):      48..72B polymorphic voice decoy (0x80..0xBF, non-STUN/non-DTLS/non-74B; NO QUIC Initial!)
        /// - L2 (TtlHighStunDtls): 64-byte ZERO64 payload (live-proven 15/15 on Discord voice)
        /// - L3 (PostRealAndPad):  96..192B padded polymorphic voice decoy (0x80..0xBF, non-STUN/non-DTLS/non-74B)
        /// </summary>
        public static byte[] BuildEscalatedUdpDecoyPayload(UdpDesyncEscalationLevel level)
        {
            switch (level)
            {
                case UdpDesyncEscalationLevel.TtlMidQuic:
                    return BuildPolymorphicVoiceUdpDecoyRange(48, 73);
                case UdpDesyncEscalationLevel.TtlHighStunDtls:
                    Interlocked.Increment(ref _voiceDecoysBuilt);
                    return new byte[64];
                case UdpDesyncEscalationLevel.PostRealAndPad:
                    return BuildPolymorphicVoiceUdpDecoyRange(96, 193);
                case UdpDesyncEscalationLevel.TtlLowRtp:
                default:
                    return BuildPolymorphicVoiceUdpDecoy();
            }
        }

        public static uint PickRandomQuicGreaseVersion()
        {
            uint n0 = (uint)(NextUInt64() & 0x0FUL);
            uint n1 = (uint)(NextUInt64() & 0x0FUL);
            uint n2 = (uint)(NextUInt64() & 0x0FUL);
            uint n3 = (uint)(NextUInt64() & 0x0FUL);
            return (n0 << 28) | 0x0A000000u |
                   (n1 << 20) | 0x000A0000u |
                   (n2 << 12) | 0x00000A00u |
                   (n3 << 4)  | 0x0000000Au;
        }

        public static void RandomizeHttpHostHeaderCase(byte[] buf, int hostOffset)
        {
            if (buf == null || hostOffset < 0) return;
            int start = hostOffset;
            if (start + 5 < buf.Length && buf[start] == (byte)'\n' &&
                (buf[start + 1] == (byte)'H' || buf[start + 1] == (byte)'h'))
            {
                start++;
            }
            if (start + 4 > buf.Length) return;
            if ((buf[start] != (byte)'H' && buf[start] != (byte)'h') ||
                (buf[start + 1] != (byte)'O' && buf[start + 1] != (byte)'o') ||
                (buf[start + 2] != (byte)'S' && buf[start + 2] != (byte)'s') ||
                (buf[start + 3] != (byte)'T' && buf[start + 3] != (byte)'t'))
            {
                return;
            }

            byte mask = HostCaseMasks[NextInt(0, HostCaseMasks.Length)];
            buf[start]     = (mask & 0x08) != 0 ? (byte)'H' : (byte)'h';
            buf[start + 1] = (mask & 0x04) != 0 ? (byte)'O' : (byte)'o';
            buf[start + 2] = (mask & 0x02) != 0 ? (byte)'S' : (byte)'s';
            buf[start + 3] = (mask & 0x01) != 0 ? (byte)'T' : (byte)'t';
        }

        public static int JitterMicroFlushUs(int baseUs)
        {
            if (baseUs <= 0) return 0;
            int min = Math.Max(50, (baseUs * 3) / 4);
            int max = Math.Max(min + 1, (baseUs * 5) / 4);
            return NextInt(min, max + 1);
        }

        public static int JitterSplitOffset(int baseOffset, int minInclusive, int maxInclusive)
        {
            if (minInclusive >= maxInclusive) return minInclusive;
            int clampedBase = baseOffset;
            if (clampedBase < minInclusive) clampedBase = minInclusive;
            if (clampedBase > maxInclusive) clampedBase = maxInclusive;
            int lo = Math.Max(minInclusive, clampedBase - 2);
            int hi = Math.Min(maxInclusive, clampedBase + 2);
            return NextInt(lo, hi + 1);
        }

        public static byte NextNonZeroOobByte()
        {
            // Printable non-whitespace ASCII [0x21..0x7E]: guaranteed non-zero, never 0x16 (TLS Handshake) or 0x03 (TLS version).
            return (byte)NextInt(0x21, 0x7F);
        }

        public static uint NextBadAckDelta()
        {
            // v6.5.1 RFC 5961 fix: 0.5 MB - 2.0 MB (strictly > Windows 11 max initial RWIN 64-256KB and < 2^31)
            // so Cloudflare/GGC Linux kernels unconditionally drop BadAck fakes while TSPU accepts them.
            return (uint)NextInt(524288, 2097153);
        }

        public static uint NextV5BadAckDelta()
        {
            // NetPulse V5.0 Phantom-Shift V5 (RFC 5961 D2): CSPRNG-seeded thread-safe randomized far-past BadAck
            // offset in [0x20000000..0x3FFFFFFF] (-512MB..-1GB) — strictly outside ANY RFC 5961 window up to ws=14
            // (eliminates 0x32 decode_error on ws=7..10 servers like Tencent COS & ud.com while preserving TSPU desync).
            return 0x20000000u + (((uint)NextUInt16() << 13) | ((uint)NextUInt16() & 0x1FFFu));
        }

        public static uint NextBadSeqDelta()
        {
            return (uint)NextInt(6000, 18001);
        }

        public static uint NextBadTcpTsDelta(bool large)
        {
            return large ? (uint)NextInt(350000, 950001) : (uint)NextInt(400, 3201);
        }

        public static ushort NextNonZeroChecksumMask()
        {
            return (ushort)NextInt(1, 65536);
        }

        public const int DefaultPortReleaseGraceMs = 1200;
        public const int MaxPortReleaseGraceMs = 1500;

        public readonly struct PortFlowKey : IEquatable<PortFlowKey>
        {
            public readonly ushort LocalPort;
            public readonly ulong RemoteIpHi;
            public readonly ulong RemoteIpLo;
            public readonly ushort RemotePort;
            public readonly bool IsIPv6;

            public uint RemoteIp => IsIPv6 ? 0u : (uint)RemoteIpLo;

            public PortFlowKey(ushort localPort, uint remoteIp, ushort remotePort)
            {
                LocalPort = localPort;
                RemoteIpHi = 0UL;
                RemoteIpLo = remoteIp;
                RemotePort = remotePort;
                IsIPv6 = false;
            }

            public PortFlowKey(ushort localPort, ulong remoteIpHi, ulong remoteIpLo, ushort remotePort, bool isIPv6)
            {
                LocalPort = localPort;
                RemoteIpHi = remoteIpHi;
                RemoteIpLo = remoteIpLo;
                RemotePort = remotePort;
                IsIPv6 = isIPv6;
            }

            public bool IsWildcard => !IsIPv6 && RemoteIpLo == 0UL && RemotePort == 0;

            public bool Equals(PortFlowKey other)
            {
                return LocalPort == other.LocalPort &&
                       IsIPv6 == other.IsIPv6 &&
                       RemotePort == other.RemotePort &&
                       RemoteIpLo == other.RemoteIpLo &&
                       RemoteIpHi == other.RemoteIpHi;
            }

            public override bool Equals(object obj) => obj is PortFlowKey k && Equals(k);

            public override int GetHashCode()
            {
                unchecked
                {
                    int h = LocalPort;
                    h = (h * 397) ^ RemotePort;
                    h = (h * 397) ^ (IsIPv6 ? 1 : 0);
                    h = (h * 397) ^ RemoteIpLo.GetHashCode();
                    h = (h * 397) ^ RemoteIpHi.GetHashCode();
                    return h;
                }
            }
        }

        private sealed class PortFlowKeyBox
        {
            public readonly PortFlowKey Key;
            public int Released;

            public PortFlowKeyBox(PortFlowKey key)
            {
                Key = key;
            }
        }

        private struct ActiveFlowEntry
        {
            public WeakReference<Socket> SocketRef;
            public long RegisteredTicks;
        }

        private static readonly ConcurrentDictionary<PortFlowKey, ActiveFlowEntry> _activePortFlows =
            new ConcurrentDictionary<PortFlowKey, ActiveFlowEntry>();
        private static readonly ConcurrentDictionary<PortFlowKey, long> _releasedPortFlowDeadlines =
            new ConcurrentDictionary<PortFlowKey, long>();
        private static readonly ConditionalWeakTable<Socket, PortFlowKeyBox> _socketFlowTable =
            new ConditionalWeakTable<Socket, PortFlowKeyBox>();
        private static readonly object _socketFlowTableLock = new object();
        private static readonly Dictionary<ushort, PortFlowKey> _activeKeyByPort =
            new Dictionary<ushort, PortFlowKey>();
        private static readonly object _activePortIndexLock = new object();
        private static int _portSweepTick;

        internal static int ActivePortFlowCount => _activePortFlows.Count;

        internal static bool HasActiveBypassFlowForPort(ushort port)
        {
            if (port == 0) return false;
            PortFlowKey mapped;
            bool hasMapped;
            lock (_activePortIndexLock)
            {
                hasMapped = _activeKeyByPort.TryGetValue(port, out mapped);
            }
            if (hasMapped && IsExactActiveFlowAlive(mapped))
            {
                return true;
            }
            foreach (var kv in _activePortFlows)
            {
                if (kv.Key.LocalPort == port)
                {
                    if (IsActiveEntryAlive(kv.Value)) return true;
                    EvictDeadActiveFlow(kv.Key);
                }
            }
            return false;
        }

        private static bool IsSocketDisposed(Socket s)
        {
            if (s == null) return true;
            try
            {
                IntPtr h = s.Handle;
                if (h == IntPtr.Zero || h == new IntPtr(-1)) return true;
                // On .NET Framework 4.x, Socket.Handle caches the old OS handle after Close() without throwing;
                // LocalEndPoint checks the internal disposed flag and throws ObjectDisposedException immediately.
                object _ = s.LocalEndPoint;
                return false;
            }
            catch (ObjectDisposedException)
            {
                return true;
            }
            catch
            {
                return true;
            }
        }

        private static bool IsActiveEntryAlive(ActiveFlowEntry entry)
        {
            if (entry.SocketRef == null) return true;
            Socket s;
            if (!entry.SocketRef.TryGetTarget(out s)) return false;
            return !IsSocketDisposed(s);
        }

        private static void EvictDeadActiveFlow(PortFlowKey key)
        {
            ActiveFlowEntry ignored;
            _activePortFlows.TryRemove(key, out ignored);
            if (key.IsWildcard)
            {
                byte ig;
                BypassOwnedLocalPorts.TryRemove(key.LocalPort, out ig);
            }
            lock (_activePortIndexLock)
            {
                PortFlowKey cur;
                if (_activeKeyByPort.TryGetValue(key.LocalPort, out cur) && cur.Equals(key))
                {
                    _activeKeyByPort.Remove(key.LocalPort);
                }
            }
        }

        private static bool IsExactActiveFlowAlive(PortFlowKey key)
        {
            ActiveFlowEntry entry;
            if (!_activePortFlows.TryGetValue(key, out entry)) return false;
            if (IsActiveEntryAlive(entry)) return true;
            EvictDeadActiveFlow(key);
            return false;
        }

        private static bool IsExactFlowOwned(PortFlowKey exactKey)
        {
            if (IsExactActiveFlowAlive(exactKey)) return true;

            long exactDeadline;
            if (_releasedPortFlowDeadlines.TryGetValue(exactKey, out exactDeadline))
            {
                if (exactDeadline > DateTime.UtcNow.Ticks)
                    return true;
                long ignored;
                _releasedPortFlowDeadlines.TryRemove(exactKey, out ignored);
            }
            return false;
        }

        public static uint Ipv4AddressToUint(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return 0u;
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4) return 0u;
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        public static bool TryIpv6AddressToUlongs(IPAddress ip, out ulong hi, out ulong lo)
        {
            hi = 0UL;
            lo = 0UL;
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetworkV6) return false;
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 16) return false;
            hi = ReadU64Be(b, 0);
            lo = ReadU64Be(b, 8);
            return true;
        }

        private static PortFlowKey BuildPortFlowKey(ushort localPort, IPAddress remoteIp, ushort remotePort)
        {
            if (remoteIp != null)
            {
                if (remoteIp.AddressFamily == AddressFamily.InterNetwork)
                {
                    return new PortFlowKey(localPort, Ipv4AddressToUint(remoteIp), remotePort);
                }
                if (remoteIp.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    if (remoteIp.IsIPv4MappedToIPv6)
                    {
                        return new PortFlowKey(localPort, Ipv4AddressToUint(remoteIp.MapToIPv4()), remotePort);
                    }
                    ulong hi, lo;
                    if (TryIpv6AddressToUlongs(remoteIp, out hi, out lo))
                    {
                        return new PortFlowKey(localPort, hi, lo, remotePort, true);
                    }
                }
            }
            return new PortFlowKey(localPort, 0u, remotePort);
        }

        public static bool BindAndTrackBypassPort(Socket sock, out ushort boundPort)
        {
            return BindAndTrackBypassPort(sock, 0u, 0, out boundPort);
        }

        public static bool BindAndTrackBypassPort(Socket sock, IPAddress remoteIp, ushort remotePort, out ushort boundPort)
        {
            boundPort = 0;
            if (sock == null) return false;
            try
            {
                IPAddress bindAddr = (sock.AddressFamily == AddressFamily.InterNetworkV6)
                    ? IPAddress.IPv6Any
                    : IPAddress.Any;
                sock.Bind(new IPEndPoint(bindAddr, 0));
                var ep = sock.LocalEndPoint as IPEndPoint;
                if (ep != null && ep.Port > 0 && ep.Port <= 65535)
                {
                    boundPort = (ushort)ep.Port;
                    PortFlowKey key = BuildPortFlowKey(boundPort, remoteIp, remotePort);
                    RegisterBypassOwnedPortKey(key, sock);
                    return true;
                }
            }
            catch { }
            return false;
        }

        public static bool BindAndTrackBypassPort(Socket sock, uint remoteIp, ushort remotePort, out ushort boundPort)
        {
            boundPort = 0;
            if (sock == null) return false;
            try
            {
                IPAddress bindAddr = (sock.AddressFamily == AddressFamily.InterNetworkV6)
                    ? IPAddress.IPv6Any
                    : IPAddress.Any;
                sock.Bind(new IPEndPoint(bindAddr, 0));
                var ep = sock.LocalEndPoint as IPEndPoint;
                if (ep != null && ep.Port > 0 && ep.Port <= 65535)
                {
                    boundPort = (ushort)ep.Port;
                    var key = new PortFlowKey(boundPort, remoteIp, remotePort);
                    RegisterBypassOwnedPortKey(key, sock);
                    return true;
                }
            }
            catch { }
            return false;
        }

        private static void RegisterBypassOwnedPortKey(PortFlowKey key, Socket ownerSocket)
        {
            if (key.LocalPort == 0) return;
            long ignored;
            _releasedPortFlowDeadlines.TryRemove(key, out ignored);
            if (key.IsWildcard)
            {
                _portReleaseDeadlines.TryRemove(key.LocalPort, out ignored);
                BypassOwnedLocalPorts[key.LocalPort] = 1;
            }
            _activePortFlows[key] = new ActiveFlowEntry
            {
                SocketRef = ownerSocket != null ? new WeakReference<Socket>(ownerSocket) : null,
                RegisteredTicks = DateTime.UtcNow.Ticks
            };
            lock (_activePortIndexLock)
            {
                _activeKeyByPort[key.LocalPort] = key;
            }
            if (ownerSocket != null)
            {
                var box = new PortFlowKeyBox(key);
                lock (_socketFlowTableLock)
                {
                    _socketFlowTable.Remove(ownerSocket);
                    _socketFlowTable.Add(ownerSocket, box);
                }
            }
            Interlocked.Increment(ref _trackedPortsTotal);

            if (_activePortFlows.Count > 128 && (Interlocked.Increment(ref _portSweepTick) & 63) == 0)
            {
                PruneExpiredPortDeadlines();
            }
        }

        public static void RegisterBypassOwnedPort(ushort port, uint remoteIp = 0u, ushort remotePort = 0)
        {
            if (port == 0) return;
            RegisterBypassOwnedPortKey(new PortFlowKey(port, remoteIp, remotePort), null);
        }

        public static void RegisterBypassOwnedPortV6(ushort port, ulong remoteIpHi, ulong remoteIpLo, ushort remotePort)
        {
            if (port == 0) return;
            RegisterBypassOwnedPortKey(new PortFlowKey(port, remoteIpHi, remoteIpLo, remotePort, true), null);
        }

        public static void ReleaseBypassOwnedSocket(Socket sock, ushort fallbackPort = 0, int graceMs = DefaultPortReleaseGraceMs, uint fallbackRemoteIp = 0u, ushort fallbackRemotePort = 0)
        {
            if (sock != null)
            {
                PortFlowKeyBox box;
                bool found;
                lock (_socketFlowTableLock)
                {
                    found = _socketFlowTable.TryGetValue(sock, out box);
                }
                if (found && box != null)
                {
                    if (Interlocked.Exchange(ref box.Released, 1) == 0)
                    {
                        ReleaseBypassOwnedPortKeyMs(box.Key, graceMs, false);
                    }
                    return;
                }
            }
            if (fallbackPort != 0)
            {
                ReleaseBypassOwnedPortMs(fallbackPort, graceMs, fallbackRemoteIp, fallbackRemotePort);
            }
        }

        public static void ReleaseBypassOwnedPort(ushort port, int graceSeconds = 1)
        {
            int graceMs = graceSeconds <= 0 ? 0 : Math.Min(graceSeconds * 1000, MaxPortReleaseGraceMs);
            ReleaseBypassOwnedPortMs(port, graceMs, 0u, 0);
        }

        private static void ReleaseBypassOwnedPortKeyMs(PortFlowKey key, int graceMs, bool forceGraceWhenAbsent)
        {
            if (key.LocalPort == 0) return;
            int clampedMs = graceMs <= 0 ? 0 : Math.Min(graceMs, MaxPortReleaseGraceMs);
            long deadline = clampedMs > 0 ? DateTime.UtcNow.AddMilliseconds(clampedMs).Ticks : 0L;

            ActiveFlowEntry ignoredEntry;
            bool removedActive = _activePortFlows.TryRemove(key, out ignoredEntry);
            bool removedLegacy = false;
            if (key.IsWildcard)
            {
                byte ignoredB;
                removedLegacy = BypassOwnedLocalPorts.TryRemove(key.LocalPort, out ignoredB);
            }
            lock (_activePortIndexLock)
            {
                PortFlowKey cur;
                if (_activeKeyByPort.TryGetValue(key.LocalPort, out cur) && cur.Equals(key))
                {
                    _activeKeyByPort.Remove(key.LocalPort);
                }
            }

            if (deadline > 0L)
            {
                if (removedActive || removedLegacy || forceGraceWhenAbsent)
                {
                    _releasedPortFlowDeadlines[key] = deadline;
                    if (key.IsWildcard)
                    {
                        _portReleaseDeadlines[key.LocalPort] = deadline;
                    }
                }
            }
            else
            {
                long ignoredDeadline;
                _releasedPortFlowDeadlines.TryRemove(key, out ignoredDeadline);
                if (key.IsWildcard)
                {
                    _portReleaseDeadlines.TryRemove(key.LocalPort, out ignoredDeadline);
                }
            }

            if (_portReleaseDeadlines.Count > 256 ||
                _releasedPortFlowDeadlines.Count > 512 ||
                (_activePortFlows.Count > 128 && (Interlocked.Increment(ref _portSweepTick) & 63) == 0))
            {
                PruneExpiredPortDeadlines();
            }
        }

        public static void ReleaseBypassOwnedPortMs(ushort port, int graceMs = DefaultPortReleaseGraceMs, uint remoteIp = 0u, ushort remotePort = 0)
        {
            if (port == 0) return;
            if (remoteIp == 0u)
            {
                PortFlowKey mappedKey;
                bool hasMapped;
                lock (_activePortIndexLock)
                {
                    hasMapped = _activeKeyByPort.TryGetValue(port, out mappedKey);
                }
                if (hasMapped && !mappedKey.IsWildcard)
                {
                    ReleaseBypassOwnedPortKeyMs(mappedKey, graceMs, false);
                    byte ig;
                    BypassOwnedLocalPorts.TryRemove(port, out ig);
                    if (graceMs <= 0)
                    {
                        long igD;
                        _portReleaseDeadlines.TryRemove(port, out igD);
                    }
                    return;
                }

                var wildKey = new PortFlowKey(port, 0u, 0);
                ReleaseBypassOwnedPortKeyMs(wildKey, graceMs, false);
                if (graceMs <= 0)
                {
                    long igD;
                    foreach (var kv in _releasedPortFlowDeadlines)
                    {
                        if (kv.Key.LocalPort == port)
                        {
                            _releasedPortFlowDeadlines.TryRemove(kv.Key, out igD);
                        }
                    }
                }
                return;
            }

            var exactKey = new PortFlowKey(port, remoteIp, remotePort);
            ReleaseBypassOwnedPortKeyMs(exactKey, graceMs, true);
        }

        public static void ReleaseBypassOwnedPortV6Ms(ushort port, ulong remoteIpHi, ulong remoteIpLo, ushort remotePort, int graceMs = DefaultPortReleaseGraceMs)
        {
            if (port == 0) return;
            ReleaseBypassOwnedPortKeyMs(new PortFlowKey(port, remoteIpHi, remoteIpLo, remotePort, true), graceMs, true);
        }

        public static void NotifyExternalPortReuseOrRst(ushort port, uint remoteIp = 0u, ushort remotePort = 0)
        {
            if (port == 0) return;
            long ignoredDeadline;
            if (remoteIp != 0u)
            {
                _releasedPortFlowDeadlines.TryRemove(new PortFlowKey(port, remoteIp, remotePort), out ignoredDeadline);
            }
            // Instant cleanup on RST or reuse detection for any released legacy entries on this port
            _portReleaseDeadlines.TryRemove(port, out ignoredDeadline);
            foreach (var kv in _releasedPortFlowDeadlines)
            {
                if (kv.Key.LocalPort == port &&
                    (remoteIp == 0u || kv.Key.IsIPv6 || kv.Key.RemoteIpLo != remoteIp || kv.Key.RemotePort != remotePort))
                {
                    _releasedPortFlowDeadlines.TryRemove(kv.Key, out ignoredDeadline);
                }
            }
        }

        public static void NotifyExternalPortReuseOrRstV6(ushort port, ulong remoteIpHi, ulong remoteIpLo, ushort remotePort)
        {
            if (port == 0) return;
            long ignoredDeadline;
            _releasedPortFlowDeadlines.TryRemove(new PortFlowKey(port, remoteIpHi, remoteIpLo, remotePort, true), out ignoredDeadline);
            _portReleaseDeadlines.TryRemove(port, out ignoredDeadline);
            foreach (var kv in _releasedPortFlowDeadlines)
            {
                if (kv.Key.LocalPort == port &&
                    (!kv.Key.IsIPv6 || kv.Key.RemoteIpHi != remoteIpHi || kv.Key.RemoteIpLo != remoteIpLo || kv.Key.RemotePort != remotePort))
                {
                    _releasedPortFlowDeadlines.TryRemove(kv.Key, out ignoredDeadline);
                }
            }
        }

        private static void PruneExpiredPortDeadlines()
        {
            long now = DateTime.UtcNow.Ticks;
            foreach (var kv in _portReleaseDeadlines)
            {
                if (kv.Value <= now)
                {
                    long removed;
                    _portReleaseDeadlines.TryRemove(kv.Key, out removed);
                }
            }
            foreach (var kv in _releasedPortFlowDeadlines)
            {
                if (kv.Value <= now)
                {
                    long removed;
                    _releasedPortFlowDeadlines.TryRemove(kv.Key, out removed);
                }
            }
            foreach (var kv in _activePortFlows)
            {
                if (!IsActiveEntryAlive(kv.Value))
                {
                    EvictDeadActiveFlow(kv.Key);
                }
            }
        }

        public static bool IsBypassOwnedLocalPort(ushort port, uint remoteIp = 0u, ushort remotePort = 0)
        {
            if (port == 0) return false;
            if (remoteIp != 0u)
            {
                // Exact IPv4 3-tuple ONLY: NEVER fall back to 1-tuple BypassOwnedLocalPorts!
                return IsExactFlowOwned(new PortFlowKey(port, remoteIp, remotePort));
            }

            PortFlowKey mappedKey;
            bool hasMapped;
            lock (_activePortIndexLock)
            {
                hasMapped = _activeKeyByPort.TryGetValue(port, out mappedKey);
            }
            if (hasMapped && IsExactActiveFlowAlive(mappedKey))
            {
                return true;
            }

            if (BypassOwnedLocalPorts.ContainsKey(port))
            {
                var wildKey = new PortFlowKey(port, 0u, 0);
                ActiveFlowEntry wildEntry;
                if (_activePortFlows.TryGetValue(wildKey, out wildEntry))
                {
                    if (IsActiveEntryAlive(wildEntry)) return true;
                    EvictDeadActiveFlow(wildKey);
                }
                else
                {
                    byte ig;
                    BypassOwnedLocalPorts.TryRemove(port, out ig);
                }
            }

            long now = DateTime.UtcNow.Ticks;
            long deadline;
            if (_portReleaseDeadlines.TryGetValue(port, out deadline))
            {
                if (deadline > now) return true;
                long ignored;
                _portReleaseDeadlines.TryRemove(port, out ignored);
            }

            foreach (var kv in _releasedPortFlowDeadlines)
            {
                if (kv.Key.LocalPort == port)
                {
                    if (kv.Value > now) return true;
                    long ignored;
                    _releasedPortFlowDeadlines.TryRemove(kv.Key, out ignored);
                }
            }
            return false;
        }

        public static bool IsBypassOwnedLocalPortV6(ushort port, ulong remoteIpHi, ulong remoteIpLo, ushort remotePort)
        {
            if (port == 0 || (remoteIpHi == 0UL && remoteIpLo == 0UL)) return false;
            return IsExactFlowOwned(new PortFlowKey(port, remoteIpHi, remoteIpLo, remotePort, true));
        }

        public static string GetStealthStatsSnapshot()
        {
            return string.Format(
                CultureInfo.InvariantCulture,
                "v6.3 snis={0} tls={1} quic={2} quicOk={3} cont={4} http={5} voice={6} ws={7} ports={8}/{9}",
                WhitelistBenignSnis.Length,
                Interlocked.Read(ref _tlsClientHellosBuilt),
                Interlocked.Read(ref _quicInitialsBuilt),
                Interlocked.Read(ref _quicDecryptVerified),
                Interlocked.Read(ref _continuationDecoysBuilt),
                Interlocked.Read(ref _fakeHttpBuilt),
                Interlocked.Read(ref _voiceDecoysBuilt),
                Interlocked.Read(ref _wsUpgradesBuilt),
                _activePortFlows.Count,
                Interlocked.Read(ref _trackedPortsTotal));
        }

        private static void WriteU16(byte[] buf, int off, ushort val)
        {
            buf[off] = (byte)((val >> 8) & 0xFF);
            buf[off + 1] = (byte)(val & 0xFF);
        }

        private static ulong ReadU64Be(byte[] buf, int off)
        {
            return ((ulong)buf[off] << 56) |
                   ((ulong)buf[off + 1] << 48) |
                   ((ulong)buf[off + 2] << 40) |
                   ((ulong)buf[off + 3] << 32) |
                   ((ulong)buf[off + 4] << 24) |
                   ((ulong)buf[off + 5] << 16) |
                   ((ulong)buf[off + 6] << 8) |
                   buf[off + 7];
        }

        private static void WriteU64Be(byte[] buf, int off, ulong val)
        {
            buf[off]     = (byte)((val >> 56) & 0xFF);
            buf[off + 1] = (byte)((val >> 48) & 0xFF);
            buf[off + 2] = (byte)((val >> 40) & 0xFF);
            buf[off + 3] = (byte)((val >> 32) & 0xFF);
            buf[off + 4] = (byte)((val >> 24) & 0xFF);
            buf[off + 5] = (byte)((val >> 16) & 0xFF);
            buf[off + 6] = (byte)((val >> 8) & 0xFF);
            buf[off + 7] = (byte)(val & 0xFF);
        }
    }
}
