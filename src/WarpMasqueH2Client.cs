using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Pure C# 5 (.NET Framework 4.x) zero-driver Cloudflare WARP MASQUE HTTP/2 (cf-connect-ip) client.
    /// Surgically routes ONLY TSPU-blackholed foreign TCP:443 flows (e.g., Stockholm/Nordic GGCs after direct
    /// bypass race fails), NEVER local GGCs (95.181.16.x), domestic sites, games, anti-cheat, or Telegram DCs.
    /// Uses Windows Schannel (secur32.dll) with explicit ALPN "h2" (SECBUFFER_APPLICATION_PROTOCOLS=18),
    /// TLS 1.2/1.3 mTLS via CNG ECDSA-P256 + RFC 5280 self-signed CN=warp cert + peer SPKI pin,
    /// physical-NIC IP_UNICAST_IF socket binding + ClientHello DPI splitting, RFC 9000 varint capsules,
    /// and a 1 MB ring-buffered RFC 7323 (WS=7) userspace TCP mux.
    /// </summary>
    public sealed class WarpMasqueH2Client : IDisposable
    {
        private const string EdgeSni = "consumer-masque.cloudflareclient.com";
        private const string CfApiHost = "api.cloudflareclient.com";
        private const string PersistedKspKeyName = "NetPulseWarpMasqueP256_v1";

        private static readonly string[] MasqueH2EdgeIps = new string[]
        {
            "162.159.198.2",
            "162.159.198.1",
            "162.159.193.10",
            "162.159.197.4"
        };

        private static readonly string[] CfApiFallbackIps = new string[]
        {
            "104.16.192.82",
            "104.16.24.84"
        };

        // P-256 SubjectPublicKeyInfo fixed 27-byte DER header followed by raw 64-byte (X || Y)
        private static readonly byte[] P256SpkiPrefix = new byte[]
        {
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04
        };

        private static readonly byte[] H2Preface = Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        // RFC 9000 Section 16 max 62-bit varint
        private const ulong QuicVarIntMax = 4611686018427387903UL; // (1UL << 62) - 1

        // Flow / carrier tuning for 30-100+ Mbps single-flow 4K60 streaming
        private const int FlowRxRingCapacity = 1048576; // 1 MB circular RX ring
        private const int FlowWindowScaleShift = 7;     // 128x -> advertises up to 1 MB window
        private const int FlowAdvertiseMss = 1240;      // Exact WARP 1280B IPv4 MTU: 1280 - 40B IP/TCP = 1240 (1228 w/ TS)
        private const int FlowMaxTxSegPayload = 1228;   // 20B IP + 32B TCP(TS) + 1228B = 1280B safe outbound MTU
        private const int FlowMaxTxInFlight = 262144;   // 256 KB per-flow TX in-flight window
        private const int FlowMaxOooSegments = 512;
        private const int FlowMaxOooBytes = 1048576;
        private const int H2InitialStreamWindow = 16777216; // 16 MB H2 RX window
        private const int H2WindowReplenishBatch = 131072;  // 128 KB batched WINDOW_UPDATE
        private const int CarrierIdleCloseSeconds = 180;
        private const int CarrierFailCooldownMs = 6000;
        private const int KernelSocketBufSize = 4194304;    // 4 MB kernel send/recv buffer

        private static readonly long ProcessOriginTicks = Stopwatch.GetTimestamp();

        private readonly Action<string> _log;
        private readonly string _credentialsPath;
        private readonly object _carrierLock = new object();
        private readonly object _identityLock = new object();
        private readonly ConcurrentDictionary<ulong, MasqueTcpTunnelStream> _flows =
            new ConcurrentDictionary<ulong, MasqueTcpTunnelStream>();

        private MasqueIdentity _identity;
        private H2Carrier _carrier;
        private Timer _maintenanceTimer;
        private int _nextEphemeralPort;
        private int _nextIpId;
        private long _activeFlows;
        private long _bytesTransferred;
        private long _lastCarrierFailTicks;
        private long _lastFlowActivityTicks;
        private int _disposed;

        public WarpMasqueH2Client()
            : this(null, null)
        {
        }

        public WarpMasqueH2Client(Action<string> logger)
            : this(logger, null)
        {
        }

        public WarpMasqueH2Client(Action<string> logger, string credentialsPathOverride)
        {
            _log = logger;
            _credentialsPath = !string.IsNullOrEmpty(credentialsPathOverride)
                ? credentialsPathOverride
                : GetDefaultCredentialsPath();

            byte[] rnd = new byte[4];
            using (var rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(rnd);
            }
            int seed = BitConverter.ToInt32(rnd, 0) & 0x7FFFFFFF;
            _nextEphemeralPort = 49152 + (seed % 15000);
            _nextIpId = 1 + ((seed >> 8) % 30000);
            _lastFlowActivityTicks = DateTime.UtcNow.Ticks;
        }

        public bool IsConnected
        {
            get
            {
                H2Carrier c = Volatile.Read(ref _carrier);
                return Volatile.Read(ref _disposed) == 0 && c != null && c.IsOpen;
            }
        }

        public long ActiveFlows
        {
            get { return Math.Max(0L, Interlocked.Read(ref _activeFlows)); }
        }

        public long BytesTransferred
        {
            get { return Math.Max(0L, Interlocked.Read(ref _bytesTransferred)); }
        }

        public static string GetDefaultCredentialsPath()
        {
            string baseDir = "";
            try { baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData); }
            catch { }
            if (string.IsNullOrEmpty(baseDir))
            {
                try { baseDir = Path.GetTempPath(); }
                catch { baseDir = "."; }
            }
            return Path.Combine(Path.Combine(baseDir, "NetPulse"), "warp-masque.json");
        }

        // =========================================================================
        // Public Static RFC 9000 VarInt, Connect-IP Capsule & Surgical Policy APIs
        // =========================================================================

        public static int EncodeQuicVarInt(ulong value, byte[] dst, int offset)
        {
            if (value > QuicVarIntMax)
                throw new ArgumentOutOfRangeException("value", "QUIC varint exceeds 62-bit maximum.");
            if (dst == null)
                throw new ArgumentNullException("dst");
            if (offset < 0)
                throw new ArgumentOutOfRangeException("offset");

            if (value < 64UL)
            {
                if (offset + 1 > dst.Length) throw new ArgumentException("Destination buffer too small.", "dst");
                dst[offset] = (byte)value;
                return 1;
            }
            if (value < 16384UL)
            {
                if (offset + 2 > dst.Length) throw new ArgumentException("Destination buffer too small.", "dst");
                dst[offset] = (byte)((value >> 8) | 0x40UL);
                dst[offset + 1] = (byte)(value & 0xFFUL);
                return 2;
            }
            if (value < 1073741824UL)
            {
                if (offset + 4 > dst.Length) throw new ArgumentException("Destination buffer too small.", "dst");
                dst[offset] = (byte)((value >> 24) | 0x80UL);
                dst[offset + 1] = (byte)((value >> 16) & 0xFFUL);
                dst[offset + 2] = (byte)((value >> 8) & 0xFFUL);
                dst[offset + 3] = (byte)(value & 0xFFUL);
                return 4;
            }
            if (offset + 8 > dst.Length) throw new ArgumentException("Destination buffer too small.", "dst");
            dst[offset] = (byte)((value >> 56) | 0xC0UL);
            dst[offset + 1] = (byte)((value >> 48) & 0xFFUL);
            dst[offset + 2] = (byte)((value >> 40) & 0xFFUL);
            dst[offset + 3] = (byte)((value >> 32) & 0xFFUL);
            dst[offset + 4] = (byte)((value >> 24) & 0xFFUL);
            dst[offset + 5] = (byte)((value >> 16) & 0xFFUL);
            dst[offset + 6] = (byte)((value >> 8) & 0xFFUL);
            dst[offset + 7] = (byte)(value & 0xFFUL);
            return 8;
        }

        public static bool TryDecodeQuicVarInt(byte[] src, int offset, int count, out ulong value, out int bytesRead)
        {
            value = 0UL;
            bytesRead = 0;
            if (src == null || offset < 0 || count <= 0 || offset + count > src.Length)
                return false;

            int prefix = (src[offset] >> 6) & 0x03;
            int size = 1 << prefix;
            if (count < size)
                return false;

            ulong v = (ulong)(src[offset] & 0x3F);
            for (int i = 1; i < size; i++)
            {
                v = (v << 8) | (ulong)src[offset + i];
            }
            value = v;
            bytesRead = size;
            return true;
        }

        public static byte[] BuildConnectIpCapsulePayload(byte[] ipv4Packet, int offset, int length)
        {
            if (ipv4Packet == null)
                throw new ArgumentNullException("ipv4Packet");
            if (offset < 0 || length <= 0 || offset + length > ipv4Packet.Length)
                throw new ArgumentOutOfRangeException("length");

            byte[] hdr = new byte[10];
            int p = 0;
            p += EncodeQuicVarInt(0UL, hdr, p);               // Capsule Type = 0 (DATAGRAM / cf-connect-ip)
            p += EncodeQuicVarInt((ulong)length, hdr, p);    // Capsule Length = IPv4 packet length

            byte[] capsule = new byte[p + length];
            Buffer.BlockCopy(hdr, 0, capsule, 0, p);
            Buffer.BlockCopy(ipv4Packet, offset, capsule, p, length);
            return capsule;
        }

        public static bool TryParseConnectIpCapsulePayload(
            byte[] capsule, int offset, int length, out int ipOffset, out int ipLength)
        {
            ipOffset = 0;
            ipLength = 0;
            if (capsule == null || offset < 0 || length < 2 || offset + length > capsule.Length)
                return false;

            ulong capType;
            int typeLen;
            if (!TryDecodeQuicVarInt(capsule, offset, length, out capType, out typeLen))
                return false;
            if (capType != 0UL)
                return false;

            ulong capLen;
            int lenBytes;
            if (!TryDecodeQuicVarInt(capsule, offset + typeLen, length - typeLen, out capLen, out lenBytes))
                return false;

            int hdrLen = typeLen + lenBytes;
            if (capLen == 0UL || capLen > 65535UL)
                return false;
            if ((ulong)(length - hdrLen) < capLen)
                return false;

            ipOffset = offset + hdrLen;
            ipLength = (int)capLen;
            return true;
        }

        /// <summary>
        /// Strict surgical routing policy for WARP MASQUE H2 failover:
        /// - Returns FALSE whenever directRaceFailedOrDead443 == false (direct bypass always goes first!).
        /// - Returns FALSE for ALL local ISP GGCs (95.181.16.x or non-Google-owned googlevideo IPs),
        ///   ALL domestic/Russian hosts &amp; IPs, ALL games &amp; anti-cheat domains/subnets,
        ///   ALL Telegram DCs, ALL private/DoH/MASQUE edge IPs.
        /// - Returns TRUE ONLY when directRaceFailedOrDead443 == true AND the destination is a
        ///   foreign non-domestic, non-game, non-AC, non-Telegram TCP:443 target (especially Stockholm/Nordic GGC).
        /// </summary>
        public static bool ShouldRouteViaSurgicalMasque(
            string hostHint, uint dstIpHostOrder, bool directRaceFailedOrDead443)
        {
            if (!directRaceFailedOrDead443) return false;
            if (dstIpHostOrder == 0u) return false;

            // Reject private/bogon/DoH/domestic/Telegram/Discord-Voice/WARP-edge IPs unconditionally
            if (PacketDesyncCodec.IsSinkholeOrBogonIpv4(dstIpHostOrder)) return false;
            if (WinDivertEngine.IsExcludedDoHIpv4(dstIpHostOrder)) return false;
            if (PacketDesyncCodec.IsTelegramDcIPv4(dstIpHostOrder)) return false;
            if (PacketDesyncCodec.IsDiscordVoiceCidrIPv4(dstIpHostOrder)) return false;
            if (WintunHybridEngine.IsDomesticRussianKnownIpv4(dstIpHostOrder)) return false;
            if (IsCloudflareMasqueEdgeIpv4(dstIpHostOrder)) return false;
            if (IsLocalIspGgcIpv4(dstIpHostOrder)) return false;

            uint b0 = (dstIpHostOrder >> 24) & 0xFFu;
            uint b1 = (dstIpHostOrder >> 16) & 0xFFu;
            if (b0 == 25u || b0 == 26u) return false; // Hamachi / Radmin VPN
            if (b0 == 198u && (b1 == 18u || b1 == 19u)) return false; // Fake-IP

            if (!string.IsNullOrWhiteSpace(hostHint))
            {
                string h = hostHint.Trim().TrimEnd('.').ToLowerInvariant();
                if (h.Length > 0)
                {
                    if (PacketDesyncCodec.IsLocalOnlyHostname(h) ||
                        PacketDesyncCodec.IsNcsiOrConnectivityDomain(h) ||
                        WintunHybridEngine.IsNcsiOrConnectivityCheckDomain(h) ||
                        PacketDesyncCodec.IsPureDomesticDomain(h) ||
                        PacketDesyncCodec.IsDomesticDomain(h) ||
                        PacketDesyncCodec.IsAntiCheatDomain(h) ||
                        PacketDesyncCodec.IsPassthroughGameDomain(h))
                    {
                        return false;
                    }

                    if (h == "telegram.org" || h.EndsWith(".telegram.org", StringComparison.Ordinal) ||
                        h == "t.me" || h.EndsWith(".t.me", StringComparison.Ordinal) ||
                        h == "telesco.pe" || h.EndsWith(".telesco.pe", StringComparison.Ordinal) ||
                        h == "tdesktop.com" || h.EndsWith(".tdesktop.com", StringComparison.Ordinal) ||
                        h == "cloudflareclient.com" || h.EndsWith(".cloudflareclient.com", StringComparison.Ordinal))
                    {
                        return false;
                    }

                    // For googlevideo.com caches: ONLY allow global Google-owned GGC ranges (Stockholm/EU/US),
                    // NEVER ISP-embedded local Russian GGC nodes (e.g., 95.181.16.x or any domestic ISP cache).
                    if (h == "googlevideo.com" || h.EndsWith(".googlevideo.com", StringComparison.Ordinal))
                    {
                        return IsGoogleGlobalGgcIpv4(dstIpHostOrder);
                    }
                }
            }

            if (DohResolver.IsCachedDomesticOrGameIpv4Fast(dstIpHostOrder, false))
                return false;

            // Never send AWS GameLift match-server subnets through WARP
            if (IsAwsGameLiftIpv4(dstIpHostOrder))
                return false;

            return true;
        }

        internal static bool IsLocalIspGgcIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            uint b2 = (ipHostOrder >> 8) & 0xFFu;
            // Observed local ISP GGC subnet (95.181.16.12/.13/.14 -> 95.181.16.0/24)
            if (b0 == 95u && b1 == 181u && b2 == 16u) return true;
            return false;
        }

        internal static bool IsGoogleGlobalGgcIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            uint b2 = (ipHostOrder >> 8) & 0xFFu;
            if (b0 == 74u && b1 == 125u) return true;
            if (b0 == 173u && b1 == 194u) return true;
            if (b0 == 208u && b1 == 117u && b2 >= 224u) return true;
            if (b0 == 142u && (b1 == 250u || b1 == 251u)) return true;
            if (b0 == 172u && b1 == 217u) return true;
            if (b0 == 216u && b1 == 58u && b2 >= 192u) return true;
            if (b0 == 216u && b1 == 239u && b2 >= 32u && b2 <= 63u) return true;
            if (b0 == 209u && b1 == 85u && b2 >= 128u) return true;
            if (b0 == 64u && b1 == 233u && b2 >= 160u && b2 <= 191u) return true;
            if (b0 == 108u && b1 == 177u && b2 <= 127u) return true;
            return false;
        }

        private static bool IsCloudflareMasqueEdgeIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            uint b2 = (ipHostOrder >> 8) & 0xFFu;
            // 162.159.192.0/21 (162.159.192.x .. 162.159.199.x)
            return b0 == 162u && b1 == 159u && b2 >= 192u && b2 <= 199u;
        }

        private static bool IsAwsGameLiftIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFFu;
            uint b1 = (ip >> 16) & 0xFFu;
            if (b0 == 3u && ((b1 >= 64u && b1 <= 79u) || (b1 >= 120u && b1 <= 127u) || (b1 >= 208u && b1 <= 223u))) return true;
            if (b0 == 18u && ((b1 >= 184u && b1 <= 185u) || (b1 >= 192u && b1 <= 199u))) return true;
            if (b0 == 35u && (b1 >= 156u && b1 <= 159u)) return true;
            if (b0 == 52u && ((b1 <= 7u) || (b1 >= 16u && b1 <= 19u) || (b1 >= 28u && b1 <= 29u) || b1 == 57u || (b1 >= 58u && b1 <= 59u))) return true;
            if (b0 == 54u && (b1 == 93u || (b1 >= 72u && b1 <= 79u))) return true;
            return false;
        }

        // =========================================================================
        // Public OpenTcpFlow API (Lazy-Start + Auto-Reconnect)
        // =========================================================================

        public Stream OpenTcpFlow(uint dstIpHostOrder, ushort dstPort, int timeoutMs, CancellationToken ct)
        {
            if (Volatile.Read(ref _disposed) != 0) return null;
            if (dstIpHostOrder == 0u || dstPort == 0) return null;
            if (ct.IsCancellationRequested) return null;

            int effectiveTimeout = Math.Max(1500, Math.Min(timeoutMs > 0 ? timeoutMs : 6000, 15000));
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((effectiveTimeout / 1000.0) * Stopwatch.Frequency);

            for (int attempt = 0; attempt < 2; attempt++)
            {
                if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested) return null;

                int remMs = RemainingMs(deadlineTicks);
                if (remMs <= 200) return null;

                H2Carrier carrier = EnsureCarrier(Math.Min(remMs, 8000), ct);
                if (carrier == null || !carrier.IsOpen)
                    return null;

                remMs = RemainingMs(deadlineTicks);
                if (remMs <= 150 || ct.IsCancellationRequested) return null;

                ushort srcPort = AllocEphemeralPort();
                byte[] dstIpBytes = HostOrderToIpv4Bytes(dstIpHostOrder);
                MasqueTcpTunnelStream flow = new MasqueTcpTunnelStream(
                    this, carrier, carrier.TunnelIpv4, dstIpBytes, dstIpHostOrder, srcPort, dstPort);

                if (!_flows.TryAdd(flow.FlowKey, flow))
                {
                    flow.ForceClose();
                    continue;
                }
                Interlocked.Increment(ref _activeFlows);
                Interlocked.Exchange(ref _lastFlowActivityTicks, DateTime.UtcNow.Ticks);
                EnsureMaintenanceTimerStarted();

                bool handshaked = false;
                try
                {
                    handshaked = flow.PerformHandshake(Math.Min(remMs, 3500), ct);
                }
                catch
                {
                    handshaked = false;
                }

                if (handshaked)
                {
                    return flow;
                }

                RemoveFlow(flow);
                flow.ForceClose();

                // Retry once if the carrier died mid-handshake
                if (!carrier.IsOpen && attempt == 0)
                    continue;
                return null;
            }
            return null;
        }

        public void ResetCarrier()
        {
            H2Carrier old;
            lock (_carrierLock)
            {
                old = _carrier;
                _carrier = null;
            }
            if (old != null)
            {
                old.Close();
            }
            Interlocked.Exchange(ref _lastCarrierFailTicks, 0L);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;

            Timer t = Interlocked.Exchange(ref _maintenanceTimer, null);
            if (t != null)
            {
                try { t.Dispose(); } catch { }
            }

            H2Carrier old;
            lock (_carrierLock)
            {
                old = _carrier;
                _carrier = null;
            }
            if (old != null)
            {
                old.Close();
            }

            foreach (KeyValuePair<ulong, MasqueTcpTunnelStream> kv in _flows)
            {
                try { kv.Value.ForceClose(); } catch { }
            }
            _flows.Clear();
            Interlocked.Exchange(ref _activeFlows, 0L);

            lock (_identityLock)
            {
                if (_identity != null)
                {
                    _identity.Dispose();
                    _identity = null;
                }
            }
        }

        // =========================================================================
        // Carrier Lifecycle, Flow Dispatch & Maintenance
        // =========================================================================

        private H2Carrier EnsureCarrier(int timeoutMs, CancellationToken ct)
        {
            H2Carrier existing = Volatile.Read(ref _carrier);
            if (existing != null && existing.IsOpen)
                return existing;

            long nowTicks = DateTime.UtcNow.Ticks;
            long lastFail = Interlocked.Read(ref _lastCarrierFailTicks);
            if (lastFail > 0 && (nowTicks - lastFail) < CarrierFailCooldownMs * TimeSpan.TicksPerMillisecond)
                return null;

            lock (_carrierLock)
            {
                if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested) return null;
                existing = _carrier;
                if (existing != null && existing.IsOpen)
                    return existing;

                nowTicks = DateTime.UtcNow.Ticks;
                lastFail = Interlocked.Read(ref _lastCarrierFailTicks);
                if (lastFail > 0 && (nowTicks - lastFail) < CarrierFailCooldownMs * TimeSpan.TicksPerMillisecond)
                    return null;

                try
                {
                    MasqueIdentity id = LoadOrEnrollIdentity(Math.Min(timeoutMs, 6500), ct);
                    if (id == null)
                    {
                        Interlocked.Exchange(ref _lastCarrierFailTicks, DateTime.UtcNow.Ticks);
                        return null;
                    }

                    int perEdgeTimeout = Math.Max(2200, Math.Min(timeoutMs, 4500));
                    Exception lastErr = null;
                    for (int i = 0; i < MasqueH2EdgeIps.Length; i++)
                    {
                        if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested) return null;
                        string edgeIp = MasqueH2EdgeIps[i];
                        try
                        {
                            H2Carrier next = H2Carrier.Open(this, id, edgeIp, 443, perEdgeTimeout);
                            Volatile.Write(ref _carrier, next);
                            Interlocked.Exchange(ref _lastCarrierFailTicks, 0L);
                            Interlocked.Exchange(ref _lastFlowActivityTicks, DateTime.UtcNow.Ticks);
                            EnsureMaintenanceTimerStarted();
                            Log("WARP MASQUE H2: туннель поднят (" + edgeIp + ":443 · " + FormatIpv4Bytes(id.TunnelIpv4) + ")");
                            return next;
                        }
                        catch (Exception ex)
                        {
                            lastErr = ex;
                        }
                    }

                    Interlocked.Exchange(ref _lastCarrierFailTicks, DateTime.UtcNow.Ticks);
                    Log("WARP MASQUE H2: не удалось подключиться к шлюзу (" + (lastErr != null ? lastErr.Message : "timeout") + ")");
                    return null;
                }
                catch (Exception ex)
                {
                    Interlocked.Exchange(ref _lastCarrierFailTicks, DateTime.UtcNow.Ticks);
                    Log("WARP MASQUE H2: ошибка инициализации (" + ex.Message + ")");
                    return null;
                }
            }
        }

        private void OnCarrierClosed(H2Carrier dead)
        {
            lock (_carrierLock)
            {
                if (ReferenceEquals(_carrier, dead))
                {
                    Volatile.Write(ref _carrier, null);
                }
            }
            foreach (KeyValuePair<ulong, MasqueTcpTunnelStream> kv in _flows)
            {
                if (ReferenceEquals(kv.Value.Carrier, dead))
                {
                    kv.Value.ForceClose();
                }
            }
        }

        private void RemoveFlow(MasqueTcpTunnelStream flow)
        {
            if (flow == null) return;
            MasqueTcpTunnelStream removed;
            if (_flows.TryRemove(flow.FlowKey, out removed))
            {
                Interlocked.Decrement(ref _activeFlows);
                Interlocked.Exchange(ref _lastFlowActivityTicks, DateTime.UtcNow.Ticks);
            }
        }

        private void AddTransferredBytes(int count)
        {
            if (count > 0)
            {
                Interlocked.Add(ref _bytesTransferred, count);
                Interlocked.Exchange(ref _lastFlowActivityTicks, DateTime.UtcNow.Ticks);
            }
        }

        private void EnsureMaintenanceTimerStarted()
        {
            if (Volatile.Read(ref _maintenanceTimer) != null || Volatile.Read(ref _disposed) != 0)
                return;
            Timer created = new Timer(OnMaintenanceTick, null, 100, 100);
            if (Interlocked.CompareExchange(ref _maintenanceTimer, created, null) != null)
            {
                try { created.Dispose(); } catch { }
            }
        }

        private void OnMaintenanceTick(object state)
        {
            if (Volatile.Read(ref _disposed) != 0) return;

            long nowMs = MonotonicMs();
            if (!_flows.IsEmpty)
            {
                foreach (KeyValuePair<ulong, MasqueTcpTunnelStream> kv in _flows)
                {
                    try { kv.Value.CheckRetransmit(nowMs); } catch { }
                }
                return;
            }

            H2Carrier c = Volatile.Read(ref _carrier);
            if (c != null && c.IsOpen)
            {
                long idleTicks = DateTime.UtcNow.Ticks - Interlocked.Read(ref _lastFlowActivityTicks);
                if (idleTicks >= CarrierIdleCloseSeconds * TimeSpan.TicksPerSecond)
                {
                    lock (_carrierLock)
                    {
                        if (_flows.IsEmpty && ReferenceEquals(_carrier, c))
                        {
                            Volatile.Write(ref _carrier, null);
                            c.Close();
                        }
                    }
                }
            }
        }

        private void DispatchInboundIpv4(byte[] buf, int off, int len, List<MasqueTcpTunnelStream> touchedFlows)
        {
            if (len < 20 || ((buf[off] >> 4) & 0x0F) != 4) return;
            int ihl = (buf[off] & 0x0F) * 4;
            if (ihl < 20 || len < ihl) return;
            if (buf[off + 9] != 6) return; // TCP only
            if (len < ihl + 20) return;

            int tcpOff = off + ihl;
            ushort remotePort = (ushort)(((buf[tcpOff] & 0xFF) << 8) | (buf[tcpOff + 1] & 0xFF));
            ushort localPort = (ushort)(((buf[tcpOff + 2] & 0xFF) << 8) | (buf[tcpOff + 3] & 0xFF));
            uint remoteIp = ReadUInt32Be(buf, off + 12);
            ulong key = MakeFlowKey(remoteIp, remotePort, localPort);

            MasqueTcpTunnelStream flow;
            if (_flows.TryGetValue(key, out flow))
            {
                bool needsDelayedAck = flow.OnInboundSegment(buf, off, ihl, len);
                if (needsDelayedAck && touchedFlows != null)
                {
                    if (!touchedFlows.Contains(flow))
                        touchedFlows.Add(flow);
                }
            }
        }

        private ushort AllocEphemeralPort()
        {
            int p = Interlocked.Increment(ref _nextEphemeralPort);
            if (p > 64500)
            {
                Interlocked.CompareExchange(ref _nextEphemeralPort, 49152, p);
                p = 49152 + ((p & 0x7FFFFFFF) % 15000);
            }
            return (ushort)p;
        }

        private ushort NextIpId()
        {
            return (ushort)(Interlocked.Increment(ref _nextIpId) & 0xFFFF);
        }

        private static ulong MakeFlowKey(uint remoteIpHostOrder, ushort remotePort, ushort localPort)
        {
            return ((ulong)remoteIpHostOrder << 32) | ((ulong)remotePort << 16) | (ulong)localPort;
        }

        private void Log(string message)
        {
            Action<string> cb = _log;
            if (cb != null)
            {
                try { cb(message); } catch { }
            }
        }

        private static long MonotonicMs()
        {
            return (long)(((Stopwatch.GetTimestamp() - ProcessOriginTicks) * 1000.0) / Stopwatch.Frequency);
        }

        private static int RemainingMs(long deadlineTicks)
        {
            long rem = deadlineTicks - Stopwatch.GetTimestamp();
            if (rem <= 0) return 0;
            return (int)((rem * 1000.0) / Stopwatch.Frequency);
        }

        // =========================================================================
        // Cloudflare WARP Enrollment + CNG ECDSA-P256 Identity Persistence
        // =========================================================================

        internal sealed class MasqueIdentity : IDisposable
        {
            public readonly CngKey Key;
            public readonly string KeyUniqueName;
            public readonly byte[] PublicSpki;
            public readonly byte[] PeerSpki;
            public readonly byte[] TunnelIpv4;
            public readonly string AccountId;

            private readonly object _certLock = new object();
            private IntPtr _certContext = IntPtr.Zero;
            private long _certExpiresUtcTicks;

            public MasqueIdentity(
                CngKey key, byte[] pubSpki, byte[] peerSpki, byte[] tunnelIpv4, string accountId)
            {
                Key = key;
                KeyUniqueName = key.UniqueName;
                PublicSpki = pubSpki;
                PeerSpki = peerSpki;
                TunnelIpv4 = tunnelIpv4;
                AccountId = accountId ?? "";
            }

            public IntPtr EnsureClientCertContext()
            {
                lock (_certLock)
                {
                    long now = DateTime.UtcNow.Ticks;
                    if (_certContext != IntPtr.Zero && now < _certExpiresUtcTicks - TimeSpan.FromMinutes(5).Ticks)
                    {
                        return _certContext;
                    }

                    byte[] der = MintSelfSignedCertDer(Key, PublicSpki);
                    IntPtr pCert = NativeSchannel.CertCreateCertificateContext(
                        NativeSchannel.X509_ASN_ENCODING, der, der.Length);
                    if (pCert == IntPtr.Zero)
                        throw new IOException("CertCreateCertificateContext failed: " + Marshal.GetLastWin32Error());

                    NativeSchannel.CRYPT_KEY_PROV_INFO kpi = new NativeSchannel.CRYPT_KEY_PROV_INFO();
                    kpi.pwszContainerName = KeyUniqueName;
                    kpi.pwszProvName = "Microsoft Software Key Storage Provider";
                    kpi.dwProvType = 0;
                    kpi.dwFlags = 0;
                    kpi.dwKeySpec = 0;

                    IntPtr pKpi = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.CRYPT_KEY_PROV_INFO)));
                    try
                    {
                        Marshal.StructureToPtr(kpi, pKpi, false);
                        if (!NativeSchannel.CertSetCertificateContextProperty(
                            pCert, NativeSchannel.CERT_KEY_PROV_INFO_PROP_ID, 0, pKpi))
                        {
                            int err = Marshal.GetLastWin32Error();
                            NativeSchannel.CertFreeCertificateContext(pCert);
                            throw new IOException("CertSetCertificateContextProperty failed: " + err);
                        }
                    }
                    finally
                    {
                        Marshal.DestroyStructure(pKpi, typeof(NativeSchannel.CRYPT_KEY_PROV_INFO));
                        Marshal.FreeHGlobal(pKpi);
                    }

                    if (_certContext != IntPtr.Zero)
                    {
                        NativeSchannel.CertFreeCertificateContext(_certContext);
                    }
                    _certContext = pCert;
                    _certExpiresUtcTicks = now + TimeSpan.FromHours(23).Ticks;
                    return _certContext;
                }
            }

            public void Dispose()
            {
                lock (_certLock)
                {
                    if (_certContext != IntPtr.Zero)
                    {
                        try { NativeSchannel.CertFreeCertificateContext(_certContext); } catch { }
                        _certContext = IntPtr.Zero;
                    }
                }
                if (Key != null)
                {
                    try { Key.Dispose(); } catch { }
                }
            }
        }

        private MasqueIdentity LoadOrEnrollIdentity(int timeoutMs, CancellationToken ct)
        {
            lock (_identityLock)
            {
                if (_identity != null)
                    return _identity;

                MasqueIdentity loaded = TryLoadPersistedIdentity();
                if (loaded != null)
                {
                    _identity = loaded;
                    return loaded;
                }

                if (ct.IsCancellationRequested) return null;
                MasqueIdentity fresh = EnrollFreshIdentity(timeoutMs);
                if (fresh != null)
                {
                    _identity = fresh;
                    TrySavePersistedIdentity(fresh);
                }
                return fresh;
            }
        }

        private MasqueIdentity TryLoadPersistedIdentity()
        {
            try
            {
                if (string.IsNullOrEmpty(_credentialsPath) || !File.Exists(_credentialsPath))
                    return null;
                string json = File.ReadAllText(_credentialsPath, Encoding.UTF8);
                if (string.IsNullOrEmpty(json)) return null;

                string keyName = ExtractJsonString(json, "keyName");
                string pubB64 = ExtractJsonString(json, "pubSpkiB64");
                string peerB64 = ExtractJsonString(json, "peerSpkiB64");
                string tunnelV4 = ExtractJsonString(json, "tunnelIpv4");
                string accountId = ExtractJsonString(json, "accountId");

                if (string.IsNullOrEmpty(keyName) || string.IsNullOrEmpty(pubB64) ||
                    string.IsNullOrEmpty(peerB64) || string.IsNullOrEmpty(tunnelV4))
                    return null;

                byte[] pubSpki = Convert.FromBase64String(pubB64);
                byte[] peerSpki = Convert.FromBase64String(peerB64);
                byte[] ipBytes = ParseIpv4Bytes(tunnelV4);
                if (pubSpki.Length != P256SpkiPrefix.Length + 64 || peerSpki.Length < 32 || ipBytes == null)
                    return null;

                if (!CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider))
                    return null;

                CngKey key = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider);
                try
                {
                    byte[] actualPubSpki = ExportP256PublicSpki(key);
                    if (!ConstantTimeEquals(actualPubSpki, pubSpki))
                    {
                        key.Dispose();
                        return null;
                    }
                    MasqueIdentity id = new MasqueIdentity(key, pubSpki, peerSpki, ipBytes, accountId);
                    id.EnsureClientCertContext();
                    return id;
                }
                catch
                {
                    try { key.Dispose(); } catch { }
                    return null;
                }
            }
            catch
            {
                return null;
            }
        }

        private void TrySavePersistedIdentity(MasqueIdentity id)
        {
            try
            {
                if (id == null || string.IsNullOrEmpty(_credentialsPath)) return;
                string dir = Path.GetDirectoryName(_credentialsPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                StringBuilder sb = new StringBuilder(512);
                sb.Append("{\n");
                sb.Append("  \"version\": 1,\n");
                sb.Append("  \"accountId\": \"").Append(EscapeJson(id.AccountId)).Append("\",\n");
                sb.Append("  \"keyName\": \"").Append(EscapeJson(PersistedKspKeyName)).Append("\",\n");
                sb.Append("  \"pubSpkiB64\": \"").Append(Convert.ToBase64String(id.PublicSpki)).Append("\",\n");
                sb.Append("  \"peerSpkiB64\": \"").Append(Convert.ToBase64String(id.PeerSpki)).Append("\",\n");
                sb.Append("  \"tunnelIpv4\": \"").Append(FormatIpv4Bytes(id.TunnelIpv4)).Append("\",\n");
                sb.Append("  \"enrolledAtUtc\": \"").Append(DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)).Append("\"\n");
                sb.Append("}\n");

                string tmp = _credentialsPath + ".tmp";
                File.WriteAllText(tmp, sb.ToString(), Encoding.UTF8);
                if (File.Exists(_credentialsPath))
                {
                    try { File.Replace(tmp, _credentialsPath, null); return; }
                    catch { }
                }
                File.Copy(tmp, _credentialsPath, true);
                try { File.Delete(tmp); } catch { }
            }
            catch { }
        }

        private MasqueIdentity EnrollFreshIdentity(int timeoutMs)
        {
            CngKeyCreationParameters cp = new CngKeyCreationParameters();
            cp.ExportPolicy = CngExportPolicies.AllowPlaintextExport;
            cp.KeyUsage = CngKeyUsages.Signing;
            cp.KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey;
            cp.Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;

            CngKey key = CngKey.Create(CngAlgorithm.ECDsaP256, PersistedKspKeyName, cp);
            try
            {
                byte[] pubSpki = ExportP256PublicSpki(key);
                byte[] wgDummy = new byte[32];
                using (var rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(wgDummy);
                }

                string regBody = "{"
                    + "\"fcm_token\":\"\","
                    + "\"install_id\":\"\","
                    + "\"tos\":\"2024-06-01T00:00:00.000Z\","
                    + "\"model\":\"PC\","
                    + "\"serial_number\":\"" + Guid.NewGuid().ToString() + "\","
                    + "\"locale\":\"en_US\","
                    + "\"os_version\":\"\","
                    + "\"key\":\"" + Convert.ToBase64String(wgDummy) + "\","
                    + "\"key_type\":\"curve25519\","
                    + "\"tunnel_type\":\"wireguard\""
                    + "}";

                int apiTimeout = Math.Max(2500, Math.Min(timeoutMs, 5000));
                string regResp = CallCloudflareApi("POST", "/v0a4471/reg", null, regBody, apiTimeout);
                string accountId = ExtractJsonString(regResp, "id");
                string token = ExtractJsonString(regResp, "token");
                if (string.IsNullOrEmpty(accountId) || string.IsNullOrEmpty(token))
                    throw new IOException("WARP enrollment missing id/token");

                string patchBody = "{"
                    + "\"key\":\"" + Convert.ToBase64String(pubSpki) + "\","
                    + "\"key_type\":\"secp256r1\","
                    + "\"tunnel_type\":\"masque\""
                    + "}";
                string patchResp = CallCloudflareApi("PATCH", "/v0a4471/reg/" + accountId, token, patchBody, apiTimeout);

                string tunnelV4Str = null;
                int addrIdx = patchResp.IndexOf("\"addresses\"", StringComparison.Ordinal);
                if (addrIdx >= 0)
                {
                    tunnelV4Str = ExtractJsonString(patchResp.Substring(addrIdx), "v4");
                }
                byte[] tunnelIp = ParseIpv4Bytes(tunnelV4Str);
                if (tunnelIp == null)
                {
                    tunnelIp = new byte[] { 172, 16, 0, 2 };
                }

                string peerPubPem = ExtractJsonString(patchResp, "public_key");
                if (string.IsNullOrEmpty(peerPubPem))
                    throw new IOException("WARP masque patch missing peer public_key");

                string cleanPeer = peerPubPem
                    .Replace("\\n", "")
                    .Replace("\r", "")
                    .Replace("\n", "")
                    .Replace("-----BEGIN PUBLIC KEY-----", "")
                    .Replace("-----END PUBLIC KEY-----", "")
                    .Replace(" ", "")
                    .Trim();
                byte[] peerSpki = Convert.FromBase64String(cleanPeer);
                if (peerSpki.Length < 32)
                    throw new IOException("WARP masque peer SPKI invalid");

                MasqueIdentity id = new MasqueIdentity(key, pubSpki, peerSpki, tunnelIp, accountId);
                id.EnsureClientCertContext();
                return id;
            }
            catch
            {
                try { key.Dispose(); } catch { }
                throw;
            }
        }

        private static byte[] ExportP256PublicSpki(CngKey key)
        {
            byte[] pubBlob = key.Export(CngKeyBlobFormat.EccPublicBlob);
            if (pubBlob == null || pubBlob.Length < 72)
                throw new CryptographicException("Unexpected CNG P-256 public blob length.");
            byte[] spki = new byte[P256SpkiPrefix.Length + 64];
            Buffer.BlockCopy(P256SpkiPrefix, 0, spki, 0, P256SpkiPrefix.Length);
            Buffer.BlockCopy(pubBlob, 8, spki, P256SpkiPrefix.Length, 64);
            return spki;
        }

        private static string CallCloudflareApi(string method, string path, string bearer, string jsonBody, int timeoutMs)
        {
            List<string> candidateIps = new List<string>(4);
            try
            {
                IPAddress[] resolved = DohResolver.Resolve(CfApiHost, 1500);
                if (resolved != null)
                {
                    for (int i = 0; i < resolved.Length; i++)
                    {
                        if (resolved[i] != null && resolved[i].AddressFamily == AddressFamily.InterNetwork)
                        {
                            string s = resolved[i].ToString();
                            if (!candidateIps.Contains(s)) candidateIps.Add(s);
                        }
                    }
                }
            }
            catch { }

            for (int i = 0; i < CfApiFallbackIps.Length; i++)
            {
                if (!candidateIps.Contains(CfApiFallbackIps[i]))
                    candidateIps.Add(CfApiFallbackIps[i]);
            }

            byte[] bodyBytes = Encoding.UTF8.GetBytes(jsonBody);
            StringBuilder reqSb = new StringBuilder(320);
            reqSb.Append(method).Append(' ').Append(path).Append(" HTTP/1.1\r\n");
            reqSb.Append("Host: ").Append(CfApiHost).Append("\r\n");
            reqSb.Append("User-Agent: WARP for Android\r\n");
            reqSb.Append("CF-Client-Version: a-6.35-4471\r\n");
            reqSb.Append("Content-Type: application/json; charset=UTF-8\r\n");
            if (!string.IsNullOrEmpty(bearer))
            {
                reqSb.Append("Authorization: Bearer ").Append(bearer).Append("\r\n");
            }
            reqSb.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
            reqSb.Append("Connection: close\r\n\r\n");
            byte[] reqHdr = Encoding.ASCII.GetBytes(reqSb.ToString());

            Exception lastErr = null;
            int maxIps = Math.Min(candidateIps.Count, 3);
            for (int i = 0; i < maxIps; i++)
            {
                string ipStr = candidateIps[i];
                for (int mode = 0; mode < 2; mode++)
                {
                    bool useOob = (mode == 0);
                    Socket raw = null;
                    try
                    {
                        raw = DialPhysicalTcp(IPAddress.Parse(ipStr), 443, Math.Min(timeoutMs, 3000));
                        if (raw == null) continue;
                        raw.ReceiveTimeout = timeoutMs;
                        raw.SendTimeout = timeoutMs;

                        using (var splitStream = new SplitClientHelloStream(raw, CfApiHost, useOob))
                        using (var ssl = new SslStream(splitStream, false))
                        {
                            SslProtocols protos = SslProtocols.Tls12 | (SslProtocols)12288; // TLS 1.2 + TLS 1.3
                            try
                            {
                                ssl.AuthenticateAsClient(CfApiHost, null, protos, false);
                            }
                            catch (ArgumentException)
                            {
                                ssl.AuthenticateAsClient(CfApiHost, null, SslProtocols.Tls12, false);
                            }
                            ssl.Write(reqHdr, 0, reqHdr.Length);
                            ssl.Write(bodyBytes, 0, bodyBytes.Length);
                            ssl.Flush();
                            return ReadHttp1ResponseBody(ssl);
                        }
                    }
                    catch (Exception ex)
                    {
                        lastErr = ex;
                    }
                    finally
                    {
                        if (raw != null) { try { raw.Close(); } catch { } }
                    }
                }
            }

            throw lastErr != null ? lastErr : new IOException("Cloudflare WARP API unreachable");
        }

        private static string ReadHttp1ResponseBody(Stream stream)
        {
            MemoryStream raw = new MemoryStream(2048);
            byte[] buf = new byte[4096];
            int n;
            while ((n = stream.Read(buf, 0, buf.Length)) > 0)
            {
                raw.Write(buf, 0, n);
                if (raw.Length > 262144) break;
            }
            byte[] all = raw.ToArray();
            int sep = FindCrlfCrlf(all);
            if (sep < 0)
                throw new IOException("Malformed HTTP/1.1 response from Cloudflare API");

            string headerText = Encoding.ASCII.GetString(all, 0, sep);
            int firstNl = headerText.IndexOf('\n');
            string statusLine = firstNl > 0 ? headerText.Substring(0, firstNl).Trim() : headerText.Trim();
            string[] parts = statusLine.Split(' ');
            int statusCode = 0;
            if (parts.Length >= 2) int.TryParse(parts[1], out statusCode);
            if (statusCode < 200 || statusCode >= 300)
                throw new IOException("Cloudflare WARP API HTTP " + statusCode);

            bool chunked = headerText.IndexOf("transfer-encoding:", StringComparison.OrdinalIgnoreCase) >= 0 &&
                           headerText.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0;

            int bodyStart = sep + 4;
            if (!chunked)
            {
                return Encoding.UTF8.GetString(all, bodyStart, all.Length - bodyStart);
            }

            MemoryStream decoded = new MemoryStream(all.Length - bodyStart);
            int pos = bodyStart;
            while (pos < all.Length)
            {
                int lineEnd = FindCrlf(all, pos);
                if (lineEnd < 0) break;
                string lenStr = Encoding.ASCII.GetString(all, pos, lineEnd - pos).Trim();
                int semi = lenStr.IndexOf(';');
                if (semi >= 0) lenStr = lenStr.Substring(0, semi).Trim();
                int chunkLen;
                if (!int.TryParse(lenStr, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out chunkLen) || chunkLen <= 0)
                    break;
                pos = lineEnd + 2;
                int take = Math.Min(chunkLen, all.Length - pos);
                decoded.Write(all, pos, take);
                pos += take + 2;
            }
            return Encoding.UTF8.GetString(decoded.ToArray());
        }

        // =========================================================================
        // Physical-NIC Outbound Dial + ClientHello DPI Splitter
        // =========================================================================

        private static Socket DialPhysicalTcp(IPAddress dstIp, int dstPort, int timeoutMs)
        {
            Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                try { s.NoDelay = true; } catch { }
                try { s.ReceiveBufferSize = KernelSocketBufSize; s.SendBufferSize = KernelSocketBufSize; } catch { }
                try { s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true); } catch { }

                if (PhysicalInterfaceRouter.ActivePhysicalIpv4IfIndex > 0)
                {
                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, dstIp);
                }
                else
                {
                    int physV4, physV6;
                    string physName;
                    if (PhysicalInterfaceRouter.FindPhysicalInternetInterface(out physV4, out physV6, out physName) && physV4 > 0)
                    {
                        try
                        {
                            int netOrderIf = IPAddress.HostToNetworkOrder(physV4);
                            s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)WintunNative.IpUnicastIfSocketOption, netOrderIf);
                        }
                        catch { }
                    }
                }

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

        private static void SendDesyncedClientHello(Socket s, byte[] data, int off, int len, string sni, bool usePreHeaderOob)
        {
            if (len >= 9 && data[off] == 0x16 && data[off + 1] == 0x03 && data[off + 5] == 0x01)
            {
                int recLen = ((data[off + 3] & 0xFF) << 8) | (data[off + 4] & 0xFF);
                int endRec = 5 + recLen;
                if (endRec <= len && endRec > 9)
                {
                    int cut = 5 + Math.Min(40, recLen / 2);
                    if (!string.IsNullOrEmpty(sni))
                    {
                        byte[] hostBytes = Encoding.ASCII.GetBytes(sni);
                        int idx = IndexOfBytes(data, off + 5, off + endRec, hostBytes);
                        if (idx >= off + 5)
                        {
                            cut = (idx - off) + Math.Max(1, hostBytes.Length / 2);
                        }
                    }

                    byte vMaj = data[off + 1];
                    byte vMin = data[off + 2];

                    if (usePreHeaderOob)
                    {
                        byte oobByte = PolymorphicStealthCodec.NextNonZeroOobByte();
                        s.Send(new byte[] { oobByte }, 0, 1, SocketFlags.OutOfBand);
                        TlsDpiSplitter.WaitMicroFlush(250);

                        int len1 = cut - 5;
                        int len2 = endRec - cut;
                        byte[] r1 = new byte[5 + len1];
                        r1[0] = 0x16; r1[1] = vMaj; r1[2] = vMin;
                        r1[3] = (byte)((len1 >> 8) & 0xFF); r1[4] = (byte)(len1 & 0xFF);
                        Buffer.BlockCopy(data, off + 5, r1, 5, len1);

                        int trailing = len - endRec;
                        byte[] r2 = new byte[5 + len2 + trailing];
                        r2[0] = 0x16; r2[1] = vMaj; r2[2] = vMin;
                        r2[3] = (byte)((len2 >> 8) & 0xFF); r2[4] = (byte)(len2 & 0xFF);
                        Buffer.BlockCopy(data, off + cut, r2, 5, len2);
                        if (trailing > 0)
                        {
                            Buffer.BlockCopy(data, off + endRec, r2, 5 + len2, trailing);
                        }

                        SendAllRaw(s, r1, 0, r1.Length);
                        SendAllRaw(s, r2, 0, r2.Length);
                        return;
                    }
                    else
                    {
                        // HelloRecordSplit fallback (<=128B TLS records + exact SNI midpoint cut, 0 OOB)
                        for (int start = 5; start < endRec; )
                        {
                            int end = Math.Min(start + 128, endRec);
                            if (start < cut && cut < end) end = cut;
                            int chunk = end - start;
                            byte[] seg = new byte[5 + chunk];
                            seg[0] = 0x16; seg[1] = vMaj; seg[2] = vMin;
                            seg[3] = (byte)((chunk >> 8) & 0xFF); seg[4] = (byte)(chunk & 0xFF);
                            Buffer.BlockCopy(data, off + start, seg, 5, chunk);
                            SendAllRaw(s, seg, 0, seg.Length);
                            start = end;
                            if (start < endRec) TlsDpiSplitter.WaitMicroFlush(200);
                        }
                        if (endRec < len)
                        {
                            SendAllRaw(s, data, off + endRec, len - endRec);
                        }
                        return;
                    }
                }
            }
            SendAllRaw(s, data, off, len);
        }

        private static void SendAllRaw(Socket s, byte[] buf, int off, int len)
        {
            int sent = 0;
            while (sent < len)
            {
                int n = s.Send(buf, off + sent, len - sent, SocketFlags.None);
                if (n <= 0) throw new IOException("Socket closed during send");
                sent += n;
            }
        }

        private sealed class SplitClientHelloStream : Stream
        {
            private readonly Socket _sock;
            private readonly string _sni;
            private readonly bool _useOob;
            private bool _firstDone;

            public SplitClientHelloStream(Socket sock, string sni, bool useOob)
            {
                _sock = sock;
                _sni = sni;
                _useOob = useOob;
            }

            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return true; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) { return _sock.Receive(buffer, offset, count, SocketFlags.None); }
            public override void Write(byte[] buffer, int offset, int count)
            {
                if (!_firstDone)
                {
                    _firstDone = true;
                    SendDesyncedClientHello(_sock, buffer, offset, count, _sni, _useOob);
                    return;
                }
                SendAllRaw(_sock, buffer, offset, count);
            }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
        }

        // =========================================================================
        // Schannel ALPN "h2" mTLS + HTTP/2 cf-connect-ip Carrier
        // =========================================================================

        internal sealed class H2Carrier
        {
            private readonly WarpMasqueH2Client _owner;
            private readonly Socket _sock;
            private readonly byte[] _tunnelIpv4;
            private readonly object _writeLock = new object();
            private readonly object _h2WndLock = new object();

            private NativeSchannel.SecHandle _hCred;
            private NativeSchannel.SecHandle _hCtx;
            private bool _hasCred;
            private bool _hasCtx;
            private NativeSchannel.SecPkgContext_StreamSizes _streamSizes;

            private byte[] _tlsRxBuf = new byte[65536];
            private int _tlsRxLen;
            private byte[] _plainBuf = new byte[65536];
            private int _plainOff;
            private int _plainLen;
            private byte[] _capsuleBuf = new byte[65536];
            private int _capsuleOff;
            private int _capsuleLen;
            private byte[] _h2HdrScratch = new byte[9];
            private byte[] _h2PayloadScratch = new byte[16384];
            private byte[] _txEncScratch;

            private long _h2ConnSendWnd = 65535L;
            private long _h2StreamSendWnd = 65535L;
            private int _h2MaxFrameSize = 16384;
            private int _h2PendingRxCredit;

            private int _open = 1;
            private int _closedCleaned;

            public bool IsOpen { get { return Volatile.Read(ref _open) != 0; } }
            public byte[] TunnelIpv4 { get { return _tunnelIpv4; } }

            private H2Carrier(
                WarpMasqueH2Client owner,
                Socket sock,
                byte[] tunnelIpv4,
                NativeSchannel.SecHandle hCred,
                NativeSchannel.SecHandle hCtx,
                NativeSchannel.SecPkgContext_StreamSizes sizes,
                byte[] leftoverTlsBuf,
                int leftoverTlsLen)
            {
                _owner = owner;
                _sock = sock;
                _tunnelIpv4 = tunnelIpv4;
                _hCred = hCred;
                _hCtx = hCtx;
                _hasCred = true;
                _hasCtx = true;
                _streamSizes = sizes;
                if (leftoverTlsLen > 0)
                {
                    Buffer.BlockCopy(leftoverTlsBuf, 0, _tlsRxBuf, 0, leftoverTlsLen);
                    _tlsRxLen = leftoverTlsLen;
                }
                int maxPlain = Math.Min(16384, (int)Math.Max(4096u, sizes.cbMaximumMessage));
                _txEncScratch = new byte[(int)sizes.cbHeader + maxPlain + (int)sizes.cbTrailer];
            }

            public static H2Carrier Open(WarpMasqueH2Client owner, MasqueIdentity id, string edgeIp, int port, int timeoutMs)
            {
                Exception lastErr = null;
                for (int mode = 0; mode < 2; mode++)
                {
                    bool useOob = (mode == 0);
                    try
                    {
                        return OpenWithMode(owner, id, edgeIp, port, timeoutMs, useOob);
                    }
                    catch (Exception ex)
                    {
                        lastErr = ex;
                    }
                }
                throw lastErr != null ? lastErr : new IOException("MASQUE H2 carrier failed for " + edgeIp);
            }

            private static H2Carrier OpenWithMode(
                WarpMasqueH2Client owner, MasqueIdentity id, string edgeIp, int port, int timeoutMs, bool useOob)
            {
                IntPtr pCert = id.EnsureClientCertContext();
                NativeSchannel.SecHandle hCred = default(NativeSchannel.SecHandle);
                NativeSchannel.SecHandle hCtx = default(NativeSchannel.SecHandle);
                bool hasCred = false;
                bool hasCtx = false;
                Socket sock = null;
                bool ok = false;

                try
                {
                    IntPtr paCred = Marshal.AllocHGlobal(IntPtr.Size);
                    try
                    {
                        Marshal.WriteIntPtr(paCred, pCert);
                        NativeSchannel.SCHANNEL_CRED cred = new NativeSchannel.SCHANNEL_CRED();
                        cred.dwVersion = 4;
                        cred.cCreds = 1;
                        cred.paCred = paCred;
                        cred.grbitEnabledProtocols = 0; // OS default (TLS 1.3 + TLS 1.2)
                        cred.dwFlags = NativeSchannel.SCH_CRED_NO_DEFAULT_CREDS |
                                       NativeSchannel.SCH_CRED_MANUAL_CRED_VALIDATION |
                                       NativeSchannel.SCH_CRED_NO_SERVERNAME_CHECK |
                                       NativeSchannel.SCH_USE_STRONG_CRYPTO;

                        long exp;
                        int st = NativeSchannel.AcquireCredentialsHandleW(
                            null,
                            "Microsoft Unified Security Protocol Provider",
                            NativeSchannel.SECPKG_CRED_OUTBOUND,
                            IntPtr.Zero,
                            ref cred,
                            IntPtr.Zero,
                            IntPtr.Zero,
                            out hCred,
                            out exp);
                        if (st != 0)
                            throw new IOException("AcquireCredentialsHandleW failed: 0x" + st.ToString("X8"));
                        hasCred = true;
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(paCred);
                    }

                    sock = DialPhysicalTcp(IPAddress.Parse(edgeIp), port, Math.Min(timeoutMs, 3000));
                    if (sock == null)
                        throw new IOException("TCP connect timeout to " + edgeIp + ":" + port);
                    sock.ReceiveTimeout = timeoutMs;
                    sock.SendTimeout = timeoutMs;

                    byte[] rxBuf = new byte[65536];
                    int rxLen = 0;
                    RunSchannelClientHandshake(sock, ref hCred, ref hCtx, ref hasCtx, rxBuf, ref rxLen, EdgeSni, "h2", useOob);

                    // Verify ALPN "h2" and pinned peer SPKI
                    VerifyNegotiatedAlpn(ref hCtx, "h2");
                    VerifyRemoteCertSpkiPin(ref hCtx, id.PeerSpki);

                    NativeSchannel.SecPkgContext_StreamSizes sizes = QueryStreamSizes(ref hCtx);

                    H2Carrier carrier = new H2Carrier(owner, sock, id.TunnelIpv4, hCred, hCtx, sizes, rxBuf, rxLen);
                    hasCred = false; // ownership transferred
                    hasCtx = false;
                    sock = null;

                    carrier.PerformH2ConnectIp(timeoutMs);

                    try { carrier._sock.ReceiveTimeout = 18000; carrier._sock.SendTimeout = 10000; } catch { }
                    Thread rxThread = new Thread(carrier.ReadLoop);
                    rxThread.IsBackground = true;
                    rxThread.Name = "NetPulse-WarpMasqueH2-Rx";
                    rxThread.Start();

                    ok = true;
                    return carrier;
                }
                finally
                {
                    if (!ok)
                    {
                        if (hasCtx) { try { NativeSchannel.DeleteSecurityContext(ref hCtx); } catch { } }
                        if (hasCred) { try { NativeSchannel.FreeCredentialsHandle(ref hCred); } catch { } }
                        if (sock != null) { try { sock.Close(); } catch { } }
                    }
                }
            }

            private static void RunSchannelClientHandshake(
                Socket sock,
                ref NativeSchannel.SecHandle hCred,
                ref NativeSchannel.SecHandle hCtx,
                ref bool hasCtx,
                byte[] rxBuf,
                ref int rxLen,
                string targetSni,
                string alpnProto,
                bool useOob)
            {
                byte[] alpnBuf = BuildAlpnSecBuffer(alpnProto);
                GCHandle alpnPin = GCHandle.Alloc(alpnBuf, GCHandleType.Pinned);
                uint flags = NativeSchannel.ISC_REQ_SEQUENCE_DETECT |
                             NativeSchannel.ISC_REQ_REPLAY_DETECT |
                             NativeSchannel.ISC_REQ_CONFIDENTIALITY |
                             NativeSchannel.ISC_REQ_ALLOCATE_MEMORY |
                             NativeSchannel.ISC_REQ_STREAM |
                             NativeSchannel.ISC_REQ_MANUAL_CRED_VALIDATION |
                             NativeSchannel.ISC_REQ_USE_SUPPLIED_CREDS;
                bool firstSend = true;
                int szBuf = Marshal.SizeOf(typeof(NativeSchannel.SecBuffer));

                try
                {
                    for (int iter = 0; iter < 32; iter++)
                    {
                        NativeSchannel.SecBuffer[] inBufs;
                        GCHandle rxPin = default(GCHandle);
                        if (!hasCtx)
                        {
                            inBufs = new NativeSchannel.SecBuffer[]
                            {
                                new NativeSchannel.SecBuffer
                                {
                                    cbBuffer = alpnBuf.Length,
                                    BufferType = NativeSchannel.SECBUFFER_APPLICATION_PROTOCOLS,
                                    pvBuffer = alpnPin.AddrOfPinnedObject()
                                }
                            };
                        }
                        else
                        {
                            rxPin = GCHandle.Alloc(rxBuf, GCHandleType.Pinned);
                            inBufs = new NativeSchannel.SecBuffer[]
                            {
                                new NativeSchannel.SecBuffer
                                {
                                    cbBuffer = rxLen,
                                    BufferType = NativeSchannel.SECBUFFER_TOKEN,
                                    pvBuffer = rxPin.AddrOfPinnedObject()
                                },
                                new NativeSchannel.SecBuffer
                                {
                                    cbBuffer = 0,
                                    BufferType = NativeSchannel.SECBUFFER_EMPTY,
                                    pvBuffer = IntPtr.Zero
                                }
                            };
                        }

                        NativeSchannel.SecBuffer[] outBufs = new NativeSchannel.SecBuffer[]
                        {
                            new NativeSchannel.SecBuffer { cbBuffer = 0, BufferType = NativeSchannel.SECBUFFER_TOKEN, pvBuffer = IntPtr.Zero },
                            new NativeSchannel.SecBuffer { cbBuffer = 0, BufferType = NativeSchannel.SECBUFFER_ALERT, pvBuffer = IntPtr.Zero }
                        };

                        GCHandle inArrPin = GCHandle.Alloc(inBufs, GCHandleType.Pinned);
                        GCHandle outArrPin = GCHandle.Alloc(outBufs, GCHandleType.Pinned);
                        try
                        {
                            NativeSchannel.SecBufferDesc inDesc = new NativeSchannel.SecBufferDesc
                            {
                                ulVersion = NativeSchannel.SECBUFFER_VERSION,
                                cBuffers = inBufs.Length,
                                pBuffers = inArrPin.AddrOfPinnedObject()
                            };
                            NativeSchannel.SecBufferDesc outDesc = new NativeSchannel.SecBufferDesc
                            {
                                ulVersion = NativeSchannel.SECBUFFER_VERSION,
                                cBuffers = outBufs.Length,
                                pBuffers = outArrPin.AddrOfPinnedObject()
                            };

                            IntPtr pIn = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.SecBufferDesc)));
                            IntPtr pCtx = IntPtr.Zero;
                            int rc;
                            uint attrs;
                            long exp;
                            try
                            {
                                Marshal.StructureToPtr(inDesc, pIn, false);
                                if (hasCtx)
                                {
                                    pCtx = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.SecHandle)));
                                    Marshal.StructureToPtr(hCtx, pCtx, false);
                                }
                                rc = NativeSchannel.InitializeSecurityContextW(
                                    ref hCred, pCtx, targetSni, flags, 0,
                                    NativeSchannel.SECURITY_NATIVE_DREP, pIn, 0,
                                    ref hCtx, ref outDesc, out attrs, out exp);
                            }
                            finally
                            {
                                Marshal.FreeHGlobal(pIn);
                                if (pCtx != IntPtr.Zero) Marshal.FreeHGlobal(pCtx);
                            }

                            if (!hasCtx && (rc == NativeSchannel.SEC_I_CONTINUE_NEEDED || rc == NativeSchannel.SEC_E_OK))
                            {
                                hasCtx = true;
                            }

                            for (int i = 0; i < outBufs.Length; i++)
                            {
                                outBufs[i] = (NativeSchannel.SecBuffer)Marshal.PtrToStructure(
                                    new IntPtr(outArrPin.AddrOfPinnedObject().ToInt64() + i * szBuf),
                                    typeof(NativeSchannel.SecBuffer));
                            }
                            for (int i = 0; i < inBufs.Length; i++)
                            {
                                inBufs[i] = (NativeSchannel.SecBuffer)Marshal.PtrToStructure(
                                    new IntPtr(inArrPin.AddrOfPinnedObject().ToInt64() + i * szBuf),
                                    typeof(NativeSchannel.SecBuffer));
                            }

                            if (outBufs[0].cbBuffer > 0 && outBufs[0].pvBuffer != IntPtr.Zero)
                            {
                                byte[] token = new byte[outBufs[0].cbBuffer];
                                Marshal.Copy(outBufs[0].pvBuffer, token, 0, token.Length);
                                NativeSchannel.FreeContextBuffer(outBufs[0].pvBuffer);
                                if (firstSend)
                                {
                                    firstSend = false;
                                    SendDesyncedClientHello(sock, token, 0, token.Length, targetSni, useOob);
                                }
                                else
                                {
                                    SendAllRaw(sock, token, 0, token.Length);
                                }
                            }
                            if (outBufs[1].pvBuffer != IntPtr.Zero)
                            {
                                NativeSchannel.FreeContextBuffer(outBufs[1].pvBuffer);
                            }

                            int extra = (hasCtx && inBufs.Length > 1 && inBufs[1].BufferType == NativeSchannel.SECBUFFER_EXTRA)
                                ? inBufs[1].cbBuffer
                                : 0;

                            if (rc == NativeSchannel.SEC_E_OK)
                            {
                                if (extra > 0 && extra <= rxLen)
                                {
                                    Buffer.BlockCopy(rxBuf, rxLen - extra, rxBuf, 0, extra);
                                    rxLen = extra;
                                }
                                else
                                {
                                    rxLen = 0;
                                }
                                return;
                            }

                            if (rc == NativeSchannel.SEC_E_INCOMPLETE_MESSAGE)
                            {
                                if (rxLen >= rxBuf.Length)
                                    throw new IOException("TLS handshake buffer overflow");
                                int n = sock.Receive(rxBuf, rxLen, rxBuf.Length - rxLen, SocketFlags.None);
                                if (n <= 0) throw new IOException("EOF during TLS handshake");
                                rxLen += n;
                                continue;
                            }

                            if (rc == NativeSchannel.SEC_I_CONTINUE_NEEDED)
                            {
                                if (extra > 0 && extra <= rxLen)
                                {
                                    Buffer.BlockCopy(rxBuf, rxLen - extra, rxBuf, 0, extra);
                                    rxLen = extra;
                                }
                                else
                                {
                                    rxLen = 0;
                                }
                                if (rxLen == 0)
                                {
                                    int n = sock.Receive(rxBuf, 0, rxBuf.Length, SocketFlags.None);
                                    if (n <= 0) throw new IOException("EOF waiting TLS server flight");
                                    rxLen = n;
                                }
                                continue;
                            }

                            throw new IOException("Schannel handshake failed: 0x" + rc.ToString("X8"));
                        }
                        finally
                        {
                            inArrPin.Free();
                            outArrPin.Free();
                            if (rxPin.IsAllocated) rxPin.Free();
                        }
                    }
                    throw new IOException("Schannel handshake exceeded max rounds");
                }
                finally
                {
                    alpnPin.Free();
                }
            }

            private static void VerifyNegotiatedAlpn(ref NativeSchannel.SecHandle hCtx, string expected)
            {
                IntPtr pAlpn = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.SecPkgContext_ApplicationProtocol)));
                try
                {
                    int rc = NativeSchannel.QueryContextAttributes(ref hCtx, NativeSchannel.SECPKG_ATTR_APPLICATION_PROTOCOL, pAlpn);
                    if (rc != 0)
                        throw new IOException("QueryContextAttributes(ALPN) failed: 0x" + rc.ToString("X8"));
                    NativeSchannel.SecPkgContext_ApplicationProtocol ap =
                        (NativeSchannel.SecPkgContext_ApplicationProtocol)Marshal.PtrToStructure(
                            pAlpn, typeof(NativeSchannel.SecPkgContext_ApplicationProtocol));
                    string negotiated = ap.ProtocolIdSize > 0
                        ? Encoding.ASCII.GetString(ap.ProtocolId, 0, ap.ProtocolIdSize)
                        : "";
                    if (!string.Equals(negotiated, expected, StringComparison.Ordinal))
                        throw new IOException("ALPN mismatch: expected '" + expected + "', got '" + negotiated + "'");
                }
                finally
                {
                    Marshal.FreeHGlobal(pAlpn);
                }
            }

            private static void VerifyRemoteCertSpkiPin(ref NativeSchannel.SecHandle hCtx, byte[] expectedPeerSpki)
            {
                IntPtr pCertPtr = Marshal.AllocHGlobal(IntPtr.Size);
                try
                {
                    int rc = NativeSchannel.QueryContextAttributes(ref hCtx, NativeSchannel.SECPKG_ATTR_REMOTE_CERT_CONTEXT, pCertPtr);
                    if (rc != 0)
                        throw new IOException("QueryContextAttributes(REMOTE_CERT) failed: 0x" + rc.ToString("X8"));
                    IntPtr pRemoteCert = Marshal.ReadIntPtr(pCertPtr);
                    if (pRemoteCert == IntPtr.Zero)
                        throw new IOException("Empty remote MASQUE certificate");
                    try
                    {
                        using (X509Certificate2 cert = new X509Certificate2(pRemoteCert))
                        {
                            byte[] gotSpki = ExtractSpkiFromX509Der(cert.RawData);
                            if (gotSpki == null || !ConstantTimeEquals(gotSpki, expectedPeerSpki))
                                throw new IOException("MASQUE edge SPKI pin mismatch");
                        }
                    }
                    finally
                    {
                        NativeSchannel.CertFreeCertificateContext(pRemoteCert);
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pCertPtr);
                }
            }

            private static NativeSchannel.SecPkgContext_StreamSizes QueryStreamSizes(ref NativeSchannel.SecHandle hCtx)
            {
                IntPtr pSizes = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.SecPkgContext_StreamSizes)));
                try
                {
                    int rc = NativeSchannel.QueryContextAttributes(ref hCtx, NativeSchannel.SECPKG_ATTR_STREAM_SIZES, pSizes);
                    if (rc != 0)
                        throw new IOException("QueryContextAttributes(STREAM_SIZES) failed: 0x" + rc.ToString("X8"));
                    return (NativeSchannel.SecPkgContext_StreamSizes)Marshal.PtrToStructure(
                        pSizes, typeof(NativeSchannel.SecPkgContext_StreamSizes));
                }
                finally
                {
                    Marshal.FreeHGlobal(pSizes);
                }
            }

            private void PerformH2ConnectIp(int timeoutMs)
            {
                // Send H2 preface + SETTINGS + Stream 0 WINDOW_UPDATE (+16 MB) + Stream 1 CONNECT cf-connect-ip
                using (MemoryStream ms = new MemoryStream(256))
                {
                    ms.Write(H2Preface, 0, H2Preface.Length);

                    byte[] settings = new byte[30];
                    PutH2Setting(settings, 0, 0x2, 0);                        // ENABLE_PUSH = 0
                    PutH2Setting(settings, 6, 0x4, H2InitialStreamWindow);    // INITIAL_WINDOW_SIZE = 16 MB
                    PutH2Setting(settings, 12, 0x5, 16384);                   // MAX_FRAME_SIZE = 16 KB
                    PutH2Setting(settings, 18, 0x6, 10485760);                // MAX_HEADER_LIST_SIZE
                    PutH2Setting(settings, 24, 0x8, 1);                       // ENABLE_CONNECT_PROTOCOL = 1
                    WriteH2Frame(ms, 0x4, 0x0, 0, settings, 0, settings.Length);

                    byte[] connInc = new byte[4];
                    WriteUInt32Be(connInc, 0, (uint)(H2InitialStreamWindow - 65535));
                    WriteH2Frame(ms, 0x8, 0x0, 0, connInc, 0, 4);

                    using (MemoryStream hdrs = new MemoryStream(160))
                    {
                        WriteHpackLiteral(hdrs, ":authority", "cloudflareaccess.com:443");
                        WriteHpackLiteral(hdrs, ":method", "CONNECT");
                        WriteHpackLiteral(hdrs, "cf-connect-proto", "cf-connect-ip");
                        WriteHpackLiteral(hdrs, "pq-enabled", "false");
                        WriteHpackLiteral(hdrs, "accept-encoding", "gzip");
                        byte[] hb = hdrs.ToArray();
                        WriteH2Frame(ms, 0x1, 0x4, 1, hb, 0, hb.Length);
                    }

                    byte[] initBytes = ms.ToArray();
                    lock (_writeLock)
                    {
                        SendPlainEncryptedLocked(initBytes, 0, initBytes.Length);
                    }
                }

                long deadline = Stopwatch.GetTimestamp() + (long)((timeoutMs / 1000.0) * Stopwatch.Frequency);
                while (true)
                {
                    if (Stopwatch.GetTimestamp() > deadline)
                        throw new IOException("H2 cf-connect-ip CONNECT response timeout");

                    byte fType, fFlags;
                    int fSid, fLen;
                    byte[] fPayload = ReadH2Frame(out fType, out fFlags, out fSid, out fLen);

                    if (fType == 0x4) // SETTINGS
                    {
                        if ((fFlags & 0x1) == 0)
                        {
                            ApplyPeerH2Settings(fPayload, fLen);
                            SendH2Frame(0x4, 0x1, 0, null, 0, 0);
                        }
                    }
                    else if (fType == 0x8) // WINDOW_UPDATE
                    {
                        if (fLen >= 4)
                        {
                            int inc = (int)(ReadUInt32Be(fPayload, 0) & 0x7FFFFFFFu);
                            ApplyPeerH2WindowUpdate(fSid, inc);
                        }
                    }
                    else if (fType == 0x6 && (fFlags & 0x1) == 0 && fLen == 8) // PING
                    {
                        SendH2Frame(0x6, 0x1, 0, fPayload, 0, 8);
                    }
                    else if (fType == 0x1 && fSid == 1) // HEADERS on stream 1
                    {
                        int status = ParseHpackStatusCode(fPayload, fLen);
                        if (status != 200)
                            throw new IOException("MASQUE H2 CONNECT status=" + status);
                        return;
                    }
                    else if (fType == 0x3 && fSid == 1)
                    {
                        throw new IOException("MASQUE H2 RST_STREAM on CONNECT");
                    }
                    else if (fType == 0x7)
                    {
                        throw new IOException("MASQUE H2 GOAWAY on CONNECT");
                    }
                }
            }

            private void ApplyPeerH2Settings(byte[] payload, int len)
            {
                if (payload == null || len < 6) return;
                for (int i = 0; i + 6 <= len; i += 6)
                {
                    int id = ((payload[i] & 0xFF) << 8) | (payload[i + 1] & 0xFF);
                    uint val = ReadUInt32Be(payload, i + 2);
                    if (id == 0x4) // INITIAL_WINDOW_SIZE
                    {
                        lock (_h2WndLock)
                        {
                            _h2StreamSendWnd = Math.Max(_h2StreamSendWnd, (long)val);
                            Monitor.PulseAll(_h2WndLock);
                        }
                    }
                    else if (id == 0x5 && val >= 16384u && val <= 16777215u) // MAX_FRAME_SIZE
                    {
                        _h2MaxFrameSize = (int)Math.Min(val, 65536u);
                    }
                }
            }

            private void ApplyPeerH2WindowUpdate(int sid, int inc)
            {
                if (inc <= 0) return;
                lock (_h2WndLock)
                {
                    if (sid == 0) _h2ConnSendWnd += inc;
                    else if (sid == 1) _h2StreamSendWnd += inc;
                    Monitor.PulseAll(_h2WndLock);
                }
            }

            public void SendIpPacket(byte[] ipv4, int offset, int length)
            {
                if (Volatile.Read(ref _open) == 0)
                    throw new IOException("MASQUE H2 carrier closed");

                byte[] varHdr = new byte[10];
                int vhLen = 0;
                vhLen += EncodeQuicVarInt(0UL, varHdr, vhLen);
                vhLen += EncodeQuicVarInt((ulong)length, varHdr, vhLen);
                int dataPayloadLen = vhLen + length;

                // Wait for HTTP/2 flow control window if transiently exhausted
                lock (_h2WndLock)
                {
                    long waitStart = MonotonicMs();
                    while (Volatile.Read(ref _open) != 0 &&
                           (_h2ConnSendWnd < dataPayloadLen || _h2StreamSendWnd < dataPayloadLen))
                    {
                        if (MonotonicMs() - waitStart > 4000)
                            throw new IOException("MASQUE H2 outbound flow-control timeout");
                        Monitor.Wait(_h2WndLock, 50);
                    }
                    if (Volatile.Read(ref _open) == 0)
                        throw new IOException("MASQUE H2 carrier closed");
                    _h2ConnSendWnd -= dataPayloadLen;
                    _h2StreamSendWnd -= dataPayloadLen;
                }

                byte[] frame = new byte[9 + dataPayloadLen];
                frame[0] = (byte)((dataPayloadLen >> 16) & 0xFF);
                frame[1] = (byte)((dataPayloadLen >> 8) & 0xFF);
                frame[2] = (byte)(dataPayloadLen & 0xFF);
                frame[3] = 0x00; // DATA
                frame[4] = 0x00; // flags
                frame[5] = 0x00; frame[6] = 0x00; frame[7] = 0x00; frame[8] = 0x01; // stream 1
                Buffer.BlockCopy(varHdr, 0, frame, 9, vhLen);
                Buffer.BlockCopy(ipv4, offset, frame, 9 + vhLen, length);

                lock (_writeLock)
                {
                    if (Volatile.Read(ref _open) == 0)
                        throw new IOException("MASQUE H2 carrier closed");
                    SendPlainEncryptedLocked(frame, 0, frame.Length);
                }
            }

            private void SendH2Frame(byte type, byte flags, int sid, byte[] payload, int off, int len)
            {
                byte[] frame = new byte[9 + len];
                frame[0] = (byte)((len >> 16) & 0xFF);
                frame[1] = (byte)((len >> 8) & 0xFF);
                frame[2] = (byte)(len & 0xFF);
                frame[3] = type;
                frame[4] = flags;
                frame[5] = (byte)((sid >> 24) & 0x7F);
                frame[6] = (byte)((sid >> 16) & 0xFF);
                frame[7] = (byte)((sid >> 8) & 0xFF);
                frame[8] = (byte)(sid & 0xFF);
                if (len > 0 && payload != null)
                {
                    Buffer.BlockCopy(payload, off, frame, 9, len);
                }
                lock (_writeLock)
                {
                    if (Volatile.Read(ref _open) == 0) return;
                    SendPlainEncryptedLocked(frame, 0, frame.Length);
                }
            }

            private void SendBatchedWindowUpdate(int delta)
            {
                if (delta <= 0) return;
                byte[] both = new byte[26];
                // Frame 1: WINDOW_UPDATE on Stream 0
                both[2] = 4; both[3] = 0x08;
                WriteUInt32Be(both, 9, (uint)delta);
                // Frame 2: WINDOW_UPDATE on Stream 1
                both[15] = 4; both[16] = 0x08; both[21] = 1;
                WriteUInt32Be(both, 22, (uint)delta);

                lock (_writeLock)
                {
                    if (Volatile.Read(ref _open) == 0) return;
                    SendPlainEncryptedLocked(both, 0, 26);
                }
            }

            private void SendPlainEncryptedLocked(byte[] plain, int off, int len)
            {
                int maxChunk = Math.Min(16384, (int)_streamSizes.cbMaximumMessage);
                int hdrSize = (int)_streamSizes.cbHeader;
                int trlSize = (int)_streamSizes.cbTrailer;
                int szBuf = Marshal.SizeOf(typeof(NativeSchannel.SecBuffer));

                int pos = off;
                int end = off + len;
                while (pos < end)
                {
                    int take = Math.Min(maxChunk, end - pos);
                    int needed = hdrSize + take + trlSize;
                    if (_txEncScratch.Length < needed)
                    {
                        _txEncScratch = new byte[needed];
                    }
                    Buffer.BlockCopy(plain, pos, _txEncScratch, hdrSize, take);

                    GCHandle bufPin = GCHandle.Alloc(_txEncScratch, GCHandleType.Pinned);
                    try
                    {
                        IntPtr pBase = bufPin.AddrOfPinnedObject();
                        NativeSchannel.SecBuffer[] bufs = new NativeSchannel.SecBuffer[]
                        {
                            new NativeSchannel.SecBuffer { cbBuffer = hdrSize, BufferType = NativeSchannel.SECBUFFER_STREAM_HEADER, pvBuffer = pBase },
                            new NativeSchannel.SecBuffer { cbBuffer = take, BufferType = NativeSchannel.SECBUFFER_DATA, pvBuffer = new IntPtr(pBase.ToInt64() + hdrSize) },
                            new NativeSchannel.SecBuffer { cbBuffer = trlSize, BufferType = NativeSchannel.SECBUFFER_STREAM_TRAILER, pvBuffer = new IntPtr(pBase.ToInt64() + hdrSize + take) },
                            new NativeSchannel.SecBuffer { cbBuffer = 0, BufferType = NativeSchannel.SECBUFFER_EMPTY, pvBuffer = IntPtr.Zero }
                        };
                        GCHandle arrPin = GCHandle.Alloc(bufs, GCHandleType.Pinned);
                        try
                        {
                            NativeSchannel.SecBufferDesc desc = new NativeSchannel.SecBufferDesc
                            {
                                ulVersion = NativeSchannel.SECBUFFER_VERSION,
                                cBuffers = 4,
                                pBuffers = arrPin.AddrOfPinnedObject()
                            };
                            int rc = NativeSchannel.EncryptMessage(ref _hCtx, 0, ref desc, 0);
                            if (rc != 0)
                                throw new IOException("EncryptMessage failed: 0x" + rc.ToString("X8"));

                            NativeSchannel.SecBuffer b0 = (NativeSchannel.SecBuffer)Marshal.PtrToStructure(arrPin.AddrOfPinnedObject(), typeof(NativeSchannel.SecBuffer));
                            NativeSchannel.SecBuffer b1 = (NativeSchannel.SecBuffer)Marshal.PtrToStructure(new IntPtr(arrPin.AddrOfPinnedObject().ToInt64() + szBuf), typeof(NativeSchannel.SecBuffer));
                            NativeSchannel.SecBuffer b2 = (NativeSchannel.SecBuffer)Marshal.PtrToStructure(new IntPtr(arrPin.AddrOfPinnedObject().ToInt64() + 2 * szBuf), typeof(NativeSchannel.SecBuffer));
                            int encLen = b0.cbBuffer + b1.cbBuffer + b2.cbBuffer;
                            SendAllRaw(_sock, _txEncScratch, 0, encLen);
                        }
                        finally
                        {
                            arrPin.Free();
                        }
                    }
                    finally
                    {
                        bufPin.Free();
                    }

                    pos += take;
                }
            }

            private void FillPlainBuffer()
            {
                int szBuf = Marshal.SizeOf(typeof(NativeSchannel.SecBuffer));
                while (_plainLen == 0)
                {
                    if (_tlsRxLen > 0)
                    {
                        GCHandle pin = GCHandle.Alloc(_tlsRxBuf, GCHandleType.Pinned);
                        try
                        {
                            NativeSchannel.SecBuffer[] bufs = new NativeSchannel.SecBuffer[]
                            {
                                new NativeSchannel.SecBuffer { cbBuffer = _tlsRxLen, BufferType = NativeSchannel.SECBUFFER_DATA, pvBuffer = pin.AddrOfPinnedObject() },
                                new NativeSchannel.SecBuffer { cbBuffer = 0, BufferType = NativeSchannel.SECBUFFER_EMPTY, pvBuffer = IntPtr.Zero },
                                new NativeSchannel.SecBuffer { cbBuffer = 0, BufferType = NativeSchannel.SECBUFFER_EMPTY, pvBuffer = IntPtr.Zero },
                                new NativeSchannel.SecBuffer { cbBuffer = 0, BufferType = NativeSchannel.SECBUFFER_EMPTY, pvBuffer = IntPtr.Zero }
                            };
                            GCHandle arrPin = GCHandle.Alloc(bufs, GCHandleType.Pinned);
                            try
                            {
                                NativeSchannel.SecBufferDesc desc = new NativeSchannel.SecBufferDesc
                                {
                                    ulVersion = NativeSchannel.SECBUFFER_VERSION,
                                    cBuffers = 4,
                                    pBuffers = arrPin.AddrOfPinnedObject()
                                };
                                uint qop;
                                int rc = NativeSchannel.DecryptMessage(ref _hCtx, ref desc, 0, out qop);

                                if (rc == NativeSchannel.SEC_E_OK || rc == NativeSchannel.SEC_I_RENEGOTIATE)
                                {
                                    IntPtr dataPtr = IntPtr.Zero;
                                    int dataLen = 0;
                                    IntPtr extraPtr = IntPtr.Zero;
                                    int extraLen = 0;

                                    for (int i = 0; i < 4; i++)
                                    {
                                        NativeSchannel.SecBuffer sb = (NativeSchannel.SecBuffer)Marshal.PtrToStructure(
                                            new IntPtr(arrPin.AddrOfPinnedObject().ToInt64() + i * szBuf),
                                            typeof(NativeSchannel.SecBuffer));
                                        if (sb.BufferType == NativeSchannel.SECBUFFER_DATA && sb.cbBuffer > 0)
                                        {
                                            dataPtr = sb.pvBuffer;
                                            dataLen = sb.cbBuffer;
                                        }
                                        else if (sb.BufferType == NativeSchannel.SECBUFFER_EXTRA && sb.cbBuffer > 0)
                                        {
                                            extraPtr = sb.pvBuffer;
                                            extraLen = sb.cbBuffer;
                                        }
                                    }

                                    if (dataLen > 0 && dataPtr != IntPtr.Zero)
                                    {
                                        if (_plainBuf.Length < dataLen)
                                            _plainBuf = new byte[dataLen];
                                        Marshal.Copy(dataPtr, _plainBuf, 0, dataLen);
                                        _plainOff = 0;
                                        _plainLen = dataLen;
                                    }

                                    if (extraLen > 0 && extraPtr != IntPtr.Zero)
                                    {
                                        long offsetInRx = extraPtr.ToInt64() - pin.AddrOfPinnedObject().ToInt64();
                                        if (offsetInRx >= 0 && offsetInRx + extraLen <= _tlsRxBuf.Length)
                                        {
                                            Buffer.BlockCopy(_tlsRxBuf, (int)offsetInRx, _tlsRxBuf, 0, extraLen);
                                        }
                                        else
                                        {
                                            byte[] tmp = new byte[extraLen];
                                            Marshal.Copy(extraPtr, tmp, 0, extraLen);
                                            Buffer.BlockCopy(tmp, 0, _tlsRxBuf, 0, extraLen);
                                        }
                                        _tlsRxLen = extraLen;
                                    }
                                    else
                                    {
                                        _tlsRxLen = 0;
                                    }

                                    if (rc == NativeSchannel.SEC_I_RENEGOTIATE)
                                    {
                                        HandleRenegotiate();
                                    }
                                    if (_plainLen > 0) return;
                                    continue;
                                }

                                if (rc == NativeSchannel.SEC_I_CONTEXT_EXPIRED)
                                    throw new EndOfStreamException("TLS close_notify");

                                if (rc != NativeSchannel.SEC_E_INCOMPLETE_MESSAGE)
                                    throw new IOException("DecryptMessage failed: 0x" + rc.ToString("X8"));
                            }
                            finally
                            {
                                arrPin.Free();
                            }
                        }
                        finally
                        {
                            pin.Free();
                        }
                    }

                    if (_tlsRxLen >= _tlsRxBuf.Length)
                    {
                        byte[] bigger = new byte[_tlsRxBuf.Length * 2];
                        Buffer.BlockCopy(_tlsRxBuf, 0, bigger, 0, _tlsRxLen);
                        _tlsRxBuf = bigger;
                    }

                    int n = _sock.Receive(_tlsRxBuf, _tlsRxLen, _tlsRxBuf.Length - _tlsRxLen, SocketFlags.None);
                    if (n <= 0) throw new EndOfStreamException("MASQUE carrier socket EOF");
                    _tlsRxLen += n;
                }
            }

            private void HandleRenegotiate()
            {
                bool hasCtx = true;
                lock (_writeLock)
                {
                    RunSchannelClientHandshake(_sock, ref _hCred, ref _hCtx, ref hasCtx, _tlsRxBuf, ref _tlsRxLen, EdgeSni, "h2", false);
                }
            }

            private void ReadPlainExactly(byte[] dst, int off, int count)
            {
                int rem = count;
                int dstPos = off;
                while (rem > 0)
                {
                    if (_plainLen == 0)
                    {
                        FillPlainBuffer();
                    }
                    int take = Math.Min(rem, _plainLen);
                    Buffer.BlockCopy(_plainBuf, _plainOff, dst, dstPos, take);
                    _plainOff += take;
                    _plainLen -= take;
                    dstPos += take;
                    rem -= take;
                }
            }

            private byte[] ReadH2Frame(out byte type, out byte flags, out int sid, out int len)
            {
                ReadPlainExactly(_h2HdrScratch, 0, 9);
                len = ((_h2HdrScratch[0] & 0xFF) << 16) | ((_h2HdrScratch[1] & 0xFF) << 8) | (_h2HdrScratch[2] & 0xFF);
                type = _h2HdrScratch[3];
                flags = _h2HdrScratch[4];
                sid = ((_h2HdrScratch[5] & 0x7F) << 24) | ((_h2HdrScratch[6] & 0xFF) << 16) | ((_h2HdrScratch[7] & 0xFF) << 8) | (_h2HdrScratch[8] & 0xFF);
                if (len <= 0) return EmptyBytes;
                if (_h2PayloadScratch.Length < len)
                {
                    _h2PayloadScratch = new byte[Math.Max(len, _h2PayloadScratch.Length * 2)];
                }
                ReadPlainExactly(_h2PayloadScratch, 0, len);
                return _h2PayloadScratch;
            }

            private void ReadLoop()
            {
                bool awaitingPing = false;
                List<MasqueTcpTunnelStream> touchedFlows = new List<MasqueTcpTunnelStream>(8);
                byte[] pingPayload = Encoding.ASCII.GetBytes("np70ping");

                try
                {
                    while (Volatile.Read(ref _open) != 0)
                    {
                        byte fType, fFlags;
                        int fSid, fLen;
                        byte[] fPayload;
                        try
                        {
                            fPayload = ReadH2Frame(out fType, out fFlags, out fSid, out fLen);
                        }
                        catch (SocketException se)
                        {
                            if (se.SocketErrorCode == SocketError.TimedOut)
                            {
                                if (!awaitingPing)
                                {
                                    awaitingPing = true;
                                    try { _sock.ReceiveTimeout = 8000; } catch { }
                                    SendH2Frame(0x6, 0x0, 0, pingPayload, 0, 8);
                                    continue;
                                }
                            }
                            throw;
                        }

                        if (awaitingPing)
                        {
                            awaitingPing = false;
                            try { _sock.ReceiveTimeout = 18000; } catch { }
                        }

                        switch (fType)
                        {
                            case 0x0: // DATA
                                if (fSid != 1) break;
                                if (fLen > 0)
                                {
                                    _h2PendingRxCredit += fLen;
                                    if (_h2PendingRxCredit >= H2WindowReplenishBatch)
                                    {
                                        int credit = _h2PendingRxCredit;
                                        _h2PendingRxCredit = 0;
                                        SendBatchedWindowUpdate(credit);
                                    }
                                    AppendCapsuleChunk(fPayload, fLen);
                                    touchedFlows.Clear();
                                    DrainCapsules(touchedFlows);
                                    for (int i = 0; i < touchedFlows.Count; i++)
                                    {
                                        touchedFlows[i].FlushPendingAck();
                                    }
                                }
                                if ((fFlags & 0x1) != 0)
                                {
                                    return; // END_STREAM
                                }
                                break;
                            case 0x4: // SETTINGS
                                if ((fFlags & 0x1) == 0)
                                {
                                    ApplyPeerH2Settings(fPayload, fLen);
                                    SendH2Frame(0x4, 0x1, 0, null, 0, 0);
                                }
                                break;
                            case 0x6: // PING
                                if ((fFlags & 0x1) == 0 && fLen == 8)
                                {
                                    SendH2Frame(0x6, 0x1, 0, fPayload, 0, 8);
                                }
                                break;
                            case 0x8: // WINDOW_UPDATE
                                if (fLen >= 4)
                                {
                                    int inc = (int)(ReadUInt32Be(fPayload, 0) & 0x7FFFFFFFu);
                                    ApplyPeerH2WindowUpdate(fSid, inc);
                                }
                                break;
                            case 0x3: // RST_STREAM
                                if (fSid == 1) return;
                                break;
                            case 0x7: // GOAWAY
                                return;
                            default:
                                break;
                        }
                    }
                }
                catch { }
                finally
                {
                    Close();
                    _owner.OnCarrierClosed(this);
                }
            }

            private void AppendCapsuleChunk(byte[] chunk, int len)
            {
                if (_capsuleLen == 0)
                {
                    _capsuleOff = 0;
                }
                if (_capsuleOff + _capsuleLen + len > _capsuleBuf.Length)
                {
                    if (_capsuleLen + len <= _capsuleBuf.Length)
                    {
                        Buffer.BlockCopy(_capsuleBuf, _capsuleOff, _capsuleBuf, 0, _capsuleLen);
                        _capsuleOff = 0;
                    }
                    else
                    {
                        int newCap = Math.Max(_capsuleBuf.Length * 2, _capsuleLen + len + 4096);
                        byte[] next = new byte[newCap];
                        if (_capsuleLen > 0)
                        {
                            Buffer.BlockCopy(_capsuleBuf, _capsuleOff, next, 0, _capsuleLen);
                        }
                        _capsuleBuf = next;
                        _capsuleOff = 0;
                    }
                }
                Buffer.BlockCopy(chunk, 0, _capsuleBuf, _capsuleOff + _capsuleLen, len);
                _capsuleLen += len;
            }

            private void DrainCapsules(List<MasqueTcpTunnelStream> touchedFlows)
            {
                while (_capsuleLen >= 2)
                {
                    byte first = _capsuleBuf[_capsuleOff];
                    if (((first >> 4) & 0x0F) == 4)
                    {
                        // Bare IPv4 packet fallback
                        if (_capsuleLen < 20) return;
                        int ihl = (first & 0x0F) * 4;
                        if (ihl < 20 || ihl > 60 || _capsuleLen < ihl) return;
                        int total = ((_capsuleBuf[_capsuleOff + 2] & 0xFF) << 8) | (_capsuleBuf[_capsuleOff + 3] & 0xFF);
                        if (total < ihl || _capsuleLen < total) return;
                        _owner.DispatchInboundIpv4(_capsuleBuf, _capsuleOff, total, touchedFlows);
                        _capsuleOff += total;
                        _capsuleLen -= total;
                        continue;
                    }

                    ulong capType;
                    int typeLen;
                    if (!TryDecodeQuicVarInt(_capsuleBuf, _capsuleOff, _capsuleLen, out capType, out typeLen))
                        return;

                    ulong capLenL;
                    int lenBytes;
                    if (!TryDecodeQuicVarInt(_capsuleBuf, _capsuleOff + typeLen, _capsuleLen - typeLen, out capLenL, out lenBytes))
                        return;

                    int hdrLen = typeLen + lenBytes;
                    if (capLenL > 65535UL)
                    {
                        _capsuleOff = 0;
                        _capsuleLen = 0;
                        return;
                    }

                    int totalCap = hdrLen + (int)capLenL;
                    if (_capsuleLen < totalCap) return;

                    if (capType == 0UL && capLenL >= 20UL)
                    {
                        _owner.DispatchInboundIpv4(_capsuleBuf, _capsuleOff + hdrLen, (int)capLenL, touchedFlows);
                    }
                    _capsuleOff += totalCap;
                    _capsuleLen -= totalCap;
                }
                if (_capsuleLen == 0) _capsuleOff = 0;
            }

            public void Close()
            {
                Interlocked.Exchange(ref _open, 0);
                lock (_h2WndLock)
                {
                    Monitor.PulseAll(_h2WndLock);
                }
                try { _sock.Close(); } catch { }

                if (Interlocked.Exchange(ref _closedCleaned, 1) == 0)
                {
                    lock (_writeLock)
                    {
                        if (_hasCtx)
                        {
                            _hasCtx = false;
                            try { NativeSchannel.DeleteSecurityContext(ref _hCtx); } catch { }
                        }
                        if (_hasCred)
                        {
                            _hasCred = false;
                            try { NativeSchannel.FreeCredentialsHandle(ref _hCred); } catch { }
                        }
                    }
                }
            }
        }

        // =========================================================================
        // High-Throughput Userspace TCP Stream over MASQUE H2 (1 MB Ring, WS=7)
        // =========================================================================

        private sealed class TxSeg
        {
            public readonly uint Seq;
            public readonly byte[] Payload;
            public readonly byte Flags;
            public long LastSentMs;
            public int Retries;

            public TxSeg(uint seq, byte[] payload, byte flags, long sentMs)
            {
                Seq = seq;
                Payload = payload;
                Flags = flags;
                LastSentMs = sentMs;
            }

            public uint EndSeq
            {
                get
                {
                    uint len = Payload != null ? (uint)Payload.Length : 0u;
                    if ((Flags & 0x02) != 0) len++;
                    if ((Flags & 0x01) != 0) len++;
                    return unchecked(Seq + len);
                }
            }
        }

        private sealed class OooSeg
        {
            public readonly uint Seq;
            public readonly byte[] Data;
            public OooSeg(uint seq, byte[] data) { Seq = seq; Data = data; }
        }

        internal sealed class MasqueTcpTunnelStream : Stream, IAbortableStream
        {
            private readonly WarpMasqueH2Client _owner;
            internal readonly H2Carrier Carrier;
            private readonly byte[] _srcIp;
            private readonly byte[] _dstIp;
            private readonly ushort _srcPort;
            private readonly ushort _dstPort;
            internal readonly ulong FlowKey;

            private readonly object _lock = new object();
            private readonly byte[] _rxRing = new byte[FlowRxRingCapacity];
            private int _rxHead;
            private int _rxTail;
            private int _rxCount;
            private int _lastAdvertisedFree = FlowRxRingCapacity;

            private readonly List<OooSeg> _rxOoo = new List<OooSeg>(16);
            private int _rxOooBytes;
            private readonly LinkedList<TxSeg> _txUnacked = new LinkedList<TxSeg>();

            private uint _synSeq;
            private uint _sndUna;
            private uint _sndNxt;
            private uint _rcvNxt;
            private uint _peerTsVal;
            private bool _hasPeerTs;
            private bool _peerHasWndScale;
            private int _peerWndScale = 1;
            private long _peerAdvWnd = 65535L;
            private int _effectiveMaxSeg = FlowMaxTxSegPayload;
            private int _dupAckCount;
            private int _unackedRxSegs;
            private bool _synAcked;
            private bool _rxEof;
            private bool _finSent;
            private bool _hasFinSeq;
            private uint _finSeq;
            private bool _closed;
            private int _readTimeoutMs = Timeout.Infinite;
            private int _writeTimeoutMs = Timeout.Infinite;

            public MasqueTcpTunnelStream(
                WarpMasqueH2Client owner,
                H2Carrier carrier,
                byte[] srcIp,
                byte[] dstIp,
                uint dstIpHostOrder,
                ushort srcPort,
                ushort dstPort)
            {
                _owner = owner;
                Carrier = carrier;
                _srcIp = srcIp;
                _dstIp = dstIp;
                _srcPort = srcPort;
                _dstPort = dstPort;
                FlowKey = MakeFlowKey(dstIpHostOrder, dstPort, srcPort);

                byte[] rnd = new byte[4];
                using (var rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(rnd);
                }
                uint isn = ReadUInt32Be(rnd, 0) & 0x7FFFFFFFu;
                _synSeq = isn;
                _sndUna = isn;
                _sndNxt = isn;
            }

            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return true; } }
            public override bool CanTimeout { get { return true; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override int ReadTimeout { get { return _readTimeoutMs; } set { _readTimeoutMs = value; } }
            public override int WriteTimeout { get { return _writeTimeoutMs; } set { _writeTimeoutMs = value; } }
            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }

            public bool PerformHandshake(int timeoutMs, CancellationToken ct)
            {
                lock (_lock)
                {
                    EmitSegmentLocked(_synSeq, null, 0, 0, 0x02, true);
                    _sndNxt = unchecked(_synSeq + 1u);
                }

                long deadline = Stopwatch.GetTimestamp() + (long)((timeoutMs / 1000.0) * Stopwatch.Frequency);
                int retries = 0;
                lock (_lock)
                {
                    while (!_synAcked && !_rxEof && !_closed)
                    {
                        if (ct.IsCancellationRequested || !Carrier.IsOpen)
                            return false;
                        int rem = RemainingMs(deadline);
                        if (rem <= 0) return false;

                        Monitor.Wait(_lock, Math.Min(rem, 300));
                        if (!_synAcked && !_rxEof && !_closed && !ct.IsCancellationRequested && retries < 3)
                        {
                            retries++;
                            try { EmitSegmentLocked(_synSeq, null, 0, 0, 0x02, true); }
                            catch { return false; }
                        }
                    }
                    return _synAcked && !_closed;
                }
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                if (buffer == null) throw new ArgumentNullException("buffer");
                if (offset < 0 || count < 0 || offset + count > buffer.Length) throw new ArgumentOutOfRangeException("count");
                if (count == 0) return 0;

                long deadline = _readTimeoutMs > 0
                    ? Stopwatch.GetTimestamp() + (long)((_readTimeoutMs / 1000.0) * Stopwatch.Frequency)
                    : 0L;

                int copied = 0;
                bool sendWindowUpdate = false;

                lock (_lock)
                {
                    while (_rxCount == 0 && !_rxEof && !_closed)
                    {
                        if (deadline > 0)
                        {
                            int rem = RemainingMs(deadline);
                            if (rem <= 0)
                                throw new IOException("MASQUE TCP read timeout");
                            Monitor.Wait(_lock, Math.Min(rem, 250));
                        }
                        else
                        {
                            Monitor.Wait(_lock, 250);
                        }
                    }

                    if (_rxCount == 0) return 0;

                    copied = Math.Min(count, _rxCount);
                    int firstPart = Math.Min(copied, FlowRxRingCapacity - _rxHead);
                    Buffer.BlockCopy(_rxRing, _rxHead, buffer, offset, firstPart);
                    if (copied > firstPart)
                    {
                        Buffer.BlockCopy(_rxRing, 0, buffer, offset + firstPart, copied - firstPart);
                    }
                    _rxHead = (_rxHead + copied) % FlowRxRingCapacity;
                    _rxCount -= copied;

                    int freeNow = FlowRxRingCapacity - _rxCount;
                    if (_synAcked && !_closed &&
                        ((_lastAdvertisedFree < 131072 && freeNow >= 262144) ||
                         (freeNow - _lastAdvertisedFree >= 262144)))
                    {
                        sendWindowUpdate = true;
                        _unackedRxSegs = 0;
                    }

                    if (sendWindowUpdate)
                    {
                        try { EmitSegmentLocked(_sndNxt, null, 0, 0, 0x10, false); }
                        catch { }
                    }
                }

                _owner.AddTransferredBytes(copied);
                return copied;
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                if (buffer == null) throw new ArgumentNullException("buffer");
                if (offset < 0 || count < 0 || offset + count > buffer.Length) throw new ArgumentOutOfRangeException("count");
                if (count == 0) return;

                long deadline = _writeTimeoutMs > 0
                    ? Stopwatch.GetTimestamp() + (long)((_writeTimeoutMs / 1000.0) * Stopwatch.Frequency)
                    : 0L;

                int pos = offset;
                int end = offset + count;

                while (pos < end)
                {
                    int chunk;
                    lock (_lock)
                    {
                        while (!_closed && !_finSent)
                        {
                            uint inFlight = unchecked(_sndNxt - _sndUna);
                            long limit = Math.Max((long)_effectiveMaxSeg * 4L, Math.Min(_peerAdvWnd, (long)FlowMaxTxInFlight));
                            if (inFlight < limit) break;

                            if (deadline > 0 && RemainingMs(deadline) <= 0)
                                throw new IOException("MASQUE TCP write timeout");
                            Monitor.Wait(_lock, 50);
                        }
                        if (_closed || _finSent)
                            throw new IOException("MASQUE TCP flow closed");

                        chunk = Math.Min(_effectiveMaxSeg, end - pos);
                        byte[] segCopy = new byte[chunk];
                        Buffer.BlockCopy(buffer, pos, segCopy, 0, chunk);
                        uint segSeq = _sndNxt;
                        _sndNxt = unchecked(_sndNxt + (uint)chunk);
                        byte flags = (pos + chunk >= end) ? (byte)0x18 : (byte)0x10;
                        _txUnacked.AddLast(new TxSeg(segSeq, segCopy, flags, MonotonicMs()));
                        _unackedRxSegs = 0;
                        EmitSegmentLocked(segSeq, segCopy, 0, chunk, flags, false);
                    }
                    pos += chunk;
                }

                _owner.AddTransferredBytes(count);
            }

            public void CloseWriteHalf()
            {
                lock (_lock)
                {
                    if (_closed || _finSent || !_synAcked) return;
                    _finSent = true;
                    uint seq = _sndNxt;
                    _sndNxt = unchecked(_sndNxt + 1u);
                    _txUnacked.AddLast(new TxSeg(seq, null, 0x11, MonotonicMs()));
                    try { EmitSegmentLocked(seq, null, 0, 0, 0x11, false); } catch { }
                }
            }

            public void AbortWithRst()
            {
                Abort();
            }

            public void SendResetAndClose()
            {
                Abort();
            }

            public void Abort()
            {
                bool sendRst = false;
                uint rstSeq = 0u;
                lock (_lock)
                {
                    if (!_closed)
                    {
                        sendRst = _synAcked;
                        rstSeq = _sndNxt;
                        _closed = true;
                        _rxEof = true;
                        _txUnacked.Clear();
                        _rxOoo.Clear();
                        _rxOooBytes = 0;
                        Monitor.PulseAll(_lock);
                    }
                    if (sendRst)
                    {
                        try { EmitSegmentLocked(rstSeq, null, 0, 0, 0x14, false); } catch { }
                    }
                }
                _owner.RemoveFlow(this);
            }

            public void ForceClose()
            {
                lock (_lock)
                {
                    _closed = true;
                    _rxEof = true;
                    _txUnacked.Clear();
                    _rxOoo.Clear();
                    _rxOooBytes = 0;
                    Monitor.PulseAll(_lock);
                }
                _owner.RemoveFlow(this);
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    lock (_lock)
                    {
                        if (!_closed)
                        {
                            if (!_finSent && _synAcked)
                            {
                                _finSent = true;
                                uint seq = _sndNxt;
                                _sndNxt = unchecked(_sndNxt + 1u);
                                try { EmitSegmentLocked(seq, null, 0, 0, 0x11, false); } catch { }
                            }
                            _closed = true;
                            _rxEof = true;
                            _txUnacked.Clear();
                            _rxOoo.Clear();
                            _rxOooBytes = 0;
                            Monitor.PulseAll(_lock);
                        }
                    }
                    _owner.RemoveFlow(this);
                }
                base.Dispose(disposing);
            }

            public void FlushPendingAck()
            {
                lock (_lock)
                {
                    if (_closed || !_synAcked || _unackedRxSegs <= 0) return;
                    _unackedRxSegs = 0;
                    try { EmitSegmentLocked(_sndNxt, null, 0, 0, 0x10, false); } catch { }
                }
            }

            public void CheckRetransmit(long nowMs)
            {
                lock (_lock)
                {
                    if (_closed || !_synAcked || _txUnacked.Count == 0) return;
                    TxSeg head = _txUnacked.First.Value;
                    long rto = Math.Min(4000L, 450L << Math.Min(3, head.Retries));
                    if (nowMs - head.LastSentMs < rto) return;

                    if (head.Retries >= 6)
                    {
                        _closed = true;
                        _rxEof = true;
                        _txUnacked.Clear();
                        Monitor.PulseAll(_lock);
                        _owner.RemoveFlow(this);
                        return;
                    }

                    head.Retries++;
                    head.LastSentMs = nowMs;
                    try
                    {
                        int pLen = head.Payload != null ? head.Payload.Length : 0;
                        EmitSegmentLocked(head.Seq, head.Payload, 0, pLen, head.Flags, false);
                    }
                    catch
                    {
                        _closed = true;
                        _rxEof = true;
                        _txUnacked.Clear();
                        Monitor.PulseAll(_lock);
                        _owner.RemoveFlow(this);
                    }
                }
            }

            public bool OnInboundSegment(byte[] buf, int ipOff, int ihl, int ipBufLen)
            {
                int tcpOff = ipOff + ihl;
                if (ipBufLen < ihl + 20) return false;

                uint seq = ReadUInt32Be(buf, tcpOff + 4);
                uint ack = ReadUInt32Be(buf, tcpOff + 8);
                int offFlags = ((buf[tcpOff + 12] & 0xFF) << 8) | (buf[tcpOff + 13] & 0xFF);
                int flags = offFlags & 0x1FF;
                int doff = ((offFlags >> 12) & 0x0F) * 4;
                if (doff < 20 || ihl + doff > ipBufLen) return false;

                int rawWnd = ((buf[tcpOff + 14] & 0xFF) << 8) | (buf[tcpOff + 15] & 0xFF);
                int totalIpLen = ((buf[ipOff + 2] & 0xFF) << 8) | (buf[ipOff + 3] & 0xFF);
                int effectiveIpLen = Math.Min(ipBufLen, Math.Max(ihl + doff, totalIpLen));
                int payloadOff = tcpOff + doff;
                int payloadLen = Math.Max(0, effectiveIpLen - (ihl + doff));

                bool needsDelayedAck = false;

                lock (_lock)
                {
                    if (_closed) return false;

                    ParseInboundTcpOptionsLocked(buf, tcpOff + 20, tcpOff + doff, (flags & 0x02) != 0);

                    if ((flags & 0x04) != 0) // RST
                    {
                        _rxEof = true;
                        _closed = true;
                        _txUnacked.Clear();
                        Monitor.PulseAll(_lock);
                        return false;
                    }

                    if ((flags & 0x02) != 0 && (flags & 0x10) != 0) // SYN+ACK
                    {
                        if (!_synAcked)
                        {
                            _rcvNxt = unchecked(seq + 1u);
                            _sndUna = ack;
                            _synAcked = true;
                            _peerAdvWnd = (long)rawWnd * _peerWndScale;
                            try { EmitSegmentLocked(_sndNxt, null, 0, 0, 0x10, false); } catch { }
                            Monitor.PulseAll(_lock);
                        }
                        else
                        {
                            try { EmitSegmentLocked(_sndNxt, null, 0, 0, 0x10, false); } catch { }
                        }
                        return false;
                    }

                    if (!_synAcked) return false;

                    if ((flags & 0x10) != 0) // ACK
                    {
                        _peerAdvWnd = (long)rawWnd * _peerWndScale;
                        int adv = unchecked((int)(ack - _sndUna));
                        if (adv > 0)
                        {
                            _sndUna = ack;
                            _dupAckCount = 0;
                            while (_txUnacked.Count > 0)
                            {
                                TxSeg first = _txUnacked.First.Value;
                                if (unchecked((int)(ack - first.EndSeq)) >= 0)
                                {
                                    _txUnacked.RemoveFirst();
                                }
                                else
                                {
                                    break;
                                }
                            }
                            Monitor.PulseAll(_lock);
                        }
                        else if (adv == 0 && payloadLen == 0 && _txUnacked.Count > 0)
                        {
                            if (++_dupAckCount == 3)
                            {
                                TxSeg first = _txUnacked.First.Value;
                                first.LastSentMs = MonotonicMs();
                                try
                                {
                                    int pLen = first.Payload != null ? first.Payload.Length : 0;
                                    EmitSegmentLocked(first.Seq, first.Payload, 0, pLen, first.Flags, false);
                                }
                                catch { }
                            }
                        }
                    }

                    bool fin = (flags & 0x01) != 0;
                    if (payloadLen > 0 || fin)
                    {
                        bool outOfOrder;
                        bool delivered = PushRxDataLocked(seq, buf, payloadOff, payloadLen, fin, out outOfOrder);
                        _unackedRxSegs++;

                        // Emit ACK immediately on FIN, OOO (triggers fast retransmit), or every 8 segments;
                        // otherwise defer until end of decrypted H2 DATA batch via FlushPendingAck().
                        if (fin || outOfOrder || _unackedRxSegs >= 8 || (FlowRxRingCapacity - _rxCount) < 16384)
                        {
                            _unackedRxSegs = 0;
                            try { EmitSegmentLocked(_sndNxt, null, 0, 0, 0x10, false); } catch { }
                        }
                        else
                        {
                            needsDelayedAck = true;
                        }

                        if (delivered || _rxEof)
                        {
                            Monitor.PulseAll(_lock);
                        }
                    }
                }

                return needsDelayedAck;
            }

            private bool PushRxDataLocked(uint seq, byte[] buf, int off, int len, bool fin, out bool outOfOrder)
            {
                outOfOrder = false;
                if (_rxEof) return false;

                if (fin)
                {
                    uint at = unchecked(seq + (uint)len);
                    int dist = unchecked((int)(at - _rcvNxt));
                    if (dist >= 0 && dist <= FlowMaxOooBytes && !_hasFinSeq)
                    {
                        _finSeq = at;
                        _hasFinSeq = true;
                    }
                }

                int beforeCount = _rxCount;

                if (len > 0)
                {
                    int dist = unchecked((int)(seq - _rcvNxt));
                    if (dist < 0)
                    {
                        int trim = -dist;
                        if (trim >= len)
                        {
                            len = 0;
                        }
                        else
                        {
                            off += trim;
                            len -= trim;
                            seq = _rcvNxt;
                            dist = 0;
                        }
                    }

                    if (len > 0 && dist == 0)
                    {
                        int free = FlowRxRingCapacity - _rxCount;
                        int accept = Math.Min(len, free);
                        if (accept > 0)
                        {
                            AppendToRxRingLocked(buf, off, accept);
                            _rcvNxt = unchecked(_rcvNxt + (uint)accept);
                        }
                    }
                    else if (len > 0 && dist > 0 && dist <= FlowMaxOooBytes)
                    {
                        outOfOrder = true;
                        bool dup = false;
                        for (int i = 0; i < _rxOoo.Count; i++)
                        {
                            if (_rxOoo[i].Seq == seq && _rxOoo[i].Data.Length >= len)
                            {
                                dup = true;
                                break;
                            }
                        }
                        if (!dup && _rxOoo.Count < FlowMaxOooSegments && _rxOooBytes + len <= FlowMaxOooBytes)
                        {
                            byte[] copy = new byte[len];
                            Buffer.BlockCopy(buf, off, copy, 0, len);
                            _rxOoo.Add(new OooSeg(seq, copy));
                            _rxOooBytes += len;
                        }
                    }
                }

                bool progressed = true;
                while (progressed && _rxOoo.Count > 0)
                {
                    progressed = false;
                    for (int i = 0; i < _rxOoo.Count; i++)
                    {
                        OooSeg seg = _rxOoo[i];
                        int dist = unchecked((int)(seg.Seq - _rcvNxt));
                        if (dist > 0) continue;

                        int trim = -dist;
                        int remLen = seg.Data.Length - trim;
                        if (remLen <= 0)
                        {
                            _rxOoo.RemoveAt(i);
                            _rxOooBytes -= seg.Data.Length;
                            progressed = true;
                            break;
                        }

                        int free = FlowRxRingCapacity - _rxCount;
                        if (free < remLen)
                        {
                            // Wait for caller Read() to drain ring before reassembling more OOO
                            break;
                        }

                        _rxOoo.RemoveAt(i);
                        _rxOooBytes -= seg.Data.Length;
                        AppendToRxRingLocked(seg.Data, trim, remLen);
                        _rcvNxt = unchecked(_rcvNxt + (uint)remLen);
                        progressed = true;
                        break;
                    }
                }

                if (_hasFinSeq && _finSeq == _rcvNxt)
                {
                    _rcvNxt = unchecked(_rcvNxt + 1u);
                    _rxEof = true;
                }

                return _rxCount > beforeCount;
            }

            private void AppendToRxRingLocked(byte[] src, int off, int count)
            {
                int first = Math.Min(count, FlowRxRingCapacity - _rxTail);
                Buffer.BlockCopy(src, off, _rxRing, _rxTail, first);
                if (count > first)
                {
                    Buffer.BlockCopy(src, off + first, _rxRing, 0, count - first);
                }
                _rxTail = (_rxTail + count) % FlowRxRingCapacity;
                _rxCount += count;
            }

            private void ParseInboundTcpOptionsLocked(byte[] buf, int start, int end, bool isSyn)
            {
                for (int i = start; i < end; )
                {
                    int kind = buf[i] & 0xFF;
                    if (kind == 0) break;
                    if (kind == 1) { i++; continue; }
                    if (i + 1 >= end) break;
                    int optLen = buf[i + 1] & 0xFF;
                    if (optLen < 2 || i + optLen > end) break;

                    if (kind == 8 && optLen >= 10)
                    {
                        _peerTsVal = ReadUInt32Be(buf, i + 2);
                        _hasPeerTs = true;
                    }
                    else if (isSyn && kind == 3 && optLen >= 3)
                    {
                        int shift = Math.Min(14, buf[i + 2] & 0xFF);
                        _peerHasWndScale = true;
                        _peerWndScale = 1 << shift;
                    }
                    else if (isSyn && kind == 2 && optLen >= 4)
                    {
                        int peerMss = ((buf[i + 2] & 0xFF) << 8) | (buf[i + 3] & 0xFF);
                        if (peerMss >= 536)
                        {
                            _effectiveMaxSeg = Math.Min(FlowMaxTxSegPayload, Math.Max(500, peerMss - 12));
                        }
                    }
                    i += optLen;
                }
            }

            private void EmitSegmentLocked(uint seq, byte[] payload, int payOff, int payLen, byte flags, bool synPkt)
            {
                uint tsNow = (uint)Math.Max(1L, MonotonicMs());
                int optLen;
                if (synPkt) optLen = 20;
                else if (_hasPeerTs) optLen = 12;
                else optLen = 0;

                int tcpLen = 20 + optLen + payLen;
                int ipTotal = 20 + tcpLen;
                byte[] pkt = new byte[ipTotal];

                // IPv4 header
                ushort ipId = _owner.NextIpId();
                pkt[0] = 0x45;
                pkt[2] = (byte)((ipTotal >> 8) & 0xFF);
                pkt[3] = (byte)(ipTotal & 0xFF);
                pkt[4] = (byte)((ipId >> 8) & 0xFF);
                pkt[5] = (byte)(ipId & 0xFF);
                pkt[6] = 0x40; // DF
                pkt[8] = 63;   // TTL
                pkt[9] = 6;    // TCP
                Buffer.BlockCopy(_srcIp, 0, pkt, 12, 4);
                Buffer.BlockCopy(_dstIp, 0, pkt, 16, 4);
                ushort ipSum = IpChecksum(pkt, 0, 20);
                pkt[10] = (byte)((ipSum >> 8) & 0xFF);
                pkt[11] = (byte)(ipSum & 0xFF);

                // TCP header
                int t = 20;
                pkt[t] = (byte)((_srcPort >> 8) & 0xFF);
                pkt[t + 1] = (byte)(_srcPort & 0xFF);
                pkt[t + 2] = (byte)((_dstPort >> 8) & 0xFF);
                pkt[t + 3] = (byte)(_dstPort & 0xFF);
                WriteUInt32Be(pkt, t + 4, seq);
                WriteUInt32Be(pkt, t + 8, synPkt ? 0u : _rcvNxt);
                pkt[t + 12] = (byte)(((20 + optLen) / 4) << 4);
                pkt[t + 13] = flags;

                int free = Math.Max(0, FlowRxRingCapacity - _rxCount);
                _lastAdvertisedFree = free;
                int wnd;
                if (synPkt)
                {
                    wnd = 64240; // SYN window is unscaled per RFC 7323
                }
                else
                {
                    wnd = _peerHasWndScale
                        ? Math.Min(65535, free >> FlowWindowScaleShift)
                        : Math.Min(65535, free);
                }
                pkt[t + 14] = (byte)((wnd >> 8) & 0xFF);
                pkt[t + 15] = (byte)(wnd & 0xFF);

                if (synPkt)
                {
                    int o = t + 20;
                    pkt[o] = 0x02; pkt[o + 1] = 0x04;
                    pkt[o + 2] = (byte)((FlowAdvertiseMss >> 8) & 0xFF);
                    pkt[o + 3] = (byte)(FlowAdvertiseMss & 0xFF);
                    pkt[o + 4] = 0x04; pkt[o + 5] = 0x02; // SACK permitted
                    pkt[o + 6] = 0x08; pkt[o + 7] = 0x0A; // Timestamps
                    WriteUInt32Be(pkt, o + 8, tsNow);
                    WriteUInt32Be(pkt, o + 12, 0u);
                    pkt[o + 16] = 0x01;                   // NOP
                    pkt[o + 17] = 0x03; pkt[o + 18] = 0x03; pkt[o + 19] = (byte)FlowWindowScaleShift;
                }
                else if (_hasPeerTs)
                {
                    int o = t + 20;
                    pkt[o] = 0x01; pkt[o + 1] = 0x01;
                    pkt[o + 2] = 0x08; pkt[o + 3] = 0x0A;
                    WriteUInt32Be(pkt, o + 4, tsNow);
                    WriteUInt32Be(pkt, o + 8, _peerTsVal);
                }

                if (payLen > 0 && payload != null)
                {
                    Buffer.BlockCopy(payload, payOff, pkt, t + 20 + optLen, payLen);
                }

                ushort tcpSum = TransportChecksum(_srcIp, _dstIp, 6, pkt, t, tcpLen);
                pkt[t + 16] = (byte)((tcpSum >> 8) & 0xFF);
                pkt[t + 17] = (byte)(tcpSum & 0xFF);

                Carrier.SendIpPacket(pkt, 0, pkt.Length);
            }
        }

        // =========================================================================
        // X.509 / DER / HPACK / Checksum / JSON Utilities
        // =========================================================================

        private static readonly byte[] EmptyBytes = new byte[0];

        private static byte[] BuildAlpnSecBuffer(string proto)
        {
            byte[] p = Encoding.ASCII.GetBytes(proto);
            int listSize = 1 + p.Length;
            int entrySize = 4 + 2 + listSize;
            byte[] buf = new byte[4 + entrySize];
            BitConverter.GetBytes(entrySize).CopyTo(buf, 0);
            BitConverter.GetBytes(2).CopyTo(buf, 4); // SecApplicationProtocolNegotiationExt_ALPN
            BitConverter.GetBytes((ushort)listSize).CopyTo(buf, 8);
            buf[10] = (byte)p.Length;
            Buffer.BlockCopy(p, 0, buf, 11, p.Length);
            return buf;
        }

        private static byte[] MintSelfSignedCertDer(CngKey key, byte[] pubSpki)
        {
            byte[] sigAlg = new byte[] { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
            byte[] version = new byte[] { 0xA0, 0x03, 0x02, 0x01, 0x02 };
            byte[] serial = new byte[] { 0x02, 0x01, 0x01 };
            byte[] dn = new byte[]
            {
                0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03,
                0x0C, 0x04, (byte)'w', (byte)'a', (byte)'r', (byte)'p'
            };

            DateTime now = DateTime.UtcNow;
            byte[] nb = DerWrap(0x17, Encoding.ASCII.GetBytes(now.AddMinutes(-5).ToString("yyMMddHHmmss", CultureInfo.InvariantCulture) + "Z"));
            byte[] na = DerWrap(0x17, Encoding.ASCII.GetBytes(now.AddHours(24).ToString("yyMMddHHmmss", CultureInfo.InvariantCulture) + "Z"));
            byte[] val = new byte[nb.Length + na.Length];
            Buffer.BlockCopy(nb, 0, val, 0, nb.Length);
            Buffer.BlockCopy(na, 0, val, nb.Length, na.Length);
            byte[] validity = DerWrap(0x30, val);

            byte[] tbs;
            using (MemoryStream ms = new MemoryStream(256))
            {
                ms.Write(version, 0, version.Length);
                ms.Write(serial, 0, serial.Length);
                ms.Write(sigAlg, 0, sigAlg.Length);
                ms.Write(dn, 0, dn.Length);
                ms.Write(validity, 0, validity.Length);
                ms.Write(dn, 0, dn.Length);
                ms.Write(pubSpki, 0, pubSpki.Length);
                tbs = DerWrap(0x30, ms.ToArray());
            }

            byte[] sigDer;
            using (ECDsaCng ecdsa = new ECDsaCng(key))
            {
                ecdsa.HashAlgorithm = CngAlgorithm.Sha256;
                sigDer = IeeeP1363ToDerSignature(ecdsa.SignData(tbs));
            }

            byte[] bitStr = new byte[1 + sigDer.Length];
            bitStr[0] = 0x00;
            Buffer.BlockCopy(sigDer, 0, bitStr, 1, sigDer.Length);
            byte[] sigBit = DerWrap(0x03, bitStr);

            using (MemoryStream ms = new MemoryStream(tbs.Length + sigAlg.Length + sigBit.Length + 8))
            {
                ms.Write(tbs, 0, tbs.Length);
                ms.Write(sigAlg, 0, sigAlg.Length);
                ms.Write(sigBit, 0, sigBit.Length);
                return DerWrap(0x30, ms.ToArray());
            }
        }

        private static byte[] ExtractSpkiFromX509Der(byte[] certDer)
        {
            if (certDer == null || certDer.Length < 64) return null;
            int p = 0;
            int certValOff, certValLen;
            if (!ReadDerTlv(certDer, ref p, certDer.Length, 0x30, out certValOff, out certValLen)) return null;

            int tbsPos = certValOff;
            int tbsEnd = certValOff + certValLen;
            int tbsValOff, tbsValLen;
            if (!ReadDerTlv(certDer, ref tbsPos, tbsEnd, 0x30, out tbsValOff, out tbsValLen)) return null;

            int cur = tbsValOff;
            int curEnd = tbsValOff + tbsValLen;
            // Optional [0] version
            if (cur < curEnd && certDer[cur] == 0xA0)
            {
                int vOff, vLen;
                if (!ReadDerTlv(certDer, ref cur, curEnd, 0xA0, out vOff, out vLen)) return null;
            }
            // Skip serialNumber, signature, issuer, validity, subject (5 fields)
            for (int f = 0; f < 5; f++)
            {
                int fOff, fLen;
                if (!ReadDerAnyTlv(certDer, ref cur, curEnd, out fOff, out fLen)) return null;
            }
            // Next TLV is SubjectPublicKeyInfo (SEQUENCE)
            int spkiStart = cur;
            int spkiValOff, spkiValLen;
            if (!ReadDerTlv(certDer, ref cur, curEnd, 0x30, out spkiValOff, out spkiValLen)) return null;
            int spkiTotal = cur - spkiStart;
            byte[] outSpki = new byte[spkiTotal];
            Buffer.BlockCopy(certDer, spkiStart, outSpki, 0, spkiTotal);
            return outSpki;
        }

        private static bool ReadDerTlv(byte[] buf, ref int pos, int end, byte expectedTag, out int valOff, out int valLen)
        {
            valOff = 0;
            valLen = 0;
            if (pos >= end || buf[pos] != expectedTag) return false;
            return ReadDerAnyTlv(buf, ref pos, end, out valOff, out valLen);
        }

        private static bool ReadDerAnyTlv(byte[] buf, ref int pos, int end, out int valOff, out int valLen)
        {
            valOff = 0;
            valLen = 0;
            if (pos + 2 > end) return false;
            pos++; // skip tag
            int b = buf[pos++] & 0xFF;
            if ((b & 0x80) == 0)
            {
                valLen = b;
            }
            else
            {
                int numBytes = b & 0x7F;
                if (numBytes == 0 || numBytes > 3 || pos + numBytes > end) return false;
                int len = 0;
                for (int i = 0; i < numBytes; i++)
                {
                    len = (len << 8) | (buf[pos++] & 0xFF);
                }
                valLen = len;
            }
            if (valLen < 0 || pos + valLen > end) return false;
            valOff = pos;
            pos += valLen;
            return true;
        }

        private static byte[] DerWrap(byte tag, byte[] content)
        {
            int len = content.Length;
            using (MemoryStream ms = new MemoryStream(len + 6))
            {
                ms.WriteByte(tag);
                if (len < 128) ms.WriteByte((byte)len);
                else if (len < 256) { ms.WriteByte(0x81); ms.WriteByte((byte)len); }
                else if (len < 65536) { ms.WriteByte(0x82); ms.WriteByte((byte)(len >> 8)); ms.WriteByte((byte)len); }
                else { ms.WriteByte(0x83); ms.WriteByte((byte)(len >> 16)); ms.WriteByte((byte)(len >> 8)); ms.WriteByte((byte)len); }
                ms.Write(content, 0, len);
                return ms.ToArray();
            }
        }

        private static byte[] DerPositiveInteger(byte[] bigEndianUnsigned)
        {
            int start = 0;
            while (start < bigEndianUnsigned.Length - 1 && bigEndianUnsigned[start] == 0) start++;
            int len = bigEndianUnsigned.Length - start;
            bool padZero = (bigEndianUnsigned[start] & 0x80) != 0;
            byte[] body = new byte[len + (padZero ? 1 : 0)];
            Buffer.BlockCopy(bigEndianUnsigned, start, body, padZero ? 1 : 0, len);
            return DerWrap(0x02, body);
        }

        private static byte[] IeeeP1363ToDerSignature(byte[] sig)
        {
            int half = sig.Length / 2;
            byte[] r = new byte[half];
            byte[] s = new byte[half];
            Buffer.BlockCopy(sig, 0, r, 0, half);
            Buffer.BlockCopy(sig, half, s, 0, half);
            byte[] dr = DerPositiveInteger(r);
            byte[] ds = DerPositiveInteger(s);
            byte[] seq = new byte[dr.Length + ds.Length];
            Buffer.BlockCopy(dr, 0, seq, 0, dr.Length);
            Buffer.BlockCopy(ds, 0, seq, dr.Length, ds.Length);
            return DerWrap(0x30, seq);
        }

        private static bool ConstantTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        private static void PutH2Setting(byte[] dst, int off, ushort id, int val)
        {
            dst[off] = (byte)((id >> 8) & 0xFF);
            dst[off + 1] = (byte)(id & 0xFF);
            WriteUInt32Be(dst, off + 2, (uint)val);
        }

        private static void WriteH2Frame(MemoryStream ms, byte type, byte flags, int sid, byte[] payload, int off, int len)
        {
            ms.WriteByte((byte)((len >> 16) & 0xFF));
            ms.WriteByte((byte)((len >> 8) & 0xFF));
            ms.WriteByte((byte)(len & 0xFF));
            ms.WriteByte(type);
            ms.WriteByte(flags);
            ms.WriteByte((byte)((sid >> 24) & 0x7F));
            ms.WriteByte((byte)((sid >> 16) & 0xFF));
            ms.WriteByte((byte)((sid >> 8) & 0xFF));
            ms.WriteByte((byte)(sid & 0xFF));
            if (len > 0 && payload != null) ms.Write(payload, off, len);
        }

        private static void WriteHpackLiteral(MemoryStream ms, string name, string value)
        {
            byte[] nb = Encoding.ASCII.GetBytes(name);
            byte[] vb = Encoding.ASCII.GetBytes(value);
            ms.WriteByte(0x00);
            WriteHpackInt(ms, nb.Length, 7, 0);
            ms.Write(nb, 0, nb.Length);
            WriteHpackInt(ms, vb.Length, 7, 0);
            ms.Write(vb, 0, vb.Length);
        }

        private static void WriteHpackInt(MemoryStream ms, int val, int prefixBits, int prefixFlags)
        {
            int max = (1 << prefixBits) - 1;
            if (val < max)
            {
                ms.WriteByte((byte)(prefixFlags | val));
                return;
            }
            ms.WriteByte((byte)(prefixFlags | max));
            val -= max;
            while (val >= 128)
            {
                ms.WriteByte((byte)((val & 0x7F) | 0x80));
                val >>= 7;
            }
            ms.WriteByte((byte)val);
        }

        private static int ParseHpackStatusCode(byte[] block, int len)
        {
            int i = 0;
            while (i < len)
            {
                int b = block[i] & 0xFF;
                if ((b & 0x80) != 0)
                {
                    int idx = b & 0x7F;
                    i++;
                    if (idx == 8) return 200;
                    if (idx == 9) return 204;
                    if (idx == 10) return 206;
                    if (idx == 11) return 304;
                    if (idx == 12) return 400;
                    if (idx == 13) return 404;
                    if (idx == 14) return 500;
                }
                else if ((b & 0xE0) == 0x20)
                {
                    i++;
                }
                else
                {
                    int namePrefix = (b & 0x40) != 0 ? 6 : 4;
                    int maxN = (1 << namePrefix) - 1;
                    int nameIdx = b & maxN;
                    i++;
                    if (nameIdx == maxN)
                    {
                        int shift = 0;
                        while (i < len)
                        {
                            int nb = block[i++] & 0xFF;
                            nameIdx += (nb & 0x7F) << shift;
                            if ((nb & 0x80) == 0) break;
                            shift += 7;
                        }
                    }
                    string name = null;
                    if (nameIdx == 0)
                    {
                        if (i >= len) break;
                        bool huff = (block[i] & 0x80) != 0;
                        int nLen = block[i++] & 0x7F;
                        if (i + nLen > len) break;
                        if (!huff) name = Encoding.ASCII.GetString(block, i, nLen);
                        i += nLen;
                    }
                    if (i >= len) break;
                    bool vHuff = (block[i] & 0x80) != 0;
                    int vLen = block[i++] & 0x7F;
                    if (i + vLen > len) break;
                    if (!vHuff && (nameIdx == 8 || string.Equals(name, ":status", StringComparison.Ordinal)))
                    {
                        int parsed;
                        if (int.TryParse(Encoding.ASCII.GetString(block, i, vLen).Trim(), out parsed))
                            return parsed;
                    }
                    i += vLen;
                }
            }
            return 0;
        }

        private static ushort IpChecksum(byte[] buf, int off, int len)
        {
            uint sum = 0u;
            for (int i = 0; i + 1 < len; i += 2)
            {
                sum += (uint)(((buf[off + i] & 0xFF) << 8) | (buf[off + i + 1] & 0xFF));
            }
            if ((len & 1) != 0)
            {
                sum += (uint)((buf[off + len - 1] & 0xFF) << 8);
            }
            while ((sum >> 16) != 0u)
            {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            return (ushort)(~sum & 0xFFFFu);
        }

        private static ushort TransportChecksum(byte[] srcIp, byte[] dstIp, byte proto, byte[] buf, int off, int len)
        {
            uint sum = 0u;
            sum += (uint)(((srcIp[0] & 0xFF) << 8) | (srcIp[1] & 0xFF));
            sum += (uint)(((srcIp[2] & 0xFF) << 8) | (srcIp[3] & 0xFF));
            sum += (uint)(((dstIp[0] & 0xFF) << 8) | (dstIp[1] & 0xFF));
            sum += (uint)(((dstIp[2] & 0xFF) << 8) | (dstIp[3] & 0xFF));
            sum += proto;
            sum += (uint)(len & 0xFFFF);

            for (int i = 0; i + 1 < len; i += 2)
            {
                sum += (uint)(((buf[off + i] & 0xFF) << 8) | (buf[off + i + 1] & 0xFF));
            }
            if ((len & 1) != 0)
            {
                sum += (uint)((buf[off + len - 1] & 0xFF) << 8);
            }
            while ((sum >> 16) != 0u)
            {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            return (ushort)(~sum & 0xFFFFu);
        }

        private static uint ReadUInt32Be(byte[] buf, int off)
        {
            return ((uint)(buf[off] & 0xFF) << 24) |
                   ((uint)(buf[off + 1] & 0xFF) << 16) |
                   ((uint)(buf[off + 2] & 0xFF) << 8) |
                   (uint)(buf[off + 3] & 0xFF);
        }

        private static void WriteUInt32Be(byte[] buf, int off, uint val)
        {
            buf[off] = (byte)((val >> 24) & 0xFF);
            buf[off + 1] = (byte)((val >> 16) & 0xFF);
            buf[off + 2] = (byte)((val >> 8) & 0xFF);
            buf[off + 3] = (byte)(val & 0xFF);
        }

        private static byte[] HostOrderToIpv4Bytes(uint ipHostOrder)
        {
            return new byte[]
            {
                (byte)((ipHostOrder >> 24) & 0xFF),
                (byte)((ipHostOrder >> 16) & 0xFF),
                (byte)((ipHostOrder >> 8) & 0xFF),
                (byte)(ipHostOrder & 0xFF)
            };
        }

        private static byte[] ParseIpv4Bytes(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return null;
            string[] p = s.Trim().Split('.');
            if (p.Length != 4) return null;
            byte[] res = new byte[4];
            for (int i = 0; i < 4; i++)
            {
                int v;
                if (!int.TryParse(p[i], out v) || v < 0 || v > 255) return null;
                res[i] = (byte)v;
            }
            return res;
        }

        private static string FormatIpv4Bytes(byte[] ip)
        {
            if (ip == null || ip.Length != 4) return "0.0.0.0";
            return ip[0] + "." + ip[1] + "." + ip[2] + "." + ip[3];
        }

        private static int IndexOfBytes(byte[] hay, int start, int end, byte[] needle)
        {
            int limit = end - needle.Length;
            for (int i = start; i <= limit; i++)
            {
                bool match = true;
                for (int j = 0; j < needle.Length; j++)
                {
                    if (hay[i + j] != needle[j]) { match = false; break; }
                }
                if (match) return i;
            }
            return -1;
        }

        private static int FindCrlfCrlf(byte[] data)
        {
            for (int i = 0; i <= data.Length - 4; i++)
            {
                if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n')
                    return i;
            }
            return -1;
        }

        private static int FindCrlf(byte[] data, int start)
        {
            for (int i = start; i <= data.Length - 2; i++)
            {
                if (data[i] == '\r' && data[i + 1] == '\n')
                    return i;
            }
            return -1;
        }

        private static string ExtractJsonString(string json, string key)
        {
            if (string.IsNullOrEmpty(json) || string.IsNullOrEmpty(key)) return null;
            string needle = "\"" + key + "\"";
            int from = 0;
            while (from < json.Length)
            {
                int idx = json.IndexOf(needle, from, StringComparison.Ordinal);
                if (idx < 0) return null;
                int p = idx + needle.Length;
                while (p < json.Length && char.IsWhiteSpace(json[p])) p++;
                if (p < json.Length && json[p] == ':')
                {
                    p++;
                    while (p < json.Length && char.IsWhiteSpace(json[p])) p++;
                    if (p < json.Length && json[p] == '"')
                    {
                        p++;
                        StringBuilder sb = new StringBuilder(64);
                        while (p < json.Length)
                        {
                            char ch = json[p++];
                            if (ch == '\\' && p < json.Length)
                            {
                                char esc = json[p++];
                                if (esc == 'n') sb.Append('\n');
                                else if (esc == 'r') sb.Append('\r');
                                else if (esc == 't') sb.Append('\t');
                                else sb.Append(esc);
                            }
                            else if (ch == '"')
                            {
                                return sb.ToString();
                            }
                            else
                            {
                                sb.Append(ch);
                            }
                        }
                        return null;
                    }
                }
                from = idx + needle.Length;
            }
            return null;
        }

        private static string EscapeJson(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }

        // =========================================================================
        // Native Windows Schannel & CryptoAPI P/Invoke Declarations
        // =========================================================================

        private static class NativeSchannel
        {
            public const uint X509_ASN_ENCODING = 0x00000001;
            public const uint CERT_KEY_PROV_INFO_PROP_ID = 2;

            public const int SECPKG_CRED_OUTBOUND = 2;
            public const int SECURITY_NATIVE_DREP = 0x10;
            public const int SECBUFFER_VERSION = 0;
            public const int SECBUFFER_EMPTY = 0;
            public const int SECBUFFER_DATA = 1;
            public const int SECBUFFER_TOKEN = 2;
            public const int SECBUFFER_EXTRA = 5;
            public const int SECBUFFER_STREAM_TRAILER = 6;
            public const int SECBUFFER_STREAM_HEADER = 7;
            public const int SECBUFFER_ALERT = 17;
            public const int SECBUFFER_APPLICATION_PROTOCOLS = 18;

            public const uint ISC_REQ_REPLAY_DETECT = 0x00000004;
            public const uint ISC_REQ_SEQUENCE_DETECT = 0x00000008;
            public const uint ISC_REQ_CONFIDENTIALITY = 0x00000010;
            public const uint ISC_REQ_USE_SUPPLIED_CREDS = 0x00000080;
            public const uint ISC_REQ_ALLOCATE_MEMORY = 0x00000100;
            public const uint ISC_REQ_STREAM = 0x00008000;
            public const uint ISC_REQ_MANUAL_CRED_VALIDATION = 0x00080000;

            public const int SEC_E_OK = 0;
            public const int SEC_I_CONTINUE_NEEDED = 0x00090312;
            public const int SEC_I_CONTEXT_EXPIRED = 0x00090317;
            public const int SEC_I_RENEGOTIATE = 0x00090321;
            public const int SEC_E_INCOMPLETE_MESSAGE = unchecked((int)0x80090318);

            public const uint SECPKG_ATTR_STREAM_SIZES = 4;
            public const uint SECPKG_ATTR_APPLICATION_PROTOCOL = 35;
            public const uint SECPKG_ATTR_REMOTE_CERT_CONTEXT = 83;

            public const uint SCH_CRED_NO_SERVERNAME_CHECK = 0x00000004;
            public const uint SCH_CRED_MANUAL_CRED_VALIDATION = 0x00000008;
            public const uint SCH_CRED_NO_DEFAULT_CREDS = 0x00000010;
            public const uint SCH_USE_STRONG_CRYPTO = 0x00400000;

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            public struct CRYPT_KEY_PROV_INFO
            {
                [MarshalAs(UnmanagedType.LPWStr)] public string pwszContainerName;
                [MarshalAs(UnmanagedType.LPWStr)] public string pwszProvName;
                public uint dwProvType;
                public uint dwFlags;
                public uint cProvParam;
                public IntPtr rgProvParam;
                public uint dwKeySpec;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecHandle
            {
                public IntPtr dwLower;
                public IntPtr dwUpper;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecBuffer
            {
                public int cbBuffer;
                public int BufferType;
                public IntPtr pvBuffer;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecBufferDesc
            {
                public int ulVersion;
                public int cBuffers;
                public IntPtr pBuffers;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SCHANNEL_CRED
            {
                public uint dwVersion;
                public uint cCreds;
                public IntPtr paCred;
                public IntPtr hRootStore;
                public uint cMappers;
                public IntPtr aphMappers;
                public uint cSupportedAlgs;
                public IntPtr palgSupportedAlgs;
                public uint grbitEnabledProtocols;
                public uint dwMinimumCipherStrength;
                public uint dwMaximumCipherStrength;
                public uint dwSessionLifespan;
                public uint dwFlags;
                public uint dwCredFormat;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecPkgContext_StreamSizes
            {
                public uint cbHeader;
                public uint cbTrailer;
                public uint cbMaximumMessage;
                public uint cBuffers;
                public uint cbBlockSize;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecPkgContext_ApplicationProtocol
            {
                public uint ProtoNegoStatus;
                public uint ProtoNegoExt;
                public byte ProtocolIdSize;
                [MarshalAs(UnmanagedType.ByValArray, SizeConst = 255)]
                public byte[] ProtocolId;
            }

            [DllImport("crypt32.dll", SetLastError = true)]
            public static extern IntPtr CertCreateCertificateContext(
                uint dwCertEncodingType, byte[] pbCertEncoded, int cbCertEncoded);

            [DllImport("crypt32.dll", SetLastError = true)]
            public static extern bool CertFreeCertificateContext(IntPtr pCertContext);

            [DllImport("crypt32.dll", SetLastError = true)]
            public static extern bool CertSetCertificateContextProperty(
                IntPtr pCertContext, uint dwPropId, uint dwFlags, IntPtr pvData);

            [DllImport("secur32.dll", CharSet = CharSet.Unicode)]
            public static extern int AcquireCredentialsHandleW(
                string pszPrincipal, string pszPackage, int fCredentialUse,
                IntPtr pvLogonId, ref SCHANNEL_CRED pAuthData, IntPtr pGetKeyFn, IntPtr pvGetKeyArgument,
                out SecHandle phCredential, out long ptsExpiry);

            [DllImport("secur32.dll")]
            public static extern int FreeCredentialsHandle(ref SecHandle phCredential);

            [DllImport("secur32.dll", CharSet = CharSet.Unicode)]
            public static extern int InitializeSecurityContextW(
                ref SecHandle phCredential, IntPtr phContext, string pszTargetName,
                uint fContextReq, uint Reserved1, uint TargetDataRep,
                IntPtr pInput, uint Reserved2,
                ref SecHandle phNewContext, ref SecBufferDesc pOutput,
                out uint pfContextAttr, out long ptsExpiry);

            [DllImport("secur32.dll")]
            public static extern int DeleteSecurityContext(ref SecHandle phContext);

            [DllImport("secur32.dll")]
            public static extern int FreeContextBuffer(IntPtr pvContextBuffer);

            [DllImport("secur32.dll")]
            public static extern int QueryContextAttributes(
                ref SecHandle phContext, uint ulAttribute, IntPtr pBuffer);

            [DllImport("secur32.dll")]
            public static extern int EncryptMessage(
                ref SecHandle phContext, uint fQOP, ref SecBufferDesc pMessage, uint MessageSeqNo);

            [DllImport("secur32.dll")]
            public static extern int DecryptMessage(
                ref SecHandle phContext, ref SecBufferDesc pMessage, uint MessageSeqNo, out uint pfQOP);
        }
    }
}
