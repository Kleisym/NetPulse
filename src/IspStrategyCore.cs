using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Single source of truth for NetPulse product/version strings (engine + UI + packaging).
    /// </summary>
    public static class NetPulseBuild
    {
        public const string ProductName = "NetPulse";
        public const string ShortVersion = "5.2.0";
        public const string Version = "5.2.0.0";
        public const string SemVer = "5.2.0";
        public const string DisplayName = ProductName + " " + ShortVersion;
        /// <summary>Per-user data root: %LOCALAPPDATA%\NetPulse</summary>
        public const string DataFolderName = "NetPulse";
        /// <summary>Legacy (&lt;= v6.2) data folder kept only for migration/cleanup.</summary>
        public const string LegacyDataFolderName = "NetPulseBypass";
    }

    public enum KernelTlsStrategy : int
    {
        FakeLessCompactDisorder = 0,
        ExactSeqBadAckSplit = 1,
        ExactSeqBadSumDisorder = 2,
        ExactSeqTspuTtlSplit = 3,
        ExactSeqNoAckFlagSplit = 4,
        FakeLessMicroInOrder = 5,
        SeqOverlapAndMultiFooling = 6
    }

    public enum UdpDesyncEscalationLevel : int
    {
        TtlLowRtp = 0,       // Live-wire #1259: 6x full-TTL (128) valid-checksum PolymorphicVoiceUdpDecoy
        TtlMidQuic = 1,      // Live-wire #1259: 8x full-TTL (128) valid-checksum PolymorphicVoiceUdpDecoy (48..72B)
        TtlHighStunDtls = 2, // Live-wire #1259: 8x full-TTL (128) ZERO64 decoy (live-proven 15/15)
        PostRealAndPad = 3   // Live-wire #1259: 6x pre-real + 2x post-real full-TTL (128) padded 96..192B (0x80..0xBF)
    }

    public sealed class IspTopologyProfile
    {
        public string NetworkFingerprint { get; set; }
        public int IspCoreMaxHop { get; set; }
        public int EstimatedTspuHop { get; set; }
        public int VerifiedForwardMinHops { get; set; }
        public int ActiveMtu { get; set; }
        public bool DirectQuicBlocked { get; set; }
        public bool Has16KbThrottle { get; set; }
        public bool HasDnsPoisoning { get; set; }
        public bool IsCleanIsp { get; set; }
        public int PreferredIspStrategy { get; set; }
        public uint[] QuicAliveGgcSlash24s { get; set; }
        public long UpdatedAtUtcTicks { get; set; }

        public IspTopologyProfile()
        {
            NetworkFingerprint = "default";
            ActiveMtu = 1500;
            DirectQuicBlocked = true;
            PreferredIspStrategy = -1;
            QuicAliveGgcSlash24s = new uint[0];
        }

        public IspTopologyProfile Clone()
        {
            uint[] h3Copy = (this.QuicAliveGgcSlash24s != null && this.QuicAliveGgcSlash24s.Length > 0)
                ? (uint[])this.QuicAliveGgcSlash24s.Clone()
                : new uint[0];
            return new IspTopologyProfile
            {
                NetworkFingerprint = this.NetworkFingerprint ?? "default",
                IspCoreMaxHop = this.IspCoreMaxHop,
                EstimatedTspuHop = this.EstimatedTspuHop,
                VerifiedForwardMinHops = this.VerifiedForwardMinHops,
                ActiveMtu = this.ActiveMtu > 0 ? this.ActiveMtu : 1500,
                DirectQuicBlocked = this.DirectQuicBlocked,
                Has16KbThrottle = this.Has16KbThrottle,
                HasDnsPoisoning = this.HasDnsPoisoning,
                IsCleanIsp = this.IsCleanIsp,
                PreferredIspStrategy = this.PreferredIspStrategy,
                QuicAliveGgcSlash24s = h3Copy,
                UpdatedAtUtcTicks = this.UpdatedAtUtcTicks
            };
        }
    }

    /// <summary>
    /// Thread-safe, lock-free hot-path strategy matrix and per-network ISP topology cache (v7.0).
    /// </summary>
    public static class IspStrategyCore
    {
        public const string CacheVersionString = "5.2.0";
        internal const int CacheSchemaVersion = 12;
        internal static Func<long> WinDivertServerHelloLocksProvider;
        // Legacy retired v5.1.0 providers retained only for backward test compilation (v5.2.0 retired :10815 GGC race).
        internal static Func<long> WinDivertGgcWinsProvider;
        internal static Func<long> WinDivertGgcSilenceAbortsProvider;
        public const int MaxPersistedQuicAliveGgcSlash24s = 32;
        public const int StrategyCount = 7;
        private const int AllStrategiesMask = (1 << StrategyCount) - 1;

        private const int MaxTargetEntries = 1024;
        private const int MaxBlackholedTcp443Entries = 1024;
        private const int MaxPersistedTargetsPerNetwork = 128;
        private const int MaxPersistedDead443GlobalGgcPerNetwork = 64;
        private const int MaxSavedNetworks = 16;
        private const int MaxCachedServerHops = 64;
        public const int PersistedDead443GlobalGgcTtlHours = 2;
        public const int CurrentDead443SchemaVersion = 2;
        public const int BlackholedTcp443StrikeThreshold = 2;
        public const int BlackholedTcp443TtlSeconds = 600;
        public const int BlackholedTcp443StrikeWindowSeconds = 45;
        public const int BlackholedTcp443RecoveryProbeIntervalSeconds = 60;
        private static readonly long PersistedDead443GlobalGgcTtlTicks = TimeSpan.FromHours(PersistedDead443GlobalGgcTtlHours).Ticks;
        private static readonly long BlackholedTcp443TtlTicks = TimeSpan.FromSeconds(BlackholedTcp443TtlSeconds).Ticks;
        private static readonly long BlackholedTcp443StrikeWindowTicks = TimeSpan.FromSeconds(BlackholedTcp443StrikeWindowSeconds).Ticks;
        private static readonly long BlackholedTcp443RecoveryProbeIntervalTicks = TimeSpan.FromSeconds(BlackholedTcp443RecoveryProbeIntervalSeconds).Ticks;
        public const int LockedEntryUnlockStrikeThreshold = 2;
        public const int LockedEntryUnlockStrikeWindowSeconds = 15;
        public const long SustainedTransferMinBytes = 65536L;
        public const int PostTlsEarlyFailDemoteStrikes = 2;
        public const int PostTlsFailWindowSeconds = 30;
        private static readonly long ThrottledMaskTtlTicks = TimeSpan.FromMinutes(15).Ticks;
        private static readonly long LockedEntryTtlTicks = TimeSpan.FromHours(6).Ticks;
        private static readonly long ProvisionalLockedEntryTtlTicks = TimeSpan.FromMinutes(30).Ticks;
        private static readonly long LockedEntryUnlockStrikeWindowTicks = TimeSpan.FromSeconds(LockedEntryUnlockStrikeWindowSeconds).Ticks;
        private static readonly long PostTlsFailWindowTicks = TimeSpan.FromSeconds(PostTlsFailWindowSeconds).Ticks;
        private static readonly long StallWindowTicks = TimeSpan.FromSeconds(30).Ticks;
        private static readonly long FailureRotateReuseWindowTicks = TimeSpan.FromSeconds(20).Ticks;

        internal static Func<long> UtcNowTicksOverrideForTest;
        internal static string CacheFilePathOverrideForTest { get; set; }
        private static long NowUtcTicks()
        {
            Func<long> hook = UtcNowTicksOverrideForTest;
            return hook != null ? hook() : DateTime.UtcNow.Ticks;
        }

        private static readonly byte[] EmptyVoiceTtls = new byte[0];
        private static readonly byte[] DefaultFallbackVoiceTtls = new byte[] { 3, 4, 5, 6 };

        private sealed class TargetStrategyEntry
        {
            public KernelTlsStrategy Strategy;
            public bool Locked;
            public long LockedUntilUtcTicks;
            public int SuccessCount;
            public int ProvisionalWins;
            public int VerifiedByteWins;
            public int RotationCount;
            public int ThrottledMask;
            public long ThrottledUntilUtcTicks;
            public int PendingStallMask;
            public long StallWindowStartUtcTicks;
            public int PendingUnlockStrikes;
            public long UnlockStrikeWindowStartUtcTicks;
            public int PostTlsEarlyFailStrikes;
            public long PostTlsFailWindowStartUtcTicks;
            public long LastUsedTicks;
            public string OwnerSld;
        }

        private sealed class StrategySnapshot
        {
            public readonly KernelTlsStrategy Strategy;
            public readonly bool Locked;
            public readonly long LockedUntilUtcTicks;
            public readonly int SuccessCount;
            public readonly int ProvisionalWins;
            public readonly int VerifiedByteWins;
            public readonly int RotationCount;
            public readonly long LastUsedTicks;
            public readonly string OwnerSld;

            public StrategySnapshot(TargetStrategyEntry e)
            {
                Strategy = e.Strategy;
                Locked = e.Locked;
                LockedUntilUtcTicks = e.LockedUntilUtcTicks;
                SuccessCount = e.SuccessCount;
                ProvisionalWins = e.ProvisionalWins;
                VerifiedByteWins = e.VerifiedByteWins;
                RotationCount = e.RotationCount;
                LastUsedTicks = e.LastUsedTicks;
                OwnerSld = e.OwnerSld;
            }
        }

        internal static bool IsTargetLockedForTest(string hostKey)
        {
            if (string.IsNullOrWhiteSpace(hostKey)) return false;
            long now = NowUtcTicks();
            StrategySnapshot snap;
            if (hostKey.StartsWith("d:", StringComparison.OrdinalIgnoreCase) ||
                hostKey.StartsWith("h:", StringComparison.OrdinalIgnoreCase) ||
                hostKey.StartsWith("i:", StringComparison.OrdinalIgnoreCase))
            {
                if (_hotSnapshots.TryGetValue(hostKey.Trim().ToLowerInvariant(), out snap) && snap != null)
                {
                    return snap.Locked && (snap.LockedUntilUtcTicks <= 0 || now < snap.LockedUntilUtcTicks);
                }
                return false;
            }
            string normHost = NormalizeHost(hostKey);
            if (string.IsNullOrEmpty(normHost)) return false;
            if (_hotSnapshots.TryGetValue("h:" + normHost, out snap) && snap != null)
            {
                return snap.Locked && (snap.LockedUntilUtcTicks <= 0 || now < snap.LockedUntilUtcTicks);
            }
            return false;
        }

        internal static int TargetCountForTest
        {
            get { lock (SyncLock) { return _targets.Count; } }
        }

        internal static int GetRotationCountForTest(string hostKey)
        {
            string normHost = NormalizeHost(hostKey);
            if (string.IsNullOrEmpty(normHost)) return 0;
            lock (SyncLock)
            {
                TargetStrategyEntry entry;
                if (_targets.TryGetValue("h:" + normHost, out entry) && entry != null)
                    return entry.RotationCount;
                return 0;
            }
        }

        internal static bool ContainsIpTargetForTest(string ipKey)
        {
            string normIp = NormalizeIp(ipKey);
            if (string.IsNullOrEmpty(normIp)) return false;
            lock (SyncLock)
            {
                return _targets.ContainsKey("i:" + normIp);
            }
        }

        internal static int GetThrottledMaskForTest(string hostKey)
        {
            string normHost = NormalizeHost(hostKey);
            if (string.IsNullOrEmpty(normHost)) return 0;
            long now = NowUtcTicks();
            lock (SyncLock)
            {
                TargetStrategyEntry entry;
                if (_targets.TryGetValue("h:" + normHost, out entry))
                {
                    RefreshThrottleEntryLocked(entry, now);
                    return entry.ThrottledMask;
                }
                return 0;
            }
        }

        private sealed class NetworkCacheRecord
        {
            public IspTopologyProfile Profile;
            public Dictionary<string, TargetStrategyEntry> Targets;
            public Dictionary<uint, long> Dead443GlobalGgcIps;
            public int Dead443SchemaVersion;
            public long SavedAtUtcTicks;
        }

        private static readonly object SyncLock = new object();
        private static readonly object SaveFileLock = new object();
        private static volatile IspTopologyProfile _activeProfile = CreateDefaultProfile();
        private static volatile byte[][] _voiceTtlTable = BuildVoiceTtlTable(_activeProfile.EstimatedTspuHop);
        private static readonly Dictionary<string, TargetStrategyEntry> _targets =
            new Dictionary<string, TargetStrategyEntry>(StringComparer.Ordinal);
        private static readonly ConcurrentDictionary<string, StrategySnapshot> _hotSnapshots =
            new ConcurrentDictionary<string, StrategySnapshot>(StringComparer.Ordinal);
        private static readonly ConcurrentDictionary<uint, long> _persistedDead443GlobalGgcIps =
            new ConcurrentDictionary<uint, long>();
        private static readonly List<uint> _persistedQuicAliveGgcSlash24s =
            new List<uint>(MaxPersistedQuicAliveGgcSlash24s);
        private static int _pendingAsyncSave;
        private static int _asyncSaveDirty;
        private struct BlackholedTcp443Key : IEquatable<BlackholedTcp443Key>
        {
            public readonly uint IpHostOrder;
            public readonly string Host;

            public BlackholedTcp443Key(uint ipHostOrder, string host)
            {
                IpHostOrder = ipHostOrder;
                Host = host ?? string.Empty;
            }

            public bool Equals(BlackholedTcp443Key other)
            {
                return IpHostOrder == other.IpHostOrder &&
                       string.Equals(Host, other.Host, StringComparison.Ordinal);
            }

            public override bool Equals(object obj)
            {
                return obj is BlackholedTcp443Key && Equals((BlackholedTcp443Key)obj);
            }

            public override int GetHashCode()
            {
                unchecked
                {
                    return ((int)IpHostOrder * 397) ^ StringComparer.Ordinal.GetHashCode(Host ?? string.Empty);
                }
            }
        }

        private sealed class BlackholedTcp443Entry
        {
            public readonly int ConsecutiveFailures;
            public readonly long LastFailureUtcTicks;
            public readonly long BlackholedUntilUtcTicks;
            public readonly long NextRecoveryProbeUtcTicks;

            public BlackholedTcp443Entry(
                int consecutiveFailures,
                long lastFailureUtcTicks,
                long blackholedUntilUtcTicks,
                long nextRecoveryProbeUtcTicks)
            {
                ConsecutiveFailures = consecutiveFailures;
                LastFailureUtcTicks = lastFailureUtcTicks;
                BlackholedUntilUtcTicks = blackholedUntilUtcTicks;
                NextRecoveryProbeUtcTicks = nextRecoveryProbeUtcTicks;
            }
        }

        private static readonly ConcurrentDictionary<BlackholedTcp443Key, BlackholedTcp443Entry> _blackholedTcp443Ips =
            new ConcurrentDictionary<BlackholedTcp443Key, BlackholedTcp443Entry>();

        internal static bool IsSharedAnycastCdnIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFFu;
            uint b1 = (ip >> 16) & 0xFFu;
            uint b2 = (ip >> 8) & 0xFFu;
            // Cloudflare shared edge anycast
            if ((b0 == 104u && b1 >= 16u && b1 <= 31u) ||
                (b0 == 172u && b1 >= 64u && b1 <= 71u) ||
                (b0 == 162u && (b1 == 158u || b1 == 159u)) ||
                (b0 == 188u && b1 == 114u && b2 >= 96u && b2 <= 111u) ||
                (b0 == 198u && b1 == 41u && b2 >= 128u) ||
                (b0 == 141u && b1 == 101u && b2 >= 64u && b2 <= 127u) ||
                (b0 == 108u && b1 == 162u && b2 >= 192u) ||
                (b0 == 190u && b1 == 93u && b2 >= 240u) ||
                (b0 == 197u && b1 == 234u && b2 >= 240u && b2 <= 243u))
                return true;
            // Fastly shared edge anycast
            if ((b0 == 151u && b1 == 101u) || (b0 == 199u && b1 == 232u))
                return true;
            // Akamai shared edge anycast
            if ((b0 == 23u && b1 >= 32u && b1 <= 63u) ||
                (b0 == 23u && b1 >= 192u && b1 <= 223u) ||
                (b0 == 104u && b1 >= 64u && b1 <= 127u) ||
                (b0 == 184u && b1 >= 24u && b1 <= 31u))
                return true;
            // CloudFront shared edge anycast
            if ((b0 == 3u && b1 >= 160u && b1 <= 175u) ||
                (b0 == 13u && (b1 == 32u || b1 == 33u || (b1 >= 224u && b1 <= 227u) || b1 == 249u)) ||
                (b0 == 18u && ((b1 >= 64u && b1 <= 67u) || b1 == 154u || b1 == 155u ||
                    (b1 >= 160u && b1 <= 175u) || b1 == 238u || b1 == 239u || b1 == 244u || b1 == 245u)) ||
                (b0 == 52u && (b1 == 84u || b1 == 85u || b1 == 222u)) ||
                (b0 == 54u && (b1 == 182u || b1 == 192u || b1 == 230u)) ||
                (b0 == 65u && (b1 == 8u || b1 == 9u)) ||
                (b0 == 99u && (b1 == 84u || b1 == 85u || b1 == 86u)) ||
                (b0 == 108u && (b1 == 138u || b1 == 139u || (b1 >= 156u && b1 <= 159u))) ||
                (b0 == 130u && b1 == 176u) ||
                (b0 == 143u && b1 == 204u) ||
                (b0 == 205u && b1 == 251u && b2 >= 192u))
                return true;
            // Google / GGC shared anycast & edge clusters (prevent single-host failures from poisoning bare shared IPs)
            if ((b0 == 95u && b1 == 181u && b2 == 16u) ||
                (b0 == 74u && b1 == 125u) ||
                (b0 == 173u && b1 == 194u) ||
                (b0 == 209u && b1 == 85u && b2 >= 128u) ||
                (b0 == 142u && (b1 == 250u || b1 == 251u)) ||
                (b0 == 172u && b1 == 217u) ||
                (b0 == 172u && b1 == 253u) ||
                (b0 == 192u && (b1 == 178u || b1 == 179u)))
                return true;
            return false;
        }
        private static long _totalRotations;
        private static long _totalLocks;
        private static int _midStreamThrottlesDetected;
        private static int _sldSharedHits;

        public static int MidStreamThrottlesDetected => System.Threading.Volatile.Read(ref _midStreamThrottlesDetected);
        public static int SldSharedHits => System.Threading.Volatile.Read(ref _sldSharedHits);
        public static long TotalWins { get { lock (SyncLock) { return _totalLocks; } } }

        private static IspTopologyProfile CreateDefaultProfile(string fingerprint = "default")
        {
            return new IspTopologyProfile
            {
                NetworkFingerprint = string.IsNullOrWhiteSpace(fingerprint) ? "default" : fingerprint.Trim(),
                IspCoreMaxHop = 0,
                EstimatedTspuHop = 0,
                VerifiedForwardMinHops = 0,
                ActiveMtu = 1500,
                DirectQuicBlocked = true,
                Has16KbThrottle = false,
                HasDnsPoisoning = false,
                IsCleanIsp = false,
                PreferredIspStrategy = -1,
                QuicAliveGgcSlash24s = new uint[0],
                UpdatedAtUtcTicks = 0
            };
        }

        private static int ClampInt(int value, int min, int max)
        {
            if (value < min) return min;
            if (value > max) return max;
            return value;
        }

        private static IspTopologyProfile SanitizeProfile(IspTopologyProfile src, string fallbackFingerprint)
        {
            string fp = src != null && !string.IsNullOrWhiteSpace(src.NetworkFingerprint)
                ? src.NetworkFingerprint.Trim()
                : (!string.IsNullOrWhiteSpace(fallbackFingerprint) ? fallbackFingerprint.Trim() : "default");

            int coreMax = src != null && src.IspCoreMaxHop > 0 ? ClampInt(src.IspCoreMaxHop, 1, 32) : 0;
            int tspuHop = 0;
            if (src != null && src.EstimatedTspuHop > 0)
            {
                tspuHop = ClampInt(src.EstimatedTspuHop, 3, 14);
            }
            else if (coreMax > 0)
            {
                tspuHop = ClampInt(coreMax + 1, 3, 14);
            }

            int verifiedFwd = (src != null && src.VerifiedForwardMinHops > 0) ? ClampInt(src.VerifiedForwardMinHops, 1, 64) : 0;
            int mtu = (src != null && src.ActiveMtu >= 576) ? Math.Min(src.ActiveMtu, 1500) : 1500;
            int prefStrategy = (src != null && src.PreferredIspStrategy >= 0 && src.PreferredIspStrategy < StrategyCount)
                ? src.PreferredIspStrategy
                : -1;
            long ticks = (src != null && src.UpdatedAtUtcTicks > 0) ? src.UpdatedAtUtcTicks : DateTime.UtcNow.Ticks;
            uint[] h3Slash24s = SanitizeQuicAliveGgcSlash24s(src != null ? src.QuicAliveGgcSlash24s : null);

            return new IspTopologyProfile
            {
                NetworkFingerprint = fp,
                IspCoreMaxHop = coreMax,
                EstimatedTspuHop = tspuHop,
                VerifiedForwardMinHops = verifiedFwd,
                ActiveMtu = mtu,
                DirectQuicBlocked = src != null ? src.DirectQuicBlocked : true,
                Has16KbThrottle = src != null && src.Has16KbThrottle,
                HasDnsPoisoning = src != null && src.HasDnsPoisoning,
                IsCleanIsp = src != null && src.IsCleanIsp,
                PreferredIspStrategy = prefStrategy,
                QuicAliveGgcSlash24s = h3Slash24s,
                UpdatedAtUtcTicks = ticks
            };
        }

        private static byte[][] BuildVoiceTtlTable(int estimatedTspuHop)
        {
            byte[][] table = new byte[MaxCachedServerHops + 1][];
            byte[] baseBand;
            if (estimatedTspuHop > 0)
            {
                int t = ClampInt(estimatedTspuHop, 3, 14);
                int low = Math.Max(2, t - 2);
                baseBand = new byte[]
                {
                    (byte)low,
                    (byte)Math.Min(12, low + 1),
                    (byte)Math.Min(12, low + 2),
                    (byte)Math.Min(12, low + 3)
                };

                // When server hops are unknown (index 0), ALWAYS cap strictly at <= 6 (never 13..16)
                int uLow = Math.Min(3, low);
                table[0] = new byte[]
                {
                    (byte)uLow,
                    (byte)Math.Min(6, uLow + 1),
                    (byte)Math.Min(6, uLow + 2),
                    (byte)Math.Min(6, uLow + 3)
                };
            }
            else
            {
                baseBand = DefaultFallbackVoiceTtls;
                table[0] = baseBand;
            }

            for (int serverHops = 1; serverHops <= MaxCachedServerHops; serverHops++)
            {
                int maxSafe = serverHops - 2;
                if (maxSafe < 2)
                {
                    table[serverHops] = EmptyVoiceTtls;
                    continue;
                }

                bool allFit = true;
                for (int i = 0; i < baseBand.Length; i++)
                {
                    if (baseBand[i] > maxSafe)
                    {
                        allFit = false;
                        break;
                    }
                }

                if (allFit)
                {
                    table[serverHops] = baseBand;
                    continue;
                }

                if (maxSafe <= 5)
                {
                    int count = maxSafe - 1;
                    byte[] smallBand = new byte[count];
                    for (int i = 0; i < count; i++)
                    {
                        smallBand[i] = (byte)(2 + i);
                    }
                    table[serverHops] = smallBand;
                }
                else
                {
                    int top = Math.Min((int)baseBand[baseBand.Length - 1], maxSafe);
                    int low = Math.Max(2, top - 3);
                    table[serverHops] = new byte[]
                    {
                        (byte)low,
                        (byte)(low + 1),
                        (byte)(low + 2),
                        (byte)top
                    };
                }
            }

            return table;
        }

        public static IspTopologyProfile ActiveProfile
        {
            get { return _activeProfile; }
        }

        public static void UpdateTopologyProfile(IspTopologyProfile profile, bool saveToDisk = true)
        {
            if (profile == null) return;

            lock (SyncLock)
            {
                IspTopologyProfile current = _activeProfile;
                IspTopologyProfile sanitized = SanitizeProfile(profile, current != null ? current.NetworkFingerprint : "default");
                if (sanitized.QuicAliveGgcSlash24s == null || sanitized.QuicAliveGgcSlash24s.Length == 0)
                {
                    if (_persistedQuicAliveGgcSlash24s.Count > 0)
                        sanitized.QuicAliveGgcSlash24s = _persistedQuicAliveGgcSlash24s.ToArray();
                }
                else
                {
                    for (int i = sanitized.QuicAliveGgcSlash24s.Length - 1; i >= 0; i--)
                    {
                        UpsertQuicAliveGgcSlash24Locked(sanitized.QuicAliveGgcSlash24s[i]);
                    }
                    sanitized.QuicAliveGgcSlash24s = _persistedQuicAliveGgcSlash24s.ToArray();
                }
                _activeProfile = sanitized;
                _voiceTtlTable = BuildVoiceTtlTable(sanitized.EstimatedTspuHop);
                if (sanitized.ActiveMtu >= 576 && sanitized.ActiveMtu < 1500)
                {
                    PacketDesyncCodec.SetActiveInterfaceMtu(sanitized.ActiveMtu);
                }
            }

            if (saveToDisk)
            {
                SaveCacheQuietly();
            }
        }

        public static void SetVerifiedForwardMinHops(int minHops)
        {
            int clamped = minHops > 0 ? ClampInt(minHops, 1, 64) : 0;
            lock (SyncLock)
            {
                IspTopologyProfile current = _activeProfile;
                if (current == null)
                {
                    current = CreateDefaultProfile("default");
                }
                if (current.VerifiedForwardMinHops == clamped) return;
                IspTopologyProfile updated = current.Clone();
                updated.VerifiedForwardMinHops = clamped;
                updated.UpdatedAtUtcTicks = NowUtcTicks();
                _activeProfile = updated;
            }
        }

        public static byte[] GetCalibratedVoiceDecoyTtls(byte measuredServerHops = 0)
        {
            byte[][] table = _voiceTtlTable;
            if (measuredServerHops == 0) return table[0];
            if (measuredServerHops <= MaxCachedServerHops) return table[measuredServerHops];
            return table[0];
        }

        /// <summary>
        /// Live-wire-proven (#1259) full-TTL (128) UDP voice/STUN/DTLS decoy burst schedule across 4 escalation levels:
        /// - L0 (TtlLowRtp):       6x TTL=128 valid-checksum PolymorphicVoiceUdpDecoy
        /// - L1 (TtlMidQuic):      8x TTL=128 valid-checksum PolymorphicVoiceUdpDecoy (48..72B)
        /// - L2 (TtlHighStunDtls): 8x TTL=128 valid-checksum ZERO64 decoy
        /// - L3 (PostRealAndPad):  6x TTL=128 pre-real (callers emit 2x post-real at TTL=128)
        /// NEVER caps at TTL &lt;= 6 or &lt;= 8 so all decoys reach border TSPU nodes regardless of hop count.
        /// </summary>
        public static byte[] GetEscalatedUdpDecoyTtls(UdpDesyncEscalationLevel level, byte measuredServerHops = 0)
        {
            switch (level)
            {
                case UdpDesyncEscalationLevel.TtlMidQuic:
                    return new byte[] { 128, 128, 128, 128, 128, 128, 128, 128 };
                case UdpDesyncEscalationLevel.TtlHighStunDtls:
                    return new byte[] { 128, 128, 128, 128, 128, 128, 128, 128 };
                case UdpDesyncEscalationLevel.PostRealAndPad:
                    return new byte[] { 128, 128, 128, 128, 128, 128 };
                case UdpDesyncEscalationLevel.TtlLowRtp:
                default:
                    return new byte[] { 128, 128, 128, 128, 128, 128 };
            }
        }

        private static bool EvaluateBlackholedEntry(BlackholedTcp443Key key, BlackholedTcp443Entry entry, long now, bool allowRecoveryProbe)
        {
            if (entry == null) return false;
            if (entry.BlackholedUntilUtcTicks > 0)
            {
                if (now >= entry.BlackholedUntilUtcTicks)
                {
                    var coll = (ICollection<KeyValuePair<BlackholedTcp443Key, BlackholedTcp443Entry>>)_blackholedTcp443Ips;
                    coll.Remove(new KeyValuePair<BlackholedTcp443Key, BlackholedTcp443Entry>(key, entry));
                    return false;
                }
                if (allowRecoveryProbe && entry.NextRecoveryProbeUtcTicks > 0 && now >= entry.NextRecoveryProbeUtcTicks)
                {
                    var bumped = new BlackholedTcp443Entry(
                        entry.ConsecutiveFailures,
                        entry.LastFailureUtcTicks,
                        entry.BlackholedUntilUtcTicks,
                        now + BlackholedTcp443RecoveryProbeIntervalTicks);
                    if (_blackholedTcp443Ips.TryUpdate(key, bumped, entry))
                    {
                        // Let ONE single recovery probe attempt direct TCP/TLS every 60s.
                        return false;
                    }
                }
                return true;
            }
            if (entry.LastFailureUtcTicks <= 0 || (now - entry.LastFailureUtcTicks) > BlackholedTcp443StrikeWindowTicks)
            {
                var coll = (ICollection<KeyValuePair<BlackholedTcp443Key, BlackholedTcp443Entry>>)_blackholedTcp443Ips;
                coll.Remove(new KeyValuePair<BlackholedTcp443Key, BlackholedTcp443Entry>(key, entry));
            }
            return false;
        }

        public static bool IsBlackholedTcp443Ip(uint ipHostOrder)
        {
            return IsBlackholedTcp443Ip(ipHostOrder, null, false);
        }

        public static bool IsBlackholedTcp443Ip(uint ipHostOrder, string hostHint, bool allowRecoveryProbe = true)
        {
            if (ipHostOrder == 0 || _blackholedTcp443Ips.IsEmpty) return false;
            long now = NowUtcTicks();
            string normHost = NormalizeHost(hostHint);
            bool sharedCdn = IsSharedAnycastCdnIpv4(ipHostOrder);

            if (!string.IsNullOrEmpty(normHost))
            {
                BlackholedTcp443Key exactKey = new BlackholedTcp443Key(ipHostOrder, normHost);
                BlackholedTcp443Entry entry;
                if (_blackholedTcp443Ips.TryGetValue(exactKey, out entry) && entry != null)
                {
                    if (EvaluateBlackholedEntry(exactKey, entry, now, allowRecoveryProbe))
                        return true;
                    return false;
                }
                if (!sharedCdn)
                {
                    BlackholedTcp443Key bareKey = new BlackholedTcp443Key(ipHostOrder, string.Empty);
                    if (_blackholedTcp443Ips.TryGetValue(bareKey, out entry) && entry != null)
                    {
                        return EvaluateBlackholedEntry(bareKey, entry, now, allowRecoveryProbe);
                    }
                }
                return false;
            }

            // Hostless check: first check bare IP key, then (only on non-shared-CDN IPs) any matching host entry.
            BlackholedTcp443Key noHostKey = new BlackholedTcp443Key(ipHostOrder, string.Empty);
            BlackholedTcp443Entry bareEntry;
            if (_blackholedTcp443Ips.TryGetValue(noHostKey, out bareEntry) && bareEntry != null)
            {
                if (EvaluateBlackholedEntry(noHostKey, bareEntry, now, allowRecoveryProbe))
                    return true;
            }
            if (!sharedCdn)
            {
                foreach (var kv in _blackholedTcp443Ips)
                {
                    if (kv.Key.IpHostOrder == ipHostOrder && kv.Key.Host.Length > 0)
                    {
                        if (EvaluateBlackholedEntry(kv.Key, kv.Value, now, allowRecoveryProbe))
                            return true;
                    }
                }
            }
            return false;
        }

        public static void RecordBlackholedTcp443Ip(uint ipHostOrder, string hostHint = null)
        {
            RecordBlackholedTcp443Ip(ipHostOrder, hostHint, false);
        }

        public static void RecordBlackholedTcp443Ip(uint ipHostOrder, string hostHint, bool immediatePromotion)
        {
            if (ipHostOrder == 0) return;
            string normHost = NormalizeHost(hostHint) ?? string.Empty;
            // Never poison a bare shared anycast CDN IP (Cloudflare/Akamai/Fastly/CloudFront) without a specific host!
            if (normHost.Length == 0 && IsSharedAnycastCdnIpv4(ipHostOrder))
                return;

            long now = NowUtcTicks();
            if (_blackholedTcp443Ips.Count >= MaxBlackholedTcp443Entries)
            {
                foreach (var kv in _blackholedTcp443Ips)
                {
                    BlackholedTcp443Entry e = kv.Value;
                    bool expired = e == null ||
                        (e.BlackholedUntilUtcTicks > 0 && now >= e.BlackholedUntilUtcTicks) ||
                        (e.BlackholedUntilUtcTicks <= 0 && (now - e.LastFailureUtcTicks) > BlackholedTcp443StrikeWindowTicks);
                    if (expired)
                    {
                        BlackholedTcp443Entry removed;
                        _blackholedTcp443Ips.TryRemove(kv.Key, out removed);
                    }
                }
                if (_blackholedTcp443Ips.Count >= MaxBlackholedTcp443Entries)
                {
                    int target = Math.Max(1, _blackholedTcp443Ips.Count / 2);
                    foreach (var kv in _blackholedTcp443Ips)
                    {
                        if (target-- <= 0) break;
                        BlackholedTcp443Entry evicted;
                        _blackholedTcp443Ips.TryRemove(kv.Key, out evicted);
                    }
                }
            }

            BlackholedTcp443Key bhKey = new BlackholedTcp443Key(ipHostOrder, normHost);
            // Keep 2-strike guard for non-race transient single hits; confirmed full-race failures & post-TLS
            // stalls promote immediately to 600s TTL with 60s recovery probe window (cleared immediately on ServerHello!).
            _blackholedTcp443Ips.AddOrUpdate(
                bhKey,
                delegate(BlackholedTcp443Key key)
                {
                    if (immediatePromotion)
                    {
                        return new BlackholedTcp443Entry(
                            BlackholedTcp443StrikeThreshold,
                            now,
                            now + BlackholedTcp443TtlTicks,
                            now + BlackholedTcp443RecoveryProbeIntervalTicks);
                    }
                    return new BlackholedTcp443Entry(1, now, 0L, 0L);
                },
                delegate(BlackholedTcp443Key key, BlackholedTcp443Entry prev)
                {
                    if (immediatePromotion)
                    {
                        int failures = (prev != null && prev.ConsecutiveFailures >= BlackholedTcp443StrikeThreshold)
                            ? prev.ConsecutiveFailures + 1
                            : BlackholedTcp443StrikeThreshold;
                        return new BlackholedTcp443Entry(
                            failures,
                            now,
                            now + BlackholedTcp443TtlTicks,
                            now + BlackholedTcp443RecoveryProbeIntervalTicks);
                    }
                    if (prev == null)
                        return new BlackholedTcp443Entry(1, now, 0L, 0L);

                    if (prev.BlackholedUntilUtcTicks > 0 && now < prev.BlackholedUntilUtcTicks)
                    {
                        return new BlackholedTcp443Entry(
                            prev.ConsecutiveFailures + 1,
                            now,
                            now + BlackholedTcp443TtlTicks,
                            now + BlackholedTcp443RecoveryProbeIntervalTicks);
                    }

                    if ((prev.BlackholedUntilUtcTicks > 0 && now >= prev.BlackholedUntilUtcTicks) ||
                        prev.LastFailureUtcTicks <= 0 ||
                        (now - prev.LastFailureUtcTicks) > BlackholedTcp443StrikeWindowTicks)
                    {
                        return new BlackholedTcp443Entry(1, now, 0L, 0L);
                    }

                    int nextFailures = prev.ConsecutiveFailures + 1;
                    bool promoted = nextFailures >= BlackholedTcp443StrikeThreshold;
                    long until = promoted ? (now + BlackholedTcp443TtlTicks) : 0L;
                    long nextProbe = promoted ? (now + BlackholedTcp443RecoveryProbeIntervalTicks) : 0L;
                    return new BlackholedTcp443Entry(nextFailures, now, until, nextProbe);
                });
        }

        public static void ClearBlackholedTcp443Ips()
        {
            _blackholedTcp443Ips.Clear();
        }

        /// <summary>
        /// Strictly validates global Google GGC IPv4 prefixes (74.125/16, 173.194/16, 208.117.224/19) eligible for
        /// 24h cross-restart dead-443 persistence. Local ISP GGCs (95.181.*, 79.133.*, etc.) are NEVER persisted.
        /// </summary>
        internal static bool IsGlobalGoogleGgcIpv4ForPersist(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            uint b2 = (ipHostOrder >> 8) & 0xFFu;
            return (b0 == 74u && b1 == 125u) ||
                   (b0 == 173u && b1 == 194u) ||
                   (b0 == 208u && b1 == 117u && b2 >= 224u);
        }

        private static string FormatIpv4HostOrder(uint ipHostOrder)
        {
            return ((ipHostOrder >> 24) & 0xFFu).ToString(CultureInfo.InvariantCulture) + "." +
                   ((ipHostOrder >> 16) & 0xFFu).ToString(CultureInfo.InvariantCulture) + "." +
                   ((ipHostOrder >> 8) & 0xFFu).ToString(CultureInfo.InvariantCulture) + "." +
                   (ipHostOrder & 0xFFu).ToString(CultureInfo.InvariantCulture);
        }

        private static bool TryParseIpv4HostOrder(string ipStr, out uint ipHostOrder)
        {
            ipHostOrder = 0u;
            if (string.IsNullOrWhiteSpace(ipStr)) return false;
            System.Net.IPAddress parsed;
            if (!System.Net.IPAddress.TryParse(ipStr.Trim(), out parsed) ||
                parsed.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                return false;
            byte[] b = parsed.GetAddressBytes();
            ipHostOrder = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
            return ipHostOrder != 0u;
        }

        private static void RunAsyncSaveLoop(object state)
        {
            try
            {
                while (true)
                {
                    if (System.Threading.Interlocked.Exchange(ref _asyncSaveDirty, 0) == 0)
                        break;
                    SaveCacheQuietly();
                    if (System.Threading.Volatile.Read(ref _asyncSaveDirty) == 0)
                        break;
                }
            }
            catch { }
            finally
            {
                System.Threading.Interlocked.Exchange(ref _pendingAsyncSave, 0);
                if (System.Threading.Volatile.Read(ref _asyncSaveDirty) != 0 &&
                    System.Threading.Interlocked.CompareExchange(ref _pendingAsyncSave, 1, 0) == 0)
                {
                    System.Threading.ThreadPool.QueueUserWorkItem(RunAsyncSaveLoop);
                }
            }
        }

        private static void ScheduleAsyncCacheSave()
        {
            System.Threading.Interlocked.Exchange(ref _asyncSaveDirty, 1);
            if (System.Threading.Interlocked.CompareExchange(ref _pendingAsyncSave, 1, 0) != 0)
                return;
            System.Threading.ThreadPool.QueueUserWorkItem(RunAsyncSaveLoop);
        }

        public static bool RecordPersistedDead443GlobalGgcIp(uint ipHostOrder, bool saveAsync = true)
        {
            if (!IsGlobalGoogleGgcIpv4ForPersist(ipHostOrder))
                return false;

            long now = NowUtcTicks();
            long expires = now + PersistedDead443GlobalGgcTtlTicks;
            bool changed;
            lock (SyncLock)
            {
                if (_persistedDead443GlobalGgcIps.Count >= MaxPersistedDead443GlobalGgcPerNetwork)
                {
                    foreach (var kv in _persistedDead443GlobalGgcIps)
                    {
                        if (kv.Value <= now)
                        {
                            long ignored;
                            _persistedDead443GlobalGgcIps.TryRemove(kv.Key, out ignored);
                        }
                    }
                    while (_persistedDead443GlobalGgcIps.Count >= MaxPersistedDead443GlobalGgcPerNetwork &&
                           !_persistedDead443GlobalGgcIps.ContainsKey(ipHostOrder))
                    {
                        uint oldestIp = 0u;
                        long oldestExp = long.MaxValue;
                        foreach (var kv in _persistedDead443GlobalGgcIps)
                        {
                            if (kv.Value < oldestExp)
                            {
                                oldestExp = kv.Value;
                                oldestIp = kv.Key;
                            }
                        }
                        if (oldestIp == 0u) break;
                        long ignored;
                        _persistedDead443GlobalGgcIps.TryRemove(oldestIp, out ignored);
                    }
                }

                long prevExp;
                changed = !_persistedDead443GlobalGgcIps.TryGetValue(ipHostOrder, out prevExp) ||
                          (expires - prevExp) > TimeSpan.FromMinutes(5).Ticks;
                _persistedDead443GlobalGgcIps[ipHostOrder] = expires;
            }
            if (saveAsync && changed)
            {
                ScheduleAsyncCacheSave();
            }
            return true;
        }

        public static void ClearPersistedDead443GlobalGgcIp(uint ipHostOrder, bool saveAsync = true)
        {
            if (ipHostOrder == 0u || _persistedDead443GlobalGgcIps.IsEmpty) return;
            long removed;
            if (_persistedDead443GlobalGgcIps.TryRemove(ipHostOrder, out removed) && saveAsync)
            {
                ScheduleAsyncCacheSave();
            }
        }

        public static KeyValuePair<uint, long>[] GetPersistedDead443GlobalGgcIps()
        {
            if (_persistedDead443GlobalGgcIps.IsEmpty) return new KeyValuePair<uint, long>[0];
            long now = NowUtcTicks();
            var list = new List<KeyValuePair<uint, long>>(_persistedDead443GlobalGgcIps.Count);
            foreach (var kv in _persistedDead443GlobalGgcIps)
            {
                if (!IsGlobalGoogleGgcIpv4ForPersist(kv.Key) || kv.Value <= now)
                {
                    long ignored;
                    _persistedDead443GlobalGgcIps.TryRemove(kv.Key, out ignored);
                    continue;
                }
                list.Add(kv);
            }
            return list.ToArray();
        }

        internal static bool IsPersistablePublicSlash24(uint slash24HostOrder)
        {
            uint masked = slash24HostOrder & 0xFFFFFF00u;
            uint b0 = (masked >> 24) & 0xFFu;
            uint b1 = (masked >> 16) & 0xFFu;
            if (b0 == 0u || b0 == 10u || b0 == 127u || b0 >= 224u) return false;
            if (b0 == 100u && b1 >= 64u && b1 <= 127u) return false;
            if (b0 == 169u && b1 == 254u) return false;
            if (b0 == 172u && b1 >= 16u && b1 <= 31u) return false;
            if (b0 == 192u && b1 == 168u) return false;
            if (b0 == 198u && (b1 == 18u || b1 == 19u)) return false;
            if (b0 == 25u || b0 == 26u) return false;
            return true;
        }

        private static uint[] SanitizeQuicAliveGgcSlash24s(uint[] input)
        {
            if (input == null || input.Length == 0) return new uint[0];
            var list = new List<uint>(Math.Min(input.Length, MaxPersistedQuicAliveGgcSlash24s));
            for (int i = 0; i < input.Length && list.Count < MaxPersistedQuicAliveGgcSlash24s; i++)
            {
                uint s24 = input[i] & 0xFFFFFF00u;
                if (!IsPersistablePublicSlash24(s24)) continue;
                if (!list.Contains(s24))
                    list.Add(s24);
            }
            return list.ToArray();
        }

        private static bool UpsertQuicAliveGgcSlash24Locked(uint slash24HostOrder)
        {
            uint s24 = slash24HostOrder & 0xFFFFFF00u;
            if (!IsPersistablePublicSlash24(s24)) return false;
            int existingIdx = _persistedQuicAliveGgcSlash24s.IndexOf(s24);
            if (existingIdx == 0) return false;
            if (existingIdx > 0)
            {
                _persistedQuicAliveGgcSlash24s.RemoveAt(existingIdx);
                _persistedQuicAliveGgcSlash24s.Insert(0, s24);
                return false;
            }
            _persistedQuicAliveGgcSlash24s.Insert(0, s24);
            while (_persistedQuicAliveGgcSlash24s.Count > MaxPersistedQuicAliveGgcSlash24s)
            {
                _persistedQuicAliveGgcSlash24s.RemoveAt(_persistedQuicAliveGgcSlash24s.Count - 1);
            }
            return true;
        }

        /// <summary>
        /// Returns persisted QUIC/HTTP3-alive GGC /24 prefixes (host-order, masked 0xFFFFFF00) for the active network.
        /// Cleared ONLY on genuine network adapter/gateway fingerprint change — never on Refresh or PowerResume.
        /// </summary>
        public static uint[] GetPersistedQuicAliveGgcSlash24s()
        {
            lock (SyncLock)
            {
                return _persistedQuicAliveGgcSlash24s.Count > 0
                    ? _persistedQuicAliveGgcSlash24s.ToArray()
                    : new uint[0];
            }
        }

        /// <summary>
        /// Persists a dynamically learned QUIC/HTTP3-alive GGC /24 prefix (max 32, deduped, async debounced save).
        /// </summary>
        public static void RecordPersistedQuicAliveGgcSlash24(uint slash24HostOrder)
        {
            uint s24 = slash24HostOrder & 0xFFFFFF00u;
            if (!IsPersistablePublicSlash24(s24)) return;
            bool added;
            lock (SyncLock)
            {
                added = UpsertQuicAliveGgcSlash24Locked(s24);
                if (added && _activeProfile != null)
                {
                    IspTopologyProfile updated = _activeProfile.Clone();
                    updated.QuicAliveGgcSlash24s = _persistedQuicAliveGgcSlash24s.ToArray();
                    updated.UpdatedAtUtcTicks = NowUtcTicks();
                    _activeProfile = updated;
                }
            }
            if (added)
            {
                ScheduleAsyncCacheSave();
            }
        }

        public static void ClearBlackholedTcp443Ip(uint ipHostOrder)
        {
            if (ipHostOrder == 0 || _blackholedTcp443Ips.IsEmpty) return;
            BlackholedTcp443Entry removed;
            _blackholedTcp443Ips.TryRemove(new BlackholedTcp443Key(ipHostOrder, string.Empty), out removed);
            foreach (var kv in _blackholedTcp443Ips)
            {
                if (kv.Key.IpHostOrder == ipHostOrder)
                {
                    _blackholedTcp443Ips.TryRemove(kv.Key, out removed);
                }
            }
        }

        public static void ClearBlackholedTcp443Ip(uint ipHostOrder, string hostHint)
        {
            if (ipHostOrder == 0 || _blackholedTcp443Ips.IsEmpty) return;
            string normHost = NormalizeHost(hostHint);
            if (string.IsNullOrEmpty(normHost))
            {
                ClearBlackholedTcp443Ip(ipHostOrder);
                return;
            }
            BlackholedTcp443Entry removed;
            _blackholedTcp443Ips.TryRemove(new BlackholedTcp443Key(ipHostOrder, normHost), out removed);
            if (!IsSharedAnycastCdnIpv4(ipHostOrder))
            {
                _blackholedTcp443Ips.TryRemove(new BlackholedTcp443Key(ipHostOrder, string.Empty), out removed);
            }
        }

        private static void ClearBlackholedTcp443IpString(string normIp, string normHost = null)
        {
            if (string.IsNullOrEmpty(normIp) || _blackholedTcp443Ips.IsEmpty) return;
            System.Net.IPAddress parsedIp;
            if (System.Net.IPAddress.TryParse(normIp, out parsedIp) &&
                parsedIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                byte[] b = parsedIp.GetAddressBytes();
                uint ipHost = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                if (!string.IsNullOrEmpty(normHost))
                    ClearBlackholedTcp443Ip(ipHost, normHost);
                else
                    ClearBlackholedTcp443Ip(ipHost);
            }
        }

        private static string NormalizeHost(string hostKey)
        {
            if (string.IsNullOrWhiteSpace(hostKey)) return null;
            string s = hostKey.Trim().TrimEnd('.').ToLowerInvariant();
            if (s.Length == 0 || s.Length > 253) return null;

            bool allDigitsOrDots = true;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if ((c < '0' || c > '9') && c != '.')
                {
                    allDigitsOrDots = false;
                    break;
                }
            }
            if (allDigitsOrDots || s.IndexOf(':') >= 0) return null;
            return s;
        }

        private static string NormalizeIp(string ipKey)
        {
            if (string.IsNullOrWhiteSpace(ipKey)) return null;
            return ipKey.Trim().ToLowerInvariant();
        }

        private static string ExtractFamilyParentDomain(string normHost)
        {
            if (string.IsNullOrEmpty(normHost)) return null;
            int lastDot = normHost.LastIndexOf('.');
            if (lastDot <= 0) return null;
            int prevDot = normHost.LastIndexOf('.', lastDot - 1);
            if (prevDot < 0) return null;

            string sld = normHost.Substring(prevDot + 1);
            if (IsMultiTenantSharedDomain(sld)) return null;
            return sld;
        }

        internal static bool IsMultiTenantSharedDomainForTest(string sld)
        {
            if (string.IsNullOrWhiteSpace(sld)) return false;
            return IsMultiTenantSharedDomain(sld.Trim().TrimEnd('.').ToLowerInvariant());
        }

        private static bool IsMultiTenantSharedDomain(string sld)
        {
            return sld == "cloudfront.net" ||
                   sld == "akamaiedge.net" ||
                   sld == "akamaihd.net" ||
                   sld == "fastly.net" ||
                   sld == "fastly-edge.com" ||
                   sld == "cloudflare.net" ||
                   sld == "workers.dev" ||
                   sld == "pages.dev" ||
                   sld == "amazonaws.com" ||
                   sld == "googleusercontent.com" ||
                   sld == "googleapis.com" ||
                   sld == "google.com" ||
                   sld == "googlevideo.com" ||
                   sld == "microsoft.com" ||
                   sld == "github.com" ||
                   sld == "githubusercontent.com" ||
                   sld == "azureedge.net";
        }

        private static bool ShouldPropagateIpCache(string normHost)
        {
            if (string.IsNullOrEmpty(normHost)) return true;
            if (PacketDesyncCodec.IsPureDomesticDomain(normHost) ||
                PacketDesyncCodec.IsAntiCheatDomain(normHost) ||
                PacketDesyncCodec.IsPassthroughGameDomain(normHost) ||
                PacketDesyncCodec.IsLocalOnlyHostname(normHost) ||
                PacketDesyncCodec.IsNcsiOrConnectivityDomain(normHost))
            {
                return false;
            }
            int lastDot = normHost.LastIndexOf('.');
            if (lastDot > 0)
            {
                int prevDot = normHost.LastIndexOf('.', lastDot - 1);
                string sld = prevDot >= 0 ? normHost.Substring(prevDot + 1) : normHost;
                if (IsMultiTenantSharedDomain(sld)) return false;
            }
            return true;
        }

        /// <summary>
        /// Selects the globally preferred cold-start TLS strategy for this ISP:
        /// - Clean ISP: preserves 0-fake S0 FakeLessCompactDisorder.
        /// - TSPU ISP with locked winning strategies (S1/S2/S4/S3/S6): immediately applies the proven ISP winner
        ///   so unlisted foreign domains do not burn 1-3s on S0 + TCP RTO retries.
        /// </summary>
        public static KernelTlsStrategy GetGlobalPreferredInitialStrategy(bool isStrictTarget, bool isAggressiveMode)
        {
            IspTopologyProfile prof = _activeProfile;
            bool isCleanIsp = prof != null && prof.IsCleanIsp;
            if (isCleanIsp)
                return KernelTlsStrategy.FakeLessCompactDisorder;

            if (!_hotSnapshots.IsEmpty)
            {
                long now = NowUtcTicks();
                int[] lockCounts = new int[StrategyCount];
                int[] winSums = new int[StrategyCount];
                foreach (var kv in _hotSnapshots)
                {
                    if (kv.Key == null || kv.Key.StartsWith("i:", StringComparison.Ordinal)) continue;
                    StrategySnapshot snap = kv.Value;
                    if (!IsSnapshotLockActive(snap, now)) continue;
                    int idx = (int)snap.Strategy;
                    if (idx <= 0 || idx >= StrategyCount) continue;
                    lockCounts[idx]++;
                    winSums[idx] += Math.Max(1, snap.SuccessCount);
                }

                int bestIdx = SelectDominantStrategy(lockCounts, winSums);
                if (bestIdx > 0)
                    return (KernelTlsStrategy)bestIdx;
            }

            if (prof != null && prof.PreferredIspStrategy > 0 && prof.PreferredIspStrategy < StrategyCount)
                return (KernelTlsStrategy)prof.PreferredIspStrategy;

            if (isStrictTarget || isAggressiveMode)
                return KernelTlsStrategy.ExactSeqBadAckSplit;

            if (prof != null && (prof.Has16KbThrottle || prof.HasDnsPoisoning || prof.EstimatedTspuHop > 0))
                return KernelTlsStrategy.ExactSeqBadAckSplit;

            return KernelTlsStrategy.FakeLessCompactDisorder;
        }

        private static KernelTlsStrategy GetDefaultStrategy(bool isStrictTarget, bool isAggressiveMode)
        {
            return GetGlobalPreferredInitialStrategy(isStrictTarget, isAggressiveMode);
        }

        private static bool IsSnapshotLockActive(StrategySnapshot snap, long now)
        {
            return snap != null && snap.Locked && (snap.LockedUntilUtcTicks <= 0 || now < snap.LockedUntilUtcTicks);
        }

        private static bool IsSnapshotLockExpired(StrategySnapshot snap, long now)
        {
            return snap != null && snap.Locked && snap.LockedUntilUtcTicks > 0 && now >= snap.LockedUntilUtcTicks;
        }

        private static void SyncHotSnapshotLocked(string key, TargetStrategyEntry entry)
        {
            if (string.IsNullOrEmpty(key) || entry == null) return;
            _hotSnapshots[key] = new StrategySnapshot(entry);
        }

        public static KernelTlsStrategy GetStrategyForTarget(string hostKey, string ipKey, bool isStrictTarget, bool isAggressiveMode)
        {
            string normHost = NormalizeHost(hostKey);
            string normIp = NormalizeIp(ipKey);
            string parentSld = ExtractFamilyParentDomain(normHost);
            long now = NowUtcTicks();

            // Pure lock-free ConcurrentDictionary read (<20 ns) — never contends with SyncLock or disk saves
            StrategySnapshot snap;
            if (!string.IsNullOrEmpty(normHost))
            {
                if (_hotSnapshots.TryGetValue("h:" + normHost, out snap) && snap != null)
                {
                    if (!IsSnapshotLockExpired(snap, now))
                        return snap.Strategy;
                }
                if (!string.IsNullOrEmpty(parentSld) &&
                    _hotSnapshots.TryGetValue("d:" + parentSld, out snap) && snap != null &&
                    !IsSnapshotLockExpired(snap, now) &&
                    (snap.Locked || snap.RotationCount > 0 || snap.ProvisionalWins > 0 || snap.SuccessCount > 0))
                {
                    System.Threading.Interlocked.Increment(ref _sldSharedHits);
                    return snap.Strategy;
                }
                if (!string.IsNullOrEmpty(normIp) &&
                    ShouldPropagateIpCache(normHost) &&
                    _hotSnapshots.TryGetValue("i:" + normIp, out snap) && snap != null &&
                    IsSnapshotLockActive(snap, now) &&
                    (string.IsNullOrEmpty(snap.OwnerSld) || string.IsNullOrEmpty(parentSld) ||
                     string.Equals(snap.OwnerSld, parentSld, StringComparison.Ordinal)))
                {
                    return snap.Strategy;
                }
            }
            else if (!string.IsNullOrEmpty(normIp))
            {
                if (_hotSnapshots.TryGetValue("i:" + normIp, out snap) && snap != null &&
                    !IsSnapshotLockExpired(snap, now))
                {
                    return snap.Strategy;
                }
            }

            return GetDefaultStrategy(isStrictTarget, isAggressiveMode);
        }

        private static void RefreshThrottleEntryLocked(TargetStrategyEntry entry, long now)
        {
            if (entry == null) return;
            if (entry.ThrottledMask != 0 &&
                ((entry.ThrottledUntilUtcTicks > 0 && now >= entry.ThrottledUntilUtcTicks) ||
                 ((entry.ThrottledMask & AllStrategiesMask) == AllStrategiesMask)))
            {
                entry.ThrottledMask = 0;
                entry.ThrottledUntilUtcTicks = 0;
            }
            if (entry.PendingStallMask != 0 &&
                (entry.StallWindowStartUtcTicks <= 0 || (now - entry.StallWindowStartUtcTicks) > StallWindowTicks))
            {
                entry.PendingStallMask = 0;
                entry.StallWindowStartUtcTicks = 0;
            }
        }

        private static TargetStrategyEntry UpsertTargetLocked(
            string key, KernelTlsStrategy strategy, bool locked,
            bool incrementSuccess, bool incrementRotation, long now,
            int clearThrottleBit = -1, int addThrottleBit = -1, bool incrementProvisional = false,
            long customLockTtlTicks = 0L)
        {
            if (string.IsNullOrEmpty(key)) return null;

            long effectiveLockTtl = customLockTtlTicks > 0L ? customLockTtlTicks : LockedEntryTtlTicks;
            TargetStrategyEntry existing;
            if (_targets.TryGetValue(key, out existing))
            {
                RefreshThrottleEntryLocked(existing, now);
                existing.Strategy = strategy;
                existing.Locked = locked;
                existing.LockedUntilUtcTicks = locked ? (now + effectiveLockTtl) : 0L;
                if (incrementSuccess)
                {
                    existing.SuccessCount++;
                    existing.PendingUnlockStrikes = 0;
                    existing.UnlockStrikeWindowStartUtcTicks = 0;
                }
                if (incrementProvisional) existing.ProvisionalWins++;
                if (incrementRotation) existing.RotationCount++;
                if (clearThrottleBit >= 0 && clearThrottleBit < StrategyCount)
                {
                    int clr = 1 << clearThrottleBit;
                    existing.ThrottledMask &= ~clr;
                    existing.PendingStallMask &= ~clr;
                    if (existing.ThrottledMask == 0) existing.ThrottledUntilUtcTicks = 0;
                }
                if (addThrottleBit >= 0 && addThrottleBit < StrategyCount)
                {
                    int bit = 1 << addThrottleBit;
                    if (existing.StallWindowStartUtcTicks <= 0 || (now - existing.StallWindowStartUtcTicks) > StallWindowTicks)
                    {
                        existing.StallWindowStartUtcTicks = now;
                        existing.PendingStallMask = bit;
                    }
                    else if ((existing.PendingStallMask & bit) == 0)
                    {
                        existing.PendingStallMask |= bit;
                    }
                    else
                    {
                        existing.ThrottledMask |= bit;
                        existing.ThrottledUntilUtcTicks = now + ThrottledMaskTtlTicks;
                        existing.PendingStallMask &= ~bit;
                        if ((existing.ThrottledMask & AllStrategiesMask) == AllStrategiesMask)
                        {
                            existing.ThrottledMask = 0;
                            existing.ThrottledUntilUtcTicks = 0;
                        }
                    }
                }
                existing.LastUsedTicks = now;
                SyncHotSnapshotLocked(key, existing);
                return existing;
            }

            if (_targets.Count >= MaxTargetEntries)
            {
                EvictBatchTargetsLocked(now);
            }

            int pendingMask = 0;
            long windowStart = 0;
            if (addThrottleBit >= 0 && addThrottleBit < StrategyCount)
            {
                pendingMask = 1 << addThrottleBit;
                windowStart = now;
            }

            var created = new TargetStrategyEntry
            {
                Strategy = strategy,
                Locked = locked,
                LockedUntilUtcTicks = locked ? (now + effectiveLockTtl) : 0L,
                SuccessCount = incrementSuccess ? 1 : 0,
                ProvisionalWins = incrementProvisional ? 1 : 0,
                RotationCount = incrementRotation ? 1 : 0,
                ThrottledMask = 0,
                ThrottledUntilUtcTicks = 0,
                PendingStallMask = pendingMask,
                StallWindowStartUtcTicks = windowStart,
                LastUsedTicks = now
            };
            _targets[key] = created;
            SyncHotSnapshotLocked(key, created);
            return created;
        }

        private static void EvictBatchTargetsLocked(long now)
        {
            // First demote any expired 6-hour locks so stale entries become eligible for fast FIFO/LRU eviction
            var items = new List<KeyValuePair<string, TargetStrategyEntry>>(_targets.Count);
            foreach (var kv in _targets)
            {
                TargetStrategyEntry e = kv.Value;
                if (e != null && e.Locked && e.LockedUntilUtcTicks > 0 && now >= e.LockedUntilUtcTicks)
                {
                    e.Locked = false;
                    e.ProvisionalWins = 0;
                    e.LockedUntilUtcTicks = 0;
                    SyncHotSnapshotLocked(kv.Key, e);
                }
                items.Add(kv);
            }

            // Sort unlocked/cold first while keeping high-win (SuccessCount >= 10) locked d:/h: entries last
            items.Sort(delegate(KeyValuePair<string, TargetStrategyEntry> a, KeyValuePair<string, TargetStrategyEntry> b)
            {
                int aTier = GetEvictionKeepTier(a.Key, a.Value);
                int bTier = GetEvictionKeepTier(b.Key, b.Value);
                int tierCmp = aTier.CompareTo(bTier);
                if (tierCmp != 0) return tierCmp;
                int aSucc = a.Value != null ? a.Value.SuccessCount : 0;
                int bSucc = b.Value != null ? b.Value.SuccessCount : 0;
                int succCmp = aSucc.CompareTo(bSucc);
                if (succCmp != 0) return succCmp;
                long aTicks = a.Value != null ? a.Value.LastUsedTicks : 0L;
                long bTicks = b.Value != null ? b.Value.LastUsedTicks : 0L;
                return aTicks.CompareTo(bTicks);
            });

            int removeCount = Math.Min(64, Math.Max(1, _targets.Count - (MaxTargetEntries - 64)));
            if (removeCount > items.Count) removeCount = items.Count;
            StrategySnapshot ignored;
            for (int i = 0; i < removeCount; i++)
            {
                string key = items[i].Key;
                _targets.Remove(key);
                _hotSnapshots.TryRemove(key, out ignored);
            }
        }

        private static int GetEvictionKeepTier(string key, TargetStrategyEntry e)
        {
            if (e == null || !e.Locked) return 0;
            bool isDomainOrHost = key != null &&
                (key.StartsWith("d:", StringComparison.Ordinal) || key.StartsWith("h:", StringComparison.Ordinal));
            if (isDomainOrHost && e.SuccessCount >= 10) return 2;
            return 1;
        }

        public static int PruneStaleEntries()
        {
            if (_hotSnapshots.IsEmpty)
            {
                lock (SyncLock)
                {
                    if (_targets.Count == 0) return 0;
                }
            }
            long now = NowUtcTicks();
            int changed = 0;
            lock (SyncLock)
            {
                if (_targets.Count == 0) return 0;
                List<string> toRemove = null;
                foreach (var kv in _targets)
                {
                    TargetStrategyEntry e = kv.Value;
                    if (e == null)
                    {
                        if (toRemove == null) toRemove = new List<string>();
                        toRemove.Add(kv.Key);
                        continue;
                    }
                    RefreshThrottleEntryLocked(e, now);
                    if (e.Locked && e.LockedUntilUtcTicks > 0 && now >= e.LockedUntilUtcTicks)
                    {
                        e.Locked = false;
                        e.ProvisionalWins = 0;
                        e.LockedUntilUtcTicks = 0;
                        SyncHotSnapshotLocked(kv.Key, e);
                        changed++;
                    }
                    if (!e.Locked && e.LastUsedTicks > 0 && (now - e.LastUsedTicks) > LockedEntryTtlTicks)
                    {
                        if (toRemove == null) toRemove = new List<string>();
                        toRemove.Add(kv.Key);
                    }
                }
                if (toRemove != null)
                {
                    StrategySnapshot ignored;
                    for (int i = 0; i < toRemove.Count; i++)
                    {
                        _targets.Remove(toRemove[i]);
                        _hotSnapshots.TryRemove(toRemove[i], out ignored);
                        changed++;
                    }
                }
            }
            return changed;
        }

        public static void ClearRuntimeStrategies()
        {
            lock (SyncLock)
            {
                _targets.Clear();
                _hotSnapshots.Clear();
            }
            ClearBlackholedTcp443Ips();
        }

        /// <summary>
        /// Returns cached IPv4 target addresses previously learned in IspStrategyCore (e.g. local ISP GGC 95.181.16.x)
        /// so WintunHybridEngine can immediately seed /32 split routes on anti-cheat handoff even if browser DNS cache
        /// already resolved those hosts before Wintun started.
        /// </summary>
        internal static System.Net.IPAddress[] GetCachedTargetIpv4Addresses()
        {
            var list = new List<System.Net.IPAddress>(16);
            lock (SyncLock)
            {
                foreach (var kv in _targets)
                {
                    string key = kv.Key;
                    if (key == null || !key.StartsWith("i:", StringComparison.Ordinal)) continue;
                    string ipStr = key.Substring(2);
                    System.Net.IPAddress ip;
                    if (System.Net.IPAddress.TryParse(ipStr, out ip) &&
                        ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    {
                        byte[] b = ip.GetAddressBytes();
                        uint hostOrder = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                        if (!WinDivertEngine.IspGameThrottlingDetected && DohResolver.IsCachedDomesticOrGameIpv4Fast(hostOrder, false))
                            continue;
                        list.Add(ip);
                    }
                }
            }
            return list.ToArray();
        }

        public static void RecordStrategySuccess(string hostKey, string ipKey, KernelTlsStrategy strategy)
        {
            if ((int)strategy < 0 || (int)strategy >= StrategyCount) return;

            string normHost = NormalizeHost(hostKey);
            string normIp = NormalizeIp(ipKey);
            string parentSld = ExtractFamilyParentDomain(normHost);
            long now = NowUtcTicks();
            ClearBlackholedTcp443IpString(normIp, normHost);

            lock (SyncLock)
            {
                if (!string.IsNullOrEmpty(normHost))
                {
                    TargetStrategyEntry curH;
                    long ttlH = (_targets.TryGetValue("h:" + normHost, out curH) && curH != null && curH.Strategy == strategy && curH.VerifiedByteWins > 0)
                        ? LockedEntryTtlTicks
                        : ProvisionalLockedEntryTtlTicks;
                    var e = UpsertTargetLocked("h:" + normHost, strategy, true, true, false, now, (int)strategy, -1, false, ttlH);
                    if (e != null && e.ProvisionalWins < 2) e.ProvisionalWins = 2;
                    if (e != null) SyncHotSnapshotLocked("h:" + normHost, e);
                }
                if (!string.IsNullOrEmpty(parentSld))
                {
                    TargetStrategyEntry curD;
                    long ttlD = (_targets.TryGetValue("d:" + parentSld, out curD) && curD != null && curD.Strategy == strategy && curD.VerifiedByteWins > 0)
                        ? LockedEntryTtlTicks
                        : ProvisionalLockedEntryTtlTicks;
                    var e = UpsertTargetLocked("d:" + parentSld, strategy, true, true, false, now, (int)strategy, -1, false, ttlD);
                    if (e != null && e.ProvisionalWins < 2) e.ProvisionalWins = 2;
                    if (e != null) SyncHotSnapshotLocked("d:" + parentSld, e);
                }
                if (!string.IsNullOrEmpty(normIp) && (string.IsNullOrEmpty(normHost) || ShouldPropagateIpCache(normHost)))
                {
                    TargetStrategyEntry existingIp;
                    bool foreignSldLocked = !string.IsNullOrEmpty(parentSld) &&
                        _targets.TryGetValue("i:" + normIp, out existingIp) && existingIp != null &&
                        existingIp.Locked && (existingIp.LockedUntilUtcTicks <= 0 || now < existingIp.LockedUntilUtcTicks) &&
                        !string.IsNullOrEmpty(existingIp.OwnerSld) &&
                        !string.Equals(existingIp.OwnerSld, parentSld, StringComparison.Ordinal);
                    if (!foreignSldLocked)
                    {
                        TargetStrategyEntry curI;
                        long ttlI = (_targets.TryGetValue("i:" + normIp, out curI) && curI != null && curI.Strategy == strategy && curI.VerifiedByteWins > 0)
                            ? LockedEntryTtlTicks
                            : ProvisionalLockedEntryTtlTicks;
                        var e = UpsertTargetLocked("i:" + normIp, strategy, true, true, false, now, (int)strategy, -1, false, ttlI);
                        if (e != null)
                        {
                            if (e.ProvisionalWins < 2) e.ProvisionalWins = 2;
                            if (!string.IsNullOrEmpty(parentSld)) e.OwnerSld = parentSld;
                            SyncHotSnapshotLocked("i:" + normIp, e);
                        }
                    }
                }
                _totalLocks++;
            }
        }

        public static void RecordPostTlsOutcome(string host, string ip, int strategyId, bool cleanTransfer, long rxBytes, int elapsedMs)
        {
            if (strategyId < 0 || strategyId >= StrategyCount) return;

            KernelTlsStrategy strat = (KernelTlsStrategy)strategyId;
            string normHost = NormalizeHost(host);
            string normIp = NormalizeIp(ip);
            string parentSld = ExtractFamilyParentDomain(normHost);
            long now = NowUtcTicks();

            if (cleanTransfer && rxBytes >= SustainedTransferMinBytes)
            {
                // Sustained clean transfer (>= 64KB RX) earns the full 6-hour lock!
                ClearBlackholedTcp443IpString(normIp, normHost);
                lock (SyncLock)
                {
                    if (!string.IsNullOrEmpty(normHost))
                    {
                        var e = UpsertTargetLocked("h:" + normHost, strat, true, true, false, now, strategyId, -1, false, LockedEntryTtlTicks);
                        if (e != null)
                        {
                            if (e.ProvisionalWins < 2) e.ProvisionalWins = 2;
                            e.VerifiedByteWins++;
                            e.PostTlsEarlyFailStrikes = 0;
                            e.PostTlsFailWindowStartUtcTicks = 0;
                            SyncHotSnapshotLocked("h:" + normHost, e);
                        }
                    }
                    if (!string.IsNullOrEmpty(parentSld))
                    {
                        var e = UpsertTargetLocked("d:" + parentSld, strat, true, true, false, now, strategyId, -1, false, LockedEntryTtlTicks);
                        if (e != null)
                        {
                            if (e.ProvisionalWins < 2) e.ProvisionalWins = 2;
                            e.VerifiedByteWins++;
                            e.PostTlsEarlyFailStrikes = 0;
                            e.PostTlsFailWindowStartUtcTicks = 0;
                            SyncHotSnapshotLocked("d:" + parentSld, e);
                        }
                    }
                    if (!string.IsNullOrEmpty(normIp) && (string.IsNullOrEmpty(normHost) || ShouldPropagateIpCache(normHost)))
                    {
                        TargetStrategyEntry existingIp;
                        bool foreignSldLocked = !string.IsNullOrEmpty(parentSld) &&
                            _targets.TryGetValue("i:" + normIp, out existingIp) && existingIp != null &&
                            existingIp.Locked && (existingIp.LockedUntilUtcTicks <= 0 || now < existingIp.LockedUntilUtcTicks) &&
                            !string.IsNullOrEmpty(existingIp.OwnerSld) &&
                            !string.Equals(existingIp.OwnerSld, parentSld, StringComparison.Ordinal);
                        if (!foreignSldLocked)
                        {
                            var e = UpsertTargetLocked("i:" + normIp, strat, true, true, false, now, strategyId, -1, false, LockedEntryTtlTicks);
                            if (e != null)
                            {
                                if (e.ProvisionalWins < 2) e.ProvisionalWins = 2;
                                e.VerifiedByteWins++;
                                e.PostTlsEarlyFailStrikes = 0;
                                e.PostTlsFailWindowStartUtcTicks = 0;
                                if (!string.IsNullOrEmpty(parentSld)) e.OwnerSld = parentSld;
                                SyncHotSnapshotLocked("i:" + normIp, e);
                            }
                        }
                    }
                    _totalLocks++;
                }
                return;
            }

            if (cleanTransfer)
            {
                // Healthy short clean response (< 64KB, e.g. small API JSON): never penalize, never promote 30m -> 6h.
                return;
            }

            // Early reset / dirty EOF with < 64KB RX: demote ServerHello-only locks immediately,
            // and demote even previously byte-verified 6h locks after 2 strikes within 30s!
            if (rxBytes >= SustainedTransferMinBytes)
                return;

            int throttleBit = (rxBytes >= 16384L && rxBytes < 20480L) ? strategyId : -1;
            lock (SyncLock)
            {
                int combinedMask = 1 << strategyId;
                TargetStrategyEntry tmp;
                if (!string.IsNullOrEmpty(normHost) && _targets.TryGetValue("h:" + normHost, out tmp) && tmp != null)
                {
                    RefreshThrottleEntryLocked(tmp, now);
                    combinedMask |= tmp.ThrottledMask;
                }
                if (!string.IsNullOrEmpty(parentSld) && _targets.TryGetValue("d:" + parentSld, out tmp) && tmp != null)
                {
                    RefreshThrottleEntryLocked(tmp, now);
                    combinedMask |= tmp.ThrottledMask;
                }
                if ((combinedMask & AllStrategiesMask) == AllStrategiesMask)
                    combinedMask = 1 << strategyId;

                KernelTlsStrategy next = PickNextUntriedStrategy(strategyId, combinedMask);
                bool rotatedAny = false;

                if (!string.IsNullOrEmpty(normHost))
                {
                    if (ApplyPostTlsEarlyFailDemoteLocked("h:" + normHost, strat, next, throttleBit, now))
                        rotatedAny = true;
                }
                if (!string.IsNullOrEmpty(parentSld))
                {
                    if (ApplyPostTlsEarlyFailDemoteLocked("d:" + parentSld, strat, next, throttleBit, now))
                        rotatedAny = true;
                }
                if (!string.IsNullOrEmpty(normIp) && (string.IsNullOrEmpty(normHost) || ShouldPropagateIpCache(normHost)))
                {
                    TargetStrategyEntry iCur;
                    bool sameOwner = !_targets.TryGetValue("i:" + normIp, out iCur) || iCur == null ||
                        string.IsNullOrEmpty(iCur.OwnerSld) || string.IsNullOrEmpty(parentSld) ||
                        string.Equals(iCur.OwnerSld, parentSld, StringComparison.Ordinal);
                    if (sameOwner && ApplyPostTlsEarlyFailDemoteLocked("i:" + normIp, strat, next, throttleBit, now))
                        rotatedAny = true;
                }
                if (rotatedAny) _totalRotations++;
            }
        }

        private static bool ApplyPostTlsEarlyFailDemoteLocked(
            string key, KernelTlsStrategy failedStrat, KernelTlsStrategy nextStrat, int throttleBit, long now)
        {
            TargetStrategyEntry cur;
            bool exists = _targets.TryGetValue(key, out cur) && cur != null;
            if (!exists)
            {
                return false;
            }

            RefreshThrottleEntryLocked(cur, now);
            bool activeLock = cur.Locked && (cur.LockedUntilUtcTicks <= 0 || now < cur.LockedUntilUtcTicks);
            if (activeLock && cur.Strategy != failedStrat)
            {
                return false;
            }

            // Previously byte-verified lock resists a single transient reset, then demotes on strike #2 within 30s!
            if (activeLock && cur.VerifiedByteWins > 0)
            {
                if (cur.PostTlsFailWindowStartUtcTicks <= 0 || (now - cur.PostTlsFailWindowStartUtcTicks) > PostTlsFailWindowTicks)
                {
                    cur.PostTlsFailWindowStartUtcTicks = now;
                    cur.PostTlsEarlyFailStrikes = 1;
                    if (throttleBit >= 0) RecordPendingStallBitOnlyLocked(cur, throttleBit, now);
                    cur.LastUsedTicks = now;
                    SyncHotSnapshotLocked(key, cur);
                    return false;
                }
                cur.PostTlsEarlyFailStrikes++;
                if (cur.PostTlsEarlyFailStrikes < PostTlsEarlyFailDemoteStrikes)
                {
                    if (throttleBit >= 0) RecordPendingStallBitOnlyLocked(cur, throttleBit, now);
                    cur.LastUsedTicks = now;
                    SyncHotSnapshotLocked(key, cur);
                    return false;
                }
            }

            // Immediate demotion for ServerHello-only locks (VerifiedByteWins == 0) or confirmed 2-strike byte-verified locks!
            cur.VerifiedByteWins = 0;
            cur.ProvisionalWins = 0;
            cur.PostTlsEarlyFailStrikes = 0;
            cur.PostTlsFailWindowStartUtcTicks = 0;
            cur.PendingUnlockStrikes = 0;
            cur.UnlockStrikeWindowStartUtcTicks = 0;
            UpsertTargetLocked(key, nextStrat, false, false, true, now, -1, throttleBit);
            return true;
        }

        public static void RecordProvisionalSuccess(string hostKey, string ipKey, KernelTlsStrategy strategy)
        {
            if ((int)strategy < 0 || (int)strategy >= StrategyCount) return;

            string normHost = NormalizeHost(hostKey);
            string normIp = NormalizeIp(ipKey);
            string parentSld = ExtractFamilyParentDomain(normHost);
            long now = NowUtcTicks();
            ClearBlackholedTcp443IpString(normIp, normHost);
            int sBit = 1 << (int)strategy;

            lock (SyncLock)
            {
                bool recordedWin = false;
                if (!string.IsNullOrEmpty(normHost))
                {
                    TargetStrategyEntry cur;
                    if (_targets.TryGetValue("h:" + normHost, out cur))
                    {
                        RefreshThrottleEntryLocked(cur, now);
                        if (cur.Locked && cur.LockedUntilUtcTicks > 0 && now >= cur.LockedUntilUtcTicks)
                        {
                            cur.Locked = false;
                            cur.ProvisionalWins = 0;
                            cur.LockedUntilUtcTicks = 0;
                        }
                    }
                    bool throttled = cur != null && (cur.ThrottledMask & sBit) != 0;
                    if (!throttled)
                    {
                        bool wasLocked = cur != null && cur.Locked;
                        int nextProv = (cur != null && cur.Strategy == strategy) ? cur.ProvisionalWins + 1 : 1;
                        bool shouldLock = wasLocked || nextProv >= 2;
                        long lockTtl = (cur != null && cur.Strategy == strategy && cur.VerifiedByteWins > 0) ? LockedEntryTtlTicks : ProvisionalLockedEntryTtlTicks;
                        var updated = UpsertTargetLocked("h:" + normHost, strategy, shouldLock, true, false, now, -1, -1, true, lockTtl);
                        if (updated != null)
                        {
                            updated.ProvisionalWins = nextProv;
                            SyncHotSnapshotLocked("h:" + normHost, updated);
                        }
                        recordedWin = true;
                    }
                }
                if (!string.IsNullOrEmpty(parentSld))
                {
                    TargetStrategyEntry cur;
                    if (_targets.TryGetValue("d:" + parentSld, out cur))
                    {
                        RefreshThrottleEntryLocked(cur, now);
                        if (cur.Locked && cur.LockedUntilUtcTicks > 0 && now >= cur.LockedUntilUtcTicks)
                        {
                            cur.Locked = false;
                            cur.ProvisionalWins = 0;
                            cur.LockedUntilUtcTicks = 0;
                        }
                    }
                    bool throttled = cur != null && (cur.ThrottledMask & sBit) != 0;
                    if (!throttled)
                    {
                        bool wasLocked = cur != null && cur.Locked;
                        int nextProv = (cur != null && cur.Strategy == strategy) ? cur.ProvisionalWins + 1 : 1;
                        bool shouldLock = wasLocked || nextProv >= 2;
                        long lockTtl = (cur != null && cur.Strategy == strategy && cur.VerifiedByteWins > 0) ? LockedEntryTtlTicks : ProvisionalLockedEntryTtlTicks;
                        var updated = UpsertTargetLocked("d:" + parentSld, strategy, shouldLock, true, false, now, -1, -1, true, lockTtl);
                        if (updated != null)
                        {
                            updated.ProvisionalWins = nextProv;
                            SyncHotSnapshotLocked("d:" + parentSld, updated);
                        }
                        recordedWin = true;
                    }
                }
                if (!string.IsNullOrEmpty(normIp) && (string.IsNullOrEmpty(normHost) || ShouldPropagateIpCache(normHost)))
                {
                    TargetStrategyEntry cur;
                    if (_targets.TryGetValue("i:" + normIp, out cur))
                    {
                        RefreshThrottleEntryLocked(cur, now);
                        if (cur.Locked && cur.LockedUntilUtcTicks > 0 && now >= cur.LockedUntilUtcTicks)
                        {
                            cur.Locked = false;
                            cur.ProvisionalWins = 0;
                            cur.LockedUntilUtcTicks = 0;
                        }
                    }
                    bool foreignSldLocked = cur != null && cur.Locked && !string.IsNullOrEmpty(parentSld) &&
                        !string.IsNullOrEmpty(cur.OwnerSld) &&
                        !string.Equals(cur.OwnerSld, parentSld, StringComparison.Ordinal);
                    bool throttled = cur != null && (cur.ThrottledMask & sBit) != 0;
                    if (!throttled && !foreignSldLocked)
                    {
                        bool wasLocked = cur != null && cur.Locked;
                        int nextProv = (cur != null && cur.Strategy == strategy) ? cur.ProvisionalWins + 1 : 1;
                        bool shouldLock = wasLocked || nextProv >= 2;
                        long lockTtl = (cur != null && cur.Strategy == strategy && cur.VerifiedByteWins > 0) ? LockedEntryTtlTicks : ProvisionalLockedEntryTtlTicks;
                        var updated = UpsertTargetLocked("i:" + normIp, strategy, shouldLock, true, false, now, -1, -1, true, lockTtl);
                        if (updated != null)
                        {
                            updated.ProvisionalWins = nextProv;
                            if (!string.IsNullOrEmpty(parentSld)) updated.OwnerSld = parentSld;
                            SyncHotSnapshotLocked("i:" + normIp, updated);
                        }
                        recordedWin = true;
                    }
                }
                if (recordedWin) _totalLocks++;
            }
        }

        private static bool ShouldKeepLockedOnSingleStrikeLocked(TargetStrategyEntry entry, long now)
        {
            if (entry == null || !entry.Locked || entry.SuccessCount < 3)
                return false;
            if (entry.LockedUntilUtcTicks > 0 && now >= entry.LockedUntilUtcTicks)
                return false;

            if (entry.UnlockStrikeWindowStartUtcTicks <= 0 ||
                (now - entry.UnlockStrikeWindowStartUtcTicks) > LockedEntryUnlockStrikeWindowTicks)
            {
                entry.UnlockStrikeWindowStartUtcTicks = now;
                entry.PendingUnlockStrikes = 1;
                return true;
            }

            entry.PendingUnlockStrikes++;
            if (entry.PendingUnlockStrikes < LockedEntryUnlockStrikeThreshold)
            {
                return true;
            }

            entry.PendingUnlockStrikes = 0;
            entry.UnlockStrikeWindowStartUtcTicks = 0;
            return false;
        }

        private static void RecordPendingStallBitOnlyLocked(TargetStrategyEntry entry, int addThrottleBit, long now)
        {
            if (entry == null || addThrottleBit < 0 || addThrottleBit >= StrategyCount) return;
            int bit = 1 << addThrottleBit;
            if (entry.StallWindowStartUtcTicks <= 0 || (now - entry.StallWindowStartUtcTicks) > StallWindowTicks)
            {
                entry.StallWindowStartUtcTicks = now;
                entry.PendingStallMask = bit;
            }
            else if ((entry.PendingStallMask & bit) == 0)
            {
                entry.PendingStallMask |= bit;
            }
            else
            {
                entry.ThrottledMask |= bit;
                entry.ThrottledUntilUtcTicks = now + ThrottledMaskTtlTicks;
                entry.PendingStallMask &= ~bit;
                if ((entry.ThrottledMask & AllStrategiesMask) == AllStrategiesMask)
                {
                    entry.ThrottledMask = 0;
                    entry.ThrottledUntilUtcTicks = 0;
                }
            }
        }

        private static int SelectDominantStrategy(int[] lockCounts, int[] winSums)
        {
            // Rank fake-bearing DPI strategies by total winSums first (requiring >= 2 locks or >= 5 wins),
            // tie-breaking by lockCounts and disorder-first order S2 -> S6 -> S4 -> S1 -> S3.
            // Fake-less S0 (FakeLessCompactDisorder) and S5 (FakeLessMicroInOrder) are intentionally excluded
            // so massive non-DPI wins (e.g. googleapis.com/stripe.com) never hijack PreferredIspStrategy.
            int[] order = new int[] { 2, 6, 4, 1, 3 };
            int bestIdx = -1;
            int bestWins = 0;
            int bestLocks = 0;
            for (int i = 0; i < order.Length; i++)
            {
                int s = order[i];
                if (s == (int)KernelTlsStrategy.FakeLessCompactDisorder ||
                    s == (int)KernelTlsStrategy.FakeLessMicroInOrder)
                {
                    continue;
                }
                if (lockCounts[s] >= 2 || winSums[s] >= 5)
                {
                    if (bestIdx < 0 || winSums[s] > bestWins || (winSums[s] == bestWins && lockCounts[s] > bestLocks))
                    {
                        bestIdx = s;
                        bestWins = winSums[s];
                        bestLocks = lockCounts[s];
                    }
                }
            }
            return bestIdx;
        }

        private static int ComputeDominantWinningStrategyLocked(long now)
        {
            int[] lockCounts = new int[StrategyCount];
            int[] winSums = new int[StrategyCount];
            foreach (var kv in _targets)
            {
                if (kv.Key == null || kv.Key.StartsWith("i:", StringComparison.Ordinal)) continue;
                TargetStrategyEntry e = kv.Value;
                if (e == null || !e.Locked) continue;
                if (e.LockedUntilUtcTicks > 0 && now >= e.LockedUntilUtcTicks) continue;
                int idx = (int)e.Strategy;
                if (idx <= 0 || idx >= StrategyCount) continue;
                lockCounts[idx]++;
                winSums[idx] += Math.Max(1, e.SuccessCount);
            }

            return SelectDominantStrategy(lockCounts, winSums);
        }

        private static readonly int[] OrthogonalStrategyOrder = new int[] { 1, 2, 6, 4, 3, 5, 0 };

        public static KernelTlsStrategy GetOrthogonalNextStrategy(KernelTlsStrategy current, int throttledMask)
        {
            int curIdx = ((int)current >= 0 && (int)current < StrategyCount) ? (int)current : 0;
            int startPos = 0;
            for (int i = 0; i < OrthogonalStrategyOrder.Length; i++)
            {
                if (OrthogonalStrategyOrder[i] == curIdx)
                {
                    startPos = i;
                    break;
                }
            }
            for (int step = 1; step < OrthogonalStrategyOrder.Length; step++)
            {
                int cand = OrthogonalStrategyOrder[(startPos + step) % OrthogonalStrategyOrder.Length];
                if ((throttledMask & (1 << cand)) == 0)
                {
                    return (KernelTlsStrategy)cand;
                }
            }
            return (KernelTlsStrategy)OrthogonalStrategyOrder[(startPos + 1) % OrthogonalStrategyOrder.Length];
        }

        private static KernelTlsStrategy PickNextUntriedStrategy(int curIdx, int combinedThrottledMask)
        {
            KernelTlsStrategy cur = (curIdx >= 0 && curIdx < StrategyCount)
                ? (KernelTlsStrategy)curIdx
                : KernelTlsStrategy.FakeLessCompactDisorder;
            return GetOrthogonalNextStrategy(cur, combinedThrottledMask);
        }

        public static KernelTlsStrategy RecordMidStreamThrottle(string hostKey, string ipKey, KernelTlsStrategy throttledStrategy)
        {
            int curIdx = ((int)throttledStrategy >= 0 && (int)throttledStrategy < StrategyCount) ? (int)throttledStrategy : 0;
            string normHost = NormalizeHost(hostKey);
            string normIp = NormalizeIp(ipKey);
            string parentSld = ExtractFamilyParentDomain(normHost);
            long now = NowUtcTicks();
            System.Threading.Interlocked.Increment(ref _midStreamThrottlesDetected);

            lock (SyncLock)
            {
                int curBit = 1 << curIdx;
                int combinedMask = curBit;
                TargetStrategyEntry tmp;
                if (!string.IsNullOrEmpty(normHost) && _targets.TryGetValue("h:" + normHost, out tmp))
                {
                    RefreshThrottleEntryLocked(tmp, now);
                    combinedMask |= tmp.ThrottledMask;
                }
                if (!string.IsNullOrEmpty(parentSld) && _targets.TryGetValue("d:" + parentSld, out tmp))
                {
                    RefreshThrottleEntryLocked(tmp, now);
                    combinedMask |= tmp.ThrottledMask;
                }
                if (!string.IsNullOrEmpty(normIp) && _targets.TryGetValue("i:" + normIp, out tmp))
                {
                    RefreshThrottleEntryLocked(tmp, now);
                    combinedMask |= tmp.ThrottledMask;
                }

                if ((combinedMask & AllStrategiesMask) == AllStrategiesMask)
                    combinedMask = curBit;

                KernelTlsStrategy next = PickNextUntriedStrategy(curIdx, combinedMask);
                bool confirmedThrottle = false;
                bool rotatedAny = false;

                if (!string.IsNullOrEmpty(normHost))
                {
                    string hKey = "h:" + normHost;
                    TargetStrategyEntry hCur;
                    if (_targets.TryGetValue(hKey, out hCur) && ShouldKeepLockedOnSingleStrikeLocked(hCur, now))
                    {
                        RefreshThrottleEntryLocked(hCur, now);
                        RecordPendingStallBitOnlyLocked(hCur, curIdx, now);
                        if ((hCur.ThrottledMask & curBit) != 0) confirmedThrottle = true;

                        // Strike #1 on a proven locked host: also keep parent SLD and IP unlocked/unrotated!
                        if (!string.IsNullOrEmpty(parentSld))
                        {
                            TargetStrategyEntry dCurStrike1;
                            if (_targets.TryGetValue("d:" + parentSld, out dCurStrike1) && dCurStrike1 != null)
                            {
                                RefreshThrottleEntryLocked(dCurStrike1, now);
                                RecordPendingStallBitOnlyLocked(dCurStrike1, curIdx, now);
                                if ((dCurStrike1.ThrottledMask & curBit) != 0) confirmedThrottle = true;
                            }
                        }
                        if (!string.IsNullOrEmpty(normIp) && ShouldPropagateIpCache(normHost))
                        {
                            TargetStrategyEntry iCurStrike1;
                            if (_targets.TryGetValue("i:" + normIp, out iCurStrike1) && iCurStrike1 != null)
                            {
                                RefreshThrottleEntryLocked(iCurStrike1, now);
                                RecordPendingStallBitOnlyLocked(iCurStrike1, curIdx, now);
                                if ((iCurStrike1.ThrottledMask & curBit) != 0) confirmedThrottle = true;
                            }
                        }
                        if (confirmedThrottle)
                        {
                            IspTopologyProfile profStrike1 = _activeProfile;
                            if (profStrike1 != null && !profStrike1.Has16KbThrottle)
                            {
                                IspTopologyProfile cloneStrike1 = profStrike1.Clone();
                                cloneStrike1.Has16KbThrottle = true;
                                cloneStrike1.UpdatedAtUtcTicks = now;
                                _activeProfile = cloneStrike1;
                            }
                        }
                        return next;
                    }
                    else
                    {
                        var he = UpsertTargetLocked(hKey, next, false, false, true, now, -1, curIdx);
                        if (he != null)
                        {
                            he.ProvisionalWins = 0;
                            if ((he.ThrottledMask & curBit) != 0) confirmedThrottle = true;
                        }
                        rotatedAny = true;
                    }
                }
                if (!string.IsNullOrEmpty(parentSld))
                {
                    string dKey = "d:" + parentSld;
                    TargetStrategyEntry dCur;
                    if (_targets.TryGetValue(dKey, out dCur) && ShouldKeepLockedOnSingleStrikeLocked(dCur, now))
                    {
                        RefreshThrottleEntryLocked(dCur, now);
                        RecordPendingStallBitOnlyLocked(dCur, curIdx, now);
                        if ((dCur.ThrottledMask & curBit) != 0) confirmedThrottle = true;
                    }
                    else
                    {
                        var de = UpsertTargetLocked(dKey, next, false, false, true, now, -1, curIdx);
                        if (de != null)
                        {
                            de.ProvisionalWins = 0;
                            if ((de.ThrottledMask & curBit) != 0) confirmedThrottle = true;
                        }
                        rotatedAny = true;
                    }
                }
                if (!string.IsNullOrEmpty(normIp) && (string.IsNullOrEmpty(normHost) || ShouldPropagateIpCache(normHost)))
                {
                    string iKey = "i:" + normIp;
                    TargetStrategyEntry iCur;
                    if (_targets.TryGetValue(iKey, out iCur) && ShouldKeepLockedOnSingleStrikeLocked(iCur, now))
                    {
                        RefreshThrottleEntryLocked(iCur, now);
                        RecordPendingStallBitOnlyLocked(iCur, curIdx, now);
                        if ((iCur.ThrottledMask & curBit) != 0) confirmedThrottle = true;
                    }
                    else
                    {
                        var ie = UpsertTargetLocked(iKey, next, false, false, true, now, -1, curIdx);
                        if (ie != null)
                        {
                            ie.ProvisionalWins = 0;
                            if ((ie.ThrottledMask & curBit) != 0) confirmedThrottle = true;
                        }
                        rotatedAny = true;
                    }
                }

                // Only flip global Has16KbThrottle after a confirmed 2-strike mid-stream stall (never 1 transient abort)
                if (confirmedThrottle)
                {
                    IspTopologyProfile prof = _activeProfile;
                    if (prof != null && !prof.Has16KbThrottle)
                    {
                        IspTopologyProfile clone = prof.Clone();
                        clone.Has16KbThrottle = true;
                        clone.UpdatedAtUtcTicks = now;
                        _activeProfile = clone;
                    }
                }

                if (rotatedAny) _totalRotations++;
                return next;
            }
        }

        /// <summary>
        /// Non-persisting strategy peek: returns the next untried strategy after <paramref name="failedStrategy"/>
        /// without mutating persistent target entries or rotation counters (used for ephemeral retries on a dead 4-tuple).
        /// </summary>
        public static KernelTlsStrategy PeekNextUntriedStrategy(string hostKey, string ipKey, KernelTlsStrategy failedStrategy)
        {
            int curIdx = ((int)failedStrategy >= 0 && (int)failedStrategy < StrategyCount) ? (int)failedStrategy : 0;
            string normHost = NormalizeHost(hostKey);
            string parentSld = ExtractFamilyParentDomain(normHost);
            long now = NowUtcTicks();

            int combinedMask = 0;
            lock (SyncLock)
            {
                TargetStrategyEntry tmp;
                if (!string.IsNullOrEmpty(normHost) && _targets.TryGetValue("h:" + normHost, out tmp))
                {
                    RefreshThrottleEntryLocked(tmp, now);
                    combinedMask |= tmp.ThrottledMask;
                }
                if (!string.IsNullOrEmpty(parentSld) && _targets.TryGetValue("d:" + parentSld, out tmp))
                {
                    RefreshThrottleEntryLocked(tmp, now);
                    combinedMask |= tmp.ThrottledMask;
                }
            }
            return PickNextUntriedStrategy(curIdx, combinedMask);
        }

        public static KernelTlsStrategy RotateStrategyOnFailure(string hostKey, string ipKey, KernelTlsStrategy failedStrategy)
        {
            int curIdx = ((int)failedStrategy >= 0 && (int)failedStrategy < StrategyCount) ? (int)failedStrategy : 0;
            string normHost = NormalizeHost(hostKey);
            string normIp = NormalizeIp(ipKey);
            string parentSld = ExtractFamilyParentDomain(normHost);
            long now = NowUtcTicks();

            lock (SyncLock)
            {
                int combinedMask = 0;
                TargetStrategyEntry tmp;
                if (!string.IsNullOrEmpty(normHost) && _targets.TryGetValue("h:" + normHost, out tmp))
                {
                    RefreshThrottleEntryLocked(tmp, now);
                    combinedMask |= tmp.ThrottledMask;
                }
                if (!string.IsNullOrEmpty(parentSld) && _targets.TryGetValue("d:" + parentSld, out tmp))
                {
                    RefreshThrottleEntryLocked(tmp, now);
                    combinedMask |= tmp.ThrottledMask;
                }

                KernelTlsStrategy next = PickNextUntriedStrategy(curIdx, combinedMask);

                if (!string.IsNullOrEmpty(normHost))
                {
                    string hKey = "h:" + normHost;
                    TargetStrategyEntry existing;
                    bool hasHostEntry = _targets.TryGetValue(hKey, out existing);
                    if (hasHostEntry && ShouldKeepLockedOnSingleStrikeLocked(existing, now))
                    {
                        // Strike #1 on a proven locked host (SuccessCount >= 3): keep locked entry, parent SLD, and IP intact!
                        // Caller still receives `next` for ephemeral per-flow retry on this 4-tuple.
                        return next;
                    }

                    if (hasHostEntry &&
                        !existing.Locked &&
                        existing.RotationCount > 0 &&
                        existing.LastUsedTicks > 0 &&
                        (now - existing.LastUsedTicks) < FailureRotateReuseWindowTicks &&
                        existing.Strategy != (KernelTlsStrategy)curIdx)
                    {
                        existing.LastUsedTicks = now;
                        return existing.Strategy;
                    }

                    TargetStrategyEntry dExisting;
                    if (!string.IsNullOrEmpty(parentSld) &&
                        _targets.TryGetValue("d:" + parentSld, out dExisting) &&
                        !dExisting.Locked &&
                        dExisting.RotationCount > 0 &&
                        dExisting.LastUsedTicks > 0 &&
                        (now - dExisting.LastUsedTicks) < FailureRotateReuseWindowTicks &&
                        dExisting.Strategy != (KernelTlsStrategy)curIdx &&
                        (combinedMask & (1 << (int)dExisting.Strategy)) == 0)
                    {
                        UpsertTargetLocked(hKey, dExisting.Strategy, false, false, true, now);
                        dExisting.LastUsedTicks = now;
                        return dExisting.Strategy;
                    }

                    var he = UpsertTargetLocked(hKey, next, false, false, true, now);
                    if (he != null) he.ProvisionalWins = 0;

                    if (!string.IsNullOrEmpty(parentSld))
                    {
                        // v2.4.0 Anti-Flap Invariant #1: preserve ALL proven locked d:<parentSld> entries (SuccessCount >= 3)
                        // against single transient strikes, while allowing Strike #2 within 15s to break through real TSPU changes.
                        TargetStrategyEntry parentEntry;
                        bool preserveProvenParent =
                            _targets.TryGetValue("d:" + parentSld, out parentEntry) &&
                            parentEntry != null &&
                            parentEntry.Locked &&
                            parentEntry.SuccessCount >= 3 &&
                            (parentEntry.LockedUntilUtcTicks <= 0 || now < parentEntry.LockedUntilUtcTicks) &&
                            ShouldKeepLockedOnSingleStrikeLocked(parentEntry, now);
                        if (!preserveProvenParent)
                        {
                            var de = UpsertTargetLocked("d:" + parentSld, next, false, false, true, now);
                            if (de != null) de.ProvisionalWins = 0;
                        }
                    }

                    TargetStrategyEntry iEntry;
                    if (!string.IsNullOrEmpty(normIp) &&
                        ShouldPropagateIpCache(normHost) &&
                        _targets.TryGetValue("i:" + normIp, out iEntry) &&
                        iEntry.Strategy == (KernelTlsStrategy)curIdx &&
                        (string.IsNullOrEmpty(iEntry.OwnerSld) || string.IsNullOrEmpty(parentSld) ||
                         string.Equals(iEntry.OwnerSld, parentSld, StringComparison.Ordinal)) &&
                        !ShouldKeepLockedOnSingleStrikeLocked(iEntry, now))
                    {
                        iEntry.Locked = false;
                        iEntry.LockedUntilUtcTicks = 0;
                        iEntry.ProvisionalWins = 0;
                        iEntry.Strategy = next;
                        iEntry.LastUsedTicks = now;
                        SyncHotSnapshotLocked("i:" + normIp, iEntry);
                    }
                }
                else if (!string.IsNullOrEmpty(normIp))
                {
                    string iKey = "i:" + normIp;
                    TargetStrategyEntry existingIp;
                    bool hasIpEntry = _targets.TryGetValue(iKey, out existingIp);
                    if (hasIpEntry && ShouldKeepLockedOnSingleStrikeLocked(existingIp, now))
                    {
                        return next;
                    }
                    if (hasIpEntry &&
                        !existingIp.Locked &&
                        existingIp.RotationCount > 0 &&
                        existingIp.LastUsedTicks > 0 &&
                        (now - existingIp.LastUsedTicks) < FailureRotateReuseWindowTicks &&
                        existingIp.Strategy != (KernelTlsStrategy)curIdx)
                    {
                        existingIp.LastUsedTicks = now;
                        return existingIp.Strategy;
                    }

                    var ie = UpsertTargetLocked(iKey, next, false, false, true, now);
                    if (ie != null) ie.ProvisionalWins = 0;
                }

                _totalRotations++;
                return next;
            }
        }

        /// <summary>
        /// Counts a silent ClientHello timeout as a real failure strike using the same 2-strike / 15s hysteresis
        /// for proven locked entries (so 1 blip never flaps, while 2 TMOs within 15s rotate off stale wins).
        /// </summary>
        public static void RecordClientHelloTimeout(string host, string ipKey, KernelTlsStrategy strat)
        {
            if ((int)strat < 0 || (int)strat >= StrategyCount) return;
            RotateStrategyOnFailure(host, ipKey, strat);
        }

        public static string GetActiveStrategySummary()
        {
            IspTopologyProfile p = _activeProfile;
            int totalEntries;
            int lockedEntries = 0;
            long locks;
            long rotations;

            lock (SyncLock)
            {
                totalEntries = _targets.Count;
                foreach (var kv in _targets)
                {
                    if (kv.Value.Locked) lockedEntries++;
                }
                locks = _totalLocks;
                rotations = _totalRotations;
            }

            long wdShLocks = 0;
            int h3AliveCount;
            lock (SyncLock)
            {
                h3AliveCount = _persistedQuicAliveGgcSlash24s.Count;
            }
            try
            {
                var shProv = WinDivertServerHelloLocksProvider;
                if (shProv != null) wdShLocks = shProv();
            }
            catch { }

            long effectiveWins = wdShLocks > locks ? wdShLocks : locks;
            string wdSuffix = (wdShLocks > 0 || h3AliveCount > 0)
                ? string.Format(CultureInfo.InvariantCulture, " WdSh={0} H3Alive={1}", wdShLocks, h3AliveCount)
                : "";

            return string.Format(
                CultureInfo.InvariantCulture,
                "v" + NetPulseBuild.ShortVersion + " Net={0} CoreHop={1} TspuHop={2} MTU={3} QuicBlk={4} Cap16K={5} DnsPoison={6} Clean={7} Locked={8}/{9} Wins={10} Rot={11} SldHits={12} Cap16KDet={13}{14}",
                p.NetworkFingerprint ?? "default",
                p.IspCoreMaxHop,
                p.EstimatedTspuHop,
                p.ActiveMtu,
                p.DirectQuicBlocked ? 1 : 0,
                p.Has16KbThrottle ? 1 : 0,
                p.HasDnsPoisoning ? 1 : 0,
                p.IsCleanIsp ? 1 : 0,
                lockedEntries,
                totalEntries,
                effectiveWins,
                rotations,
                MidStreamThrottlesDetected > 0 || SldSharedHits >= 0 ? SldSharedHits : 0,
                MidStreamThrottlesDetected,
                wdSuffix);
        }

        private static string GetCacheFilePath()
        {
            string testOverride = CacheFilePathOverrideForTest;
            if (!string.IsNullOrWhiteSpace(testOverride))
                return testOverride;

            string baseDir = null;
            try
            {
                baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            }
            catch { }

            if (string.IsNullOrWhiteSpace(baseDir))
            {
                try { baseDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData); } catch { }
            }
            if (string.IsNullOrWhiteSpace(baseDir))
            {
                baseDir = AppDomain.CurrentDomain.BaseDirectory;
            }
            if (string.IsNullOrWhiteSpace(baseDir)) return null;

            return Path.Combine(baseDir, NetPulseBuild.DataFolderName, "isp-cache.v65.json");
        }

        private static string GetLegacyCacheFilePath()
        {
            try
            {
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrWhiteSpace(localAppData))
                    return Path.Combine(localAppData, NetPulseBuild.LegacyDataFolderName, "isp-cache.v6.json");
            }
            catch { }
            return null;
        }

        public static void LoadCacheForNetwork(string networkFingerprint)
        {
            string fp = string.IsNullOrWhiteSpace(networkFingerprint) ? "default" : networkFingerprint.Trim();
            string path = GetCacheFilePath();
            Dictionary<string, NetworkCacheRecord> allRecords = null;

            if (!string.IsNullOrEmpty(path) && File.Exists(path))
            {
                try
                {
                    string json = File.ReadAllText(path, Encoding.UTF8);
                    allRecords = ParseCacheFileJson(json);
                }
                catch { }
            }

            if (allRecords == null)
            {
                string legacyPath = GetLegacyCacheFilePath();
                if (!string.IsNullOrEmpty(legacyPath) && File.Exists(legacyPath))
                {
                    try
                    {
                        string legacyJson = File.ReadAllText(legacyPath, Encoding.UTF8);
                        allRecords = ParseCacheFileJson(legacyJson);
                    }
                    catch { }
                }
            }

            lock (SyncLock)
            {
                _targets.Clear();
                _hotSnapshots.Clear();
                _persistedDead443GlobalGgcIps.Clear();
                _persistedQuicAliveGgcSlash24s.Clear();
                ClearBlackholedTcp443Ips();
                long now = NowUtcTicks();
                NetworkCacheRecord match;
                if (allRecords != null && allRecords.TryGetValue(fp, out match) && match != null)
                {
                    IspTopologyProfile sanitized = SanitizeProfile(match.Profile, fp);
                    if (sanitized.QuicAliveGgcSlash24s != null && sanitized.QuicAliveGgcSlash24s.Length > 0)
                    {
                        for (int i = sanitized.QuicAliveGgcSlash24s.Length - 1; i >= 0; i--)
                        {
                            UpsertQuicAliveGgcSlash24Locked(sanitized.QuicAliveGgcSlash24s[i]);
                        }
                        sanitized.QuicAliveGgcSlash24s = _persistedQuicAliveGgcSlash24s.ToArray();
                    }
                    _activeProfile = sanitized;
                    _voiceTtlTable = BuildVoiceTtlTable(sanitized.EstimatedTspuHop);
                    if (match.Targets != null)
                    {
                        foreach (var kv in match.Targets)
                        {
                            if (_targets.Count >= MaxTargetEntries) break;
                            if (kv.Value != null && kv.Value.Locked && kv.Value.LockedUntilUtcTicks <= 0)
                                kv.Value.LockedUntilUtcTicks = now + (kv.Value.VerifiedByteWins > 0 ? LockedEntryTtlTicks : ProvisionalLockedEntryTtlTicks);
                            _targets[kv.Key] = kv.Value;
                            SyncHotSnapshotLocked(kv.Key, kv.Value);
                        }
                    }
                    if (sanitized.PreferredIspStrategy < 0)
                    {
                        int recomputedPref = ComputeDominantWinningStrategyLocked(now);
                        if (recomputedPref > 0)
                        {
                            sanitized.PreferredIspStrategy = recomputedPref;
                        }
                    }
                    if (match.Dead443SchemaVersion >= CurrentDead443SchemaVersion && match.Dead443GlobalGgcIps != null)
                    {
                        long maxExp = now + PersistedDead443GlobalGgcTtlTicks;
                        foreach (var dkv in match.Dead443GlobalGgcIps)
                        {
                            if (_persistedDead443GlobalGgcIps.Count >= MaxPersistedDead443GlobalGgcPerNetwork) break;
                            if (IsGlobalGoogleGgcIpv4ForPersist(dkv.Key) && dkv.Value > now)
                            {
                                _persistedDead443GlobalGgcIps[dkv.Key] = dkv.Value > maxExp ? maxExp : dkv.Value;
                            }
                        }
                    }
                    if (sanitized.ActiveMtu >= 576 && sanitized.ActiveMtu < 1500)
                    {
                        PacketDesyncCodec.SetActiveInterfaceMtu(sanitized.ActiveMtu);
                    }
                }
                else
                {
                    IspTopologyProfile def = CreateDefaultProfile(fp);
                    _activeProfile = def;
                    _voiceTtlTable = BuildVoiceTtlTable(0);
                }
            }
        }

        public static void SaveCacheQuietly()
        {
            string tmpPath = null;
            try
            {
                lock (SaveFileLock)
                {
                    string path = GetCacheFilePath();
                    if (string.IsNullOrEmpty(path)) return;

                    string dir = Path.GetDirectoryName(path);
                    if (!string.IsNullOrEmpty(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }

                    Dictionary<string, NetworkCacheRecord> records = null;
                    if (File.Exists(path))
                    {
                        try
                        {
                            string existingJson = File.ReadAllText(path, Encoding.UTF8);
                            records = ParseCacheFileJson(existingJson);
                        }
                        catch { }
                    }
                    if (records == null)
                    {
                        records = new Dictionary<string, NetworkCacheRecord>(StringComparer.Ordinal);
                    }

                    // Snapshot profile, targets, AND dead-443 global GGCs atomically inside SyncLock!
                    long saveNow = NowUtcTicks();
                    IspTopologyProfile snapProfile;
                    string fp;
                    List<KeyValuePair<string, TargetStrategyEntry>> candidates;
                    var deadGgcCandidates = new List<KeyValuePair<uint, long>>();
                    lock (SyncLock)
                    {
                        int dominantStrat = ComputeDominantWinningStrategyLocked(saveNow);
                        if (dominantStrat > 0 && _activeProfile != null && _activeProfile.PreferredIspStrategy != dominantStrat)
                        {
                            IspTopologyProfile updatedProf = _activeProfile.Clone();
                            updatedProf.PreferredIspStrategy = dominantStrat;
                            _activeProfile = updatedProf;
                        }
                        snapProfile = _activeProfile.Clone();
                        snapProfile.QuicAliveGgcSlash24s = _persistedQuicAliveGgcSlash24s.Count > 0
                            ? _persistedQuicAliveGgcSlash24s.ToArray()
                            : new uint[0];
                        fp = string.IsNullOrWhiteSpace(snapProfile.NetworkFingerprint) ? "default" : snapProfile.NetworkFingerprint;
                        snapProfile.NetworkFingerprint = fp;

                        candidates = new List<KeyValuePair<string, TargetStrategyEntry>>(_targets.Count);
                        foreach (var kv in _targets)
                        {
                            if (kv.Value == null) continue;
                            candidates.Add(new KeyValuePair<string, TargetStrategyEntry>(kv.Key, new TargetStrategyEntry
                            {
                                Strategy = kv.Value.Strategy,
                                Locked = kv.Value.Locked,
                                LockedUntilUtcTicks = kv.Value.LockedUntilUtcTicks,
                                SuccessCount = kv.Value.SuccessCount,
                                ProvisionalWins = kv.Value.ProvisionalWins,
                                VerifiedByteWins = kv.Value.VerifiedByteWins,
                                RotationCount = kv.Value.RotationCount,
                                ThrottledMask = kv.Value.ThrottledMask,
                                ThrottledUntilUtcTicks = kv.Value.ThrottledUntilUtcTicks,
                                LastUsedTicks = kv.Value.LastUsedTicks
                            }));
                        }

                        foreach (var dkv in _persistedDead443GlobalGgcIps)
                        {
                            if (IsGlobalGoogleGgcIpv4ForPersist(dkv.Key) && dkv.Value > saveNow)
                            {
                                deadGgcCandidates.Add(dkv);
                            }
                        }
                    }

                    var snapTargets = new Dictionary<string, TargetStrategyEntry>(StringComparer.Ordinal);
                    candidates.Sort(delegate(KeyValuePair<string, TargetStrategyEntry> a, KeyValuePair<string, TargetStrategyEntry> b)
                    {
                        int lockCmp = b.Value.Locked.CompareTo(a.Value.Locked);
                        if (lockCmp != 0) return lockCmp;
                        int succCmp = b.Value.SuccessCount.CompareTo(a.Value.SuccessCount);
                        if (succCmp != 0) return succCmp;
                        return b.Value.LastUsedTicks.CompareTo(a.Value.LastUsedTicks);
                    });

                    int count = Math.Min(candidates.Count, MaxPersistedTargetsPerNetwork);
                    for (int i = 0; i < count; i++)
                    {
                        var kv = candidates[i];
                        snapTargets[kv.Key] = kv.Value;
                    }

                    deadGgcCandidates.Sort((a, b) => b.Value.CompareTo(a.Value));
                    var snapDeadGgcs = new Dictionary<uint, long>();
                    int deadCount = Math.Min(deadGgcCandidates.Count, MaxPersistedDead443GlobalGgcPerNetwork);
                    for (int i = 0; i < deadCount; i++)
                    {
                        snapDeadGgcs[deadGgcCandidates[i].Key] = deadGgcCandidates[i].Value;
                    }

                    records[fp] = new NetworkCacheRecord
                    {
                        Profile = snapProfile,
                        Targets = snapTargets,
                        Dead443GlobalGgcIps = snapDeadGgcs,
                        Dead443SchemaVersion = CurrentDead443SchemaVersion,
                        SavedAtUtcTicks = saveNow
                    };

                    while (records.Count > MaxSavedNetworks)
                    {
                        string oldestKey = null;
                        long oldestTime = long.MaxValue;
                        foreach (var kv in records)
                        {
                            if (kv.Key == fp) continue;
                            long t = kv.Value != null ? kv.Value.SavedAtUtcTicks : 0L;
                            if (oldestKey == null || t < oldestTime)
                            {
                                oldestKey = kv.Key;
                                oldestTime = t;
                            }
                        }
                        if (oldestKey == null) break;
                        records.Remove(oldestKey);
                    }

                    string serialized = SerializeCacheFileJson(records);
                    tmpPath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                    File.WriteAllText(tmpPath, serialized, new UTF8Encoding(false));
                    if (File.Exists(path))
                    {
                        try
                        {
                            File.Replace(tmpPath, path, null, true);
                        }
                        catch
                        {
                            File.Copy(tmpPath, path, true);
                            try { File.Delete(tmpPath); } catch { }
                        }
                    }
                    else
                    {
                        try
                        {
                            File.Move(tmpPath, path);
                        }
                        catch
                        {
                            File.Replace(tmpPath, path, null, true);
                        }
                    }
                    tmpPath = null;
                }
            }
            catch
            {
                if (!string.IsNullOrEmpty(tmpPath))
                {
                    try { File.Delete(tmpPath); } catch { }
                }
            }
        }

        public static void HandleNetworkChanged(string newNetworkFingerprint)
        {
            string fp = string.IsNullOrWhiteSpace(newNetworkFingerprint) ? "default" : newNetworkFingerprint.Trim();
            string curFp = _activeProfile != null ? _activeProfile.NetworkFingerprint : null;
            if (string.Equals(curFp, fp, StringComparison.Ordinal))
            {
                return;
            }
            SaveCacheQuietly();
            ClearBlackholedTcp443Ips();
            LoadCacheForNetwork(fp);
        }

        public static void OnPowerResume(string currentNetworkFingerprint = null)
        {
            ClearBlackholedTcp443Ips();
            string fp = string.IsNullOrWhiteSpace(currentNetworkFingerprint)
                ? (_activeProfile != null ? _activeProfile.NetworkFingerprint : "default")
                : currentNetworkFingerprint.Trim();
            string curFp = _activeProfile != null ? _activeProfile.NetworkFingerprint : null;
            if (!string.IsNullOrEmpty(currentNetworkFingerprint) && !string.Equals(curFp, fp, StringComparison.Ordinal))
            {
                SaveCacheQuietly();
                LoadCacheForNetwork(fp);
                return;
            }

            long now = NowUtcTicks();
            lock (SyncLock)
            {
                var toRemove = new List<string>();
                foreach (var kv in _targets)
                {
                    if (kv.Key.StartsWith("i:", StringComparison.Ordinal) ||
                        kv.Value == null ||
                        !kv.Value.Locked ||
                        (kv.Value.LockedUntilUtcTicks > 0 && now >= kv.Value.LockedUntilUtcTicks))
                    {
                        toRemove.Add(kv.Key);
                    }
                }
                StrategySnapshot ignored;
                for (int i = 0; i < toRemove.Count; i++)
                {
                    _targets.Remove(toRemove[i]);
                    _hotSnapshots.TryRemove(toRemove[i], out ignored);
                }
            }
        }

        public static void ResetForTest()
        {
            lock (SaveFileLock)
            {
                System.Threading.Interlocked.Exchange(ref _asyncSaveDirty, 0);
                CacheFilePathOverrideForTest = null;
                WinDivertServerHelloLocksProvider = null;
                WinDivertGgcWinsProvider = null;
                WinDivertGgcSilenceAbortsProvider = null;
                lock (SyncLock)
                {
                    _activeProfile = CreateDefaultProfile("default");
                    _voiceTtlTable = BuildVoiceTtlTable(0);
                    _targets.Clear();
                    _hotSnapshots.Clear();
                    _persistedDead443GlobalGgcIps.Clear();
                    _persistedQuicAliveGgcSlash24s.Clear();
                    _totalRotations = 0;
                    _totalLocks = 0;
                    System.Threading.Volatile.Write(ref _midStreamThrottlesDetected, 0);
                    System.Threading.Volatile.Write(ref _sldSharedHits, 0);
                }
            }
            ClearBlackholedTcp443Ips();
            PacketDesyncCodec.SetActiveInterfaceMtu(1500);
        }

        // --- Pure stdlib JSON serializer & parser (zero extra assembly references) ---

        private static string SerializeCacheFileJson(Dictionary<string, NetworkCacheRecord> records)
        {
            var sb = new StringBuilder(4096);
            sb.Append("{\n  \"version\": ").Append(CacheSchemaVersion.ToString(CultureInfo.InvariantCulture)).Append(",\n  \"networks\": {");
            bool firstNet = true;
            foreach (var netKv in records)
            {
                if (netKv.Value == null || netKv.Value.Profile == null) continue;
                if (!firstNet) sb.Append(",");
                firstNet = false;

                IspTopologyProfile p = netKv.Value.Profile;
                sb.Append("\n    \"");
                AppendJsonEscaped(sb, netKv.Key);
                sb.Append("\": {\n      \"savedAtUtcTicks\": ");
                sb.Append(netKv.Value.SavedAtUtcTicks.ToString(CultureInfo.InvariantCulture));
                sb.Append(",\n      \"profile\": {");
                sb.Append("\"networkFingerprint\": \"");
                AppendJsonEscaped(sb, p.NetworkFingerprint ?? netKv.Key);
                sb.Append("\", \"ispCoreMaxHop\": ").Append(p.IspCoreMaxHop.ToString(CultureInfo.InvariantCulture));
                sb.Append(", \"estimatedTspuHop\": ").Append(p.EstimatedTspuHop.ToString(CultureInfo.InvariantCulture));
                sb.Append(", \"verifiedForwardMinHops\": ").Append(p.VerifiedForwardMinHops.ToString(CultureInfo.InvariantCulture));
                sb.Append(", \"activeMtu\": ").Append(p.ActiveMtu.ToString(CultureInfo.InvariantCulture));
                sb.Append(", \"directQuicBlocked\": ").Append(p.DirectQuicBlocked ? "true" : "false");
                sb.Append(", \"has16KbThrottle\": ").Append(p.Has16KbThrottle ? "true" : "false");
                sb.Append(", \"hasDnsPoisoning\": ").Append(p.HasDnsPoisoning ? "true" : "false");
                sb.Append(", \"isCleanIsp\": ").Append(p.IsCleanIsp ? "true" : "false");
                sb.Append(", \"preferredIspStrategy\": ").Append(p.PreferredIspStrategy.ToString(CultureInfo.InvariantCulture));
                sb.Append(", \"quicAliveGgcSlash24s\": [");
                if (p.QuicAliveGgcSlash24s != null && p.QuicAliveGgcSlash24s.Length > 0)
                {
                    bool firstH3 = true;
                    for (int hi = 0; hi < p.QuicAliveGgcSlash24s.Length && hi < MaxPersistedQuicAliveGgcSlash24s; hi++)
                    {
                        uint s24 = p.QuicAliveGgcSlash24s[hi] & 0xFFFFFF00u;
                        if (!IsPersistablePublicSlash24(s24)) continue;
                        if (!firstH3) sb.Append(", ");
                        firstH3 = false;
                        sb.Append("\"").Append(FormatIpv4HostOrder(s24)).Append("\"");
                    }
                }
                sb.Append("], \"updatedAtUtcTicks\": ").Append(p.UpdatedAtUtcTicks.ToString(CultureInfo.InvariantCulture));
                sb.Append("},\n      \"targets\": [");

                if (netKv.Value.Targets != null)
                {
                    bool firstTgt = true;
                    foreach (var tkv in netKv.Value.Targets)
                    {
                        if (tkv.Value == null) continue;
                        if (!firstTgt) sb.Append(",");
                        firstTgt = false;
                        sb.Append("\n        {\"key\": \"");
                        AppendJsonEscaped(sb, tkv.Key);
                        sb.Append("\", \"strategy\": ").Append(((int)tkv.Value.Strategy).ToString(CultureInfo.InvariantCulture));
                        sb.Append(", \"locked\": ").Append(tkv.Value.Locked ? "true" : "false");
                        sb.Append(", \"successCount\": ").Append(tkv.Value.SuccessCount.ToString(CultureInfo.InvariantCulture));
                        sb.Append(", \"provisionalWins\": ").Append(tkv.Value.ProvisionalWins.ToString(CultureInfo.InvariantCulture));
                        sb.Append(", \"verifiedByteWins\": ").Append(tkv.Value.VerifiedByteWins.ToString(CultureInfo.InvariantCulture));
                        sb.Append(", \"rotationCount\": ").Append(tkv.Value.RotationCount.ToString(CultureInfo.InvariantCulture));
                        sb.Append(", \"throttledMask\": ").Append(tkv.Value.ThrottledMask.ToString(CultureInfo.InvariantCulture));
                        sb.Append(", \"throttledUntilUtcTicks\": ").Append(tkv.Value.ThrottledUntilUtcTicks.ToString(CultureInfo.InvariantCulture));
                        sb.Append(", \"lastUsedTicks\": ").Append(tkv.Value.LastUsedTicks.ToString(CultureInfo.InvariantCulture));
                        sb.Append("}");
                    }
                }
                sb.Append("\n      ],\n      \"dead443Schema\": ");
                sb.Append(CurrentDead443SchemaVersion.ToString(CultureInfo.InvariantCulture));
                sb.Append(",\n      \"dead443GlobalGgcIps\": [");
                if (netKv.Value.Dead443GlobalGgcIps != null && netKv.Value.Dead443GlobalGgcIps.Count > 0)
                {
                    bool firstDead = true;
                    foreach (var dkv in netKv.Value.Dead443GlobalGgcIps)
                    {
                        if (!IsGlobalGoogleGgcIpv4ForPersist(dkv.Key)) continue;
                        if (!firstDead) sb.Append(",");
                        firstDead = false;
                        sb.Append("\n        {\"ip\": \"");
                        AppendJsonEscaped(sb, FormatIpv4HostOrder(dkv.Key));
                        sb.Append("\", \"expiresAtUtcTicks\": ").Append(dkv.Value.ToString(CultureInfo.InvariantCulture));
                        sb.Append("}");
                    }
                }
                sb.Append("\n      ]\n    }");
            }
            sb.Append("\n  }\n}\n");
            return sb.ToString();
        }

        private static void AppendJsonEscaped(StringBuilder sb, string s)
        {
            if (string.IsNullOrEmpty(s)) return;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20)
                        {
                            sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        }
                        else
                        {
                            sb.Append(c);
                        }
                        break;
                }
            }
        }

        private static Dictionary<string, NetworkCacheRecord> ParseCacheFileJson(string json)
        {
            if (string.IsNullOrWhiteSpace(json)) return null;
            int idx = 0;
            object rootObj = JsonParseValue(json, ref idx);
            var root = rootObj as Dictionary<string, object>;
            if (root == null) return null;

            int fileSchemaVersion = (int)GetJsonLong(root, "version", 0);
            bool migratePreV7 = fileSchemaVersion < 7;
            bool migratePreV8 = fileSchemaVersion < CacheSchemaVersion;
            int s2ThrottleBit = 1 << (int)KernelTlsStrategy.ExactSeqBadSumDisorder;

            object networksObj;
            if (!root.TryGetValue("networks", out networksObj)) return null;
            var networksDict = networksObj as Dictionary<string, object>;
            if (networksDict == null) return null;

            var result = new Dictionary<string, NetworkCacheRecord>(StringComparer.Ordinal);
            foreach (var netKv in networksDict)
            {
                var recDict = netKv.Value as Dictionary<string, object>;
                if (recDict == null) continue;

                var p = new IspTopologyProfile { NetworkFingerprint = netKv.Key };
                object profObj;
                if (recDict.TryGetValue("profile", out profObj) && profObj is Dictionary<string, object>)
                {
                    var pDict = (Dictionary<string, object>)profObj;
                    p.NetworkFingerprint = GetJsonString(pDict, "networkFingerprint", netKv.Key);
                    p.IspCoreMaxHop = (int)GetJsonLong(pDict, "ispCoreMaxHop", 0);
                    p.EstimatedTspuHop = (int)GetJsonLong(pDict, "estimatedTspuHop", 0);
                    p.VerifiedForwardMinHops = migratePreV8 ? 0 : (int)GetJsonLong(pDict, "verifiedForwardMinHops", 0);
                    p.ActiveMtu = (int)GetJsonLong(pDict, "activeMtu", 1500);
                    p.DirectQuicBlocked = GetJsonBool(pDict, "directQuicBlocked", true);
                    p.Has16KbThrottle = migratePreV7 ? false : GetJsonBool(pDict, "has16KbThrottle", false);
                    p.HasDnsPoisoning = GetJsonBool(pDict, "hasDnsPoisoning", false);
                    p.IsCleanIsp = GetJsonBool(pDict, "isCleanIsp", false);
                    int loadedPref = migratePreV7 ? -1 : (int)GetJsonLong(pDict, "preferredIspStrategy", -1);
                    p.PreferredIspStrategy = (loadedPref >= 0 && loadedPref < StrategyCount) ? loadedPref : -1;
                    object h3Obj;
                    if (!migratePreV8 && pDict.TryGetValue("quicAliveGgcSlash24s", out h3Obj) && h3Obj is List<object>)
                    {
                        var h3List = (List<object>)h3Obj;
                        var parsedH3 = new List<uint>(Math.Min(h3List.Count, MaxPersistedQuicAliveGgcSlash24s));
                        for (int hi = 0; hi < h3List.Count && parsedH3.Count < MaxPersistedQuicAliveGgcSlash24s; hi++)
                        {
                            uint parsedS24 = 0u;
                            bool okS24 = false;
                            if (h3List[hi] is string)
                            {
                                okS24 = TryParseIpv4HostOrder((string)h3List[hi], out parsedS24);
                            }
                            else if (h3List[hi] is double)
                            {
                                double dv = (double)h3List[hi];
                                if (dv > 0 && dv <= uint.MaxValue) { parsedS24 = (uint)dv; okS24 = true; }
                            }
                            else if (h3List[hi] is long)
                            {
                                long lv = (long)h3List[hi];
                                if (lv > 0 && lv <= uint.MaxValue) { parsedS24 = (uint)lv; okS24 = true; }
                            }
                            if (okS24)
                            {
                                parsedS24 &= 0xFFFFFF00u;
                                if (IsPersistablePublicSlash24(parsedS24) && !parsedH3.Contains(parsedS24))
                                    parsedH3.Add(parsedS24);
                            }
                        }
                        p.QuicAliveGgcSlash24s = parsedH3.ToArray();
                    }
                    else
                    {
                        p.QuicAliveGgcSlash24s = new uint[0];
                    }
                    p.UpdatedAtUtcTicks = GetJsonLong(pDict, "updatedAtUtcTicks", 0);
                }

                var targets = new Dictionary<string, TargetStrategyEntry>(StringComparer.Ordinal);
                object tgtsObj;
                if (recDict.TryGetValue("targets", out tgtsObj) && tgtsObj is List<object>)
                {
                    var list = (List<object>)tgtsObj;
                    for (int i = 0; i < list.Count; i++)
                    {
                        var td = list[i] as Dictionary<string, object>;
                        if (td == null) continue;
                        string key = GetJsonString(td, "key", null);
                        if (string.IsNullOrEmpty(key)) continue;
                        int strat = (int)GetJsonLong(td, "strategy", 0);
                        if (strat < 0 || strat >= StrategyCount) strat = 0;
                        int successCount = (int)GetJsonLong(td, "successCount", 0);

                        long thrUntil = GetJsonLong(td, "throttledUntilUtcTicks", 0);
                        int thrMask = (int)GetJsonLong(td, "throttledMask", 0);
                        long loadNow = NowUtcTicks();
                        if (migratePreV7)
                        {
                            // Auto-heal v2.4.0 poisoned S2 BadSum-disorder throttle entries and clear false throttle masks.
                            if ((thrMask & s2ThrottleBit) != 0 &&
                                strat != (int)KernelTlsStrategy.ExactSeqBadSumDisorder &&
                                successCount >= 3)
                            {
                                strat = (int)KernelTlsStrategy.ExactSeqBadSumDisorder;
                            }
                            thrMask = 0;
                            thrUntil = 0;
                        }
                        else if (thrMask != 0 && (thrUntil <= 0 || loadNow >= thrUntil || ((thrMask & AllStrategiesMask) == AllStrategiesMask)))
                        {
                            thrMask = 0;
                            thrUntil = 0;
                        }
                        targets[key] = new TargetStrategyEntry
                        {
                            Strategy = (KernelTlsStrategy)strat,
                            Locked = GetJsonBool(td, "locked", false),
                            SuccessCount = successCount,
                            ProvisionalWins = (int)GetJsonLong(td, "provisionalWins", 0),
                            VerifiedByteWins = (int)GetJsonLong(td, "verifiedByteWins", 0),
                            RotationCount = (int)GetJsonLong(td, "rotationCount", 0),
                            ThrottledMask = thrMask,
                            ThrottledUntilUtcTicks = thrUntil,
                            LastUsedTicks = GetJsonLong(td, "lastUsedTicks", 0)
                        };
                    }
                }

                int dead443Schema = (int)GetJsonLong(recDict, "dead443Schema", 0);
                var deadGgcs = new Dictionary<uint, long>();
                object deadObj;
                if (dead443Schema >= CurrentDead443SchemaVersion &&
                    recDict.TryGetValue("dead443GlobalGgcIps", out deadObj) && deadObj is List<object>)
                {
                    long deadLoadNow = NowUtcTicks();
                    long deadMaxExp = deadLoadNow + PersistedDead443GlobalGgcTtlTicks;
                    var dlist = (List<object>)deadObj;
                    for (int i = 0; i < dlist.Count && deadGgcs.Count < MaxPersistedDead443GlobalGgcPerNetwork; i++)
                    {
                        var dd = dlist[i] as Dictionary<string, object>;
                        if (dd == null) continue;
                        string ipStr = GetJsonString(dd, "ip", null);
                        long expTicks = GetJsonLong(dd, "expiresAtUtcTicks", 0);
                        uint parsedIp;
                        if (TryParseIpv4HostOrder(ipStr, out parsedIp) &&
                            IsGlobalGoogleGgcIpv4ForPersist(parsedIp) &&
                            expTicks > deadLoadNow)
                        {
                            deadGgcs[parsedIp] = expTicks > deadMaxExp ? deadMaxExp : expTicks;
                        }
                    }
                }

                result[netKv.Key] = new NetworkCacheRecord
                {
                    Profile = p,
                    Targets = targets,
                    Dead443GlobalGgcIps = deadGgcs,
                    Dead443SchemaVersion = dead443Schema,
                    SavedAtUtcTicks = GetJsonLong(recDict, "savedAtUtcTicks", 0)
                };
            }

            return result;
        }

        private static string GetJsonString(Dictionary<string, object> dict, string key, string defVal)
        {
            object v;
            return (dict.TryGetValue(key, out v) && v is string) ? (string)v : defVal;
        }

        private static bool GetJsonBool(Dictionary<string, object> dict, string key, bool defVal)
        {
            object v;
            if (!dict.TryGetValue(key, out v)) return defVal;
            if (v is bool) return (bool)v;
            return defVal;
        }

        private static long GetJsonLong(Dictionary<string, object> dict, string key, long defVal)
        {
            object v;
            if (!dict.TryGetValue(key, out v)) return defVal;
            if (v is long) return (long)v;
            if (v is int) return (int)v;
            if (v is double) return (long)(double)v;
            return defVal;
        }

        private static void SkipWs(string s, ref int idx)
        {
            while (idx < s.Length && char.IsWhiteSpace(s[idx])) idx++;
        }

        private static object JsonParseValue(string s, ref int idx)
        {
            SkipWs(s, ref idx);
            if (idx >= s.Length) return null;
            char c = s[idx];
            if (c == '{') return JsonParseObject(s, ref idx);
            if (c == '[') return JsonParseArray(s, ref idx);
            if (c == '"') return JsonParseString(s, ref idx);
            if (c == 't' && idx + 4 <= s.Length && string.CompareOrdinal(s, idx, "true", 0, 4) == 0)
            {
                idx += 4;
                return true;
            }
            if (c == 'f' && idx + 5 <= s.Length && string.CompareOrdinal(s, idx, "false", 0, 5) == 0)
            {
                idx += 5;
                return false;
            }
            if (c == 'n' && idx + 4 <= s.Length && string.CompareOrdinal(s, idx, "null", 0, 4) == 0)
            {
                idx += 4;
                return null;
            }
            return JsonParseNumber(s, ref idx);
        }

        private static Dictionary<string, object> JsonParseObject(string s, ref int idx)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal);
            idx++; // '{'
            SkipWs(s, ref idx);
            if (idx < s.Length && s[idx] == '}') { idx++; return dict; }

            while (idx < s.Length)
            {
                SkipWs(s, ref idx);
                if (idx >= s.Length || s[idx] != '"') break;
                string key = JsonParseString(s, ref idx);
                SkipWs(s, ref idx);
                if (idx >= s.Length || s[idx] != ':') break;
                idx++;
                object val = JsonParseValue(s, ref idx);
                dict[key] = val;
                SkipWs(s, ref idx);
                if (idx < s.Length && s[idx] == ',') { idx++; continue; }
                if (idx < s.Length && s[idx] == '}') { idx++; break; }
                break;
            }
            return dict;
        }

        private static List<object> JsonParseArray(string s, ref int idx)
        {
            var list = new List<object>();
            idx++; // '['
            SkipWs(s, ref idx);
            if (idx < s.Length && s[idx] == ']') { idx++; return list; }

            while (idx < s.Length)
            {
                list.Add(JsonParseValue(s, ref idx));
                SkipWs(s, ref idx);
                if (idx < s.Length && s[idx] == ',') { idx++; continue; }
                if (idx < s.Length && s[idx] == ']') { idx++; break; }
                break;
            }
            return list;
        }

        private static string JsonParseString(string s, ref int idx)
        {
            idx++; // '"'
            var sb = new StringBuilder();
            while (idx < s.Length)
            {
                char c = s[idx++];
                if (c == '"') return sb.ToString();
                if (c == '\\' && idx < s.Length)
                {
                    char esc = s[idx++];
                    switch (esc)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (idx + 4 <= s.Length)
                            {
                                int code;
                                if (int.TryParse(s.Substring(idx, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code))
                                {
                                    sb.Append((char)code);
                                    idx += 4;
                                }
                            }
                            break;
                        default:
                            sb.Append(esc);
                            break;
                    }
                }
                else
                {
                    sb.Append(c);
                }
            }
            return sb.ToString();
        }

        private static object JsonParseNumber(string s, ref int idx)
        {
            int start = idx;
            bool isFloat = false;
            while (idx < s.Length)
            {
                char c = s[idx];
                if ((c >= '0' && c <= '9') || c == '-' || c == '+')
                {
                    idx++;
                }
                else if (c == '.' || c == 'e' || c == 'E')
                {
                    isFloat = true;
                    idx++;
                }
                else
                {
                    break;
                }
            }
            if (idx == start) return 0L;
            string token = s.Substring(start, idx - start);
            if (!isFloat)
            {
                long lv;
                if (long.TryParse(token, NumberStyles.Integer, CultureInfo.InvariantCulture, out lv)) return lv;
            }
            double dv;
            if (double.TryParse(token, NumberStyles.Float, CultureInfo.InvariantCulture, out dv)) return dv;
            return 0L;
        }
    }
}
